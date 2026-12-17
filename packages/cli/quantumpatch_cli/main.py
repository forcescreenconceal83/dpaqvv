# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""QuantumPatch CLI (`quantumpatch`) built on top of `quantumpatch_engine`."""

from __future__ import annotations

import asyncio
import importlib.metadata
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import click

from quantumpatch_engine import (
    TIER2_FEEDBACK_URL,
    TIER2_STAGES,
    Finding,
    FixTier,
    ScanDetail,
    ScanMetrics,
    ScanStatus,
    Severity,
    TLSProbeError,
    apply_policy,
    audit_repo_dependencies,
    build_cbom,
    build_executive_report,
    build_sarif,
    codemod_fix,
    compute_readiness_score,
    evaluate_gates,
    load_policy,
    probe_tls_sync,
    render_starter_policy_yaml,
    rescore_findings,
    run_sandbox,
    safe_resolve_path,
    scan_git_diff,
    scan_repo_detailed,
    verify_patch,
)

_SEVERITY_RANK: dict[str, int] = {
    Severity.INFO.value: 0,
    Severity.LOW.value: 1,
    Severity.MEDIUM.value: 2,
    Severity.HIGH.value: 3,
    Severity.CRITICAL.value: 4,
}


def _evaluate_cli_extra_gates(
    findings: list[Finding],
    *,
    fail_on_severity: str | None,
    fail_on_wave: int | None,
) -> list[str]:
    active = [f for f in findings if not f.is_false_positive]
    violations: list[str] = []
    if fail_on_severity is not None:
        threshold = _SEVERITY_RANK[fail_on_severity]
        hits = [f for f in active if _SEVERITY_RANK.get(f.severity.value, 0) >= threshold]
        if hits:
            violations.append(
                f"Found {len(hits)} active finding(s) at or above severity '{fail_on_severity}' "
                f"(fail_on_severity={fail_on_severity})."
            )
    if fail_on_wave is not None:
        hits = [f for f in active if f.migration_wave <= fail_on_wave]
        if hits:
            violations.append(
                f"Found {len(hits)} active finding(s) in migration wave <= {fail_on_wave} "
                f"(fail_on_wave={fail_on_wave})."
            )
    return violations


def _write_or_echo(text: str, out_path: str | None) -> None:
    if out_path:
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")
        click.echo(f"Wrote {out_path}", err=True)
    else:
        click.echo(text)


def _format_table(
    findings: list[Finding],
    readiness_score: float,
    suppressed_count: int,
    violations: list[str],
    compliance_profile: str,
    noise_hidden_count: int = 0,
) -> str:
    active = [f for f in findings if not f.is_false_positive]
    extra = f", noise hidden: {noise_hidden_count}" if noise_hidden_count else ""
    lines = [
        f"QuantumPatch PQC Scan ({compliance_profile}) | Readiness: {readiness_score:.1f}/100 | "
        f"Findings: {len(active)} (suppressed: {suppressed_count}{extra})",
    ]
    if not active:
        lines.append("No active quantum-vulnerable cryptography detected.")
    else:
        header = f"{'WAVE':<5} {'TIER':<17} {'ALGORITHM':<15} {'RISK':<6} {'LOCATION':<34} {'TARGET'}"
        lines.append(header)
        lines.append("-" * len(header))
        for f in active:
            loc = f"{f.file_path}:{f.line_start}"
            lines.append(
                f"W{f.migration_wave:<4} {_tier_name(f):<17} {f.algorithm[:14]:<15} "
                f"{f.risk_score:<6.1f} {loc[:33]:<34} {f.recommended_target}"
            )
        if notes := _stage_notes(active):
            lines += ["", *notes]
    if violations:
        lines.append("")
        lines.append("Policy Gate Violations:")
        for v in violations:
            lines.append(f"  - {v}")
    return "\n".join(lines)


_TIER2_NAMES = {"config": "tier_2a", "in_repo": "tier_2b", "cross_boundary": "tier_2c"}


def _tier_name(f: Finding) -> str:
    """The tier as people see it in the web app: `tier_2b (beta)`, `tier_2a (preview)`, `tier_2c`..."""
    if f.fix_tier == FixTier.TIER_1_AUTO:
        return FixTier.TIER_1_AUTO.value
    name = _TIER2_NAMES.get(f.tier2_class, FixTier.TIER_2_REVIEW.value)
    stage = TIER2_STAGES.get(f.tier2_class)
    return f"{name} ({stage})" if stage else name


def _stage_notes(findings: list[Finding]) -> list[str]:
    """What the preview / beta labels in this output mean, only for the ones that appear."""
    classes = {f.tier2_class for f in findings if f.fix_tier != FixTier.TIER_1_AUTO}
    notes = []
    if "config" in classes:
        notes.append("Tier 2a is a preview: a rule-based TLS change, for nginx, Go and OpenSSL settings so far.")
    if "in_repo" in classes:
        notes.append("Tier 2b is in beta: an AI writes the change, so review it like any other code.")
    if notes:
        notes.append(f"This command only reports them; the web app opens them as pull requests. Feedback: {TIER2_FEEDBACK_URL}")
    return notes


MAX_PR_SUMMARY_ROWS = 25
MAX_PR_SUMMARY_CHARS = 60_000  # stay safely below GitHub's 65,536-character PR comment limit
DEFAULT_MAX_SARIF_RESULTS = 5_000  # GitHub Code Scanning hard limit per SARIF run


def _sanitize_md_cell(value: str) -> str:
    """Prevent untrusted filenames/strings from breaking Markdown tables or injecting headings."""
    return value.replace("\\", "/").replace("\r", " ").replace("\n", " ").replace("|", "\\|").replace("`", "'")


def _truncate_sarif(sarif: dict[str, Any], max_results: int) -> dict[str, Any]:
    """Cap SARIF results per run so uploads never exceed GitHub Code Scanning's 5,000-result limit."""
    if max_results <= 0:
        return sarif
    runs = sarif.get("runs")
    if not isinstance(runs, list):
        return sarif
    for run in runs:
        if not isinstance(run, dict):
            continue
        results = run.get("results")
        if isinstance(results, list) and len(results) > max_results:
            total = len(results)
            omitted = total - max_results
            run["results"] = results[:max_results]
            props = dict(run.get("properties") or {})
            props.update(
                {
                    "truncated": True,
                    "total_results": total,
                    "omitted_results": omitted,
                    "truncation_note": (
                        f"SARIF output truncated to {max_results} of {total} results "
                        f"({omitted} omitted) to stay within CI/Code Scanning limits."
                    ),
                }
            )
            run["properties"] = props
    return sarif


def _build_pr_markdown_summary(
    findings: list[Finding],
    readiness_score: float,
    suppressed_count: int,
    violations: list[str],
    compliance_profile: str,
    is_diff: bool,
    policy_warning: str = "",
    max_chars: int = MAX_PR_SUMMARY_CHARS,
) -> str:
    active = [f for f in findings if not f.is_false_positive]
    tier1 = [f for f in active if f.fix_tier == FixTier.TIER_1_AUTO]
    tier2 = [f for f in active if f.fix_tier == FixTier.TIER_2_REVIEW]
    gate_badge = "PASS" if not violations else "FAIL"
    scope = "PR Diff" if is_diff else "Full Repository"
    lines = [
        "<!-- quantumpatch-pr-summary -->",
        f"## QuantumPatch PQC Readiness Gate ({gate_badge})",
        "",
    ]
    if policy_warning.strip():
        lines.extend(
            [
                f"> **Policy Review Required:** {policy_warning.strip()}",
                "",
            ]
        )
    lines.extend(
        [
            f"- **Scope:** {scope} (`{compliance_profile}`)",
            f"- **Readiness Score:** **{readiness_score:.1f} / 100**",
            f"- **Confirmed Findings:** {len(active)} ({len(tier1)} Tier-1 auto-fixable, {len(tier2)} Tier-2 architectural review, {suppressed_count} suppressed)",
            "",
        ]
    )
    if active:
        lines.extend(
            [
                "| Wave | Tier | Algorithm | Location | Risk | Recommended Target |",
                "|---|---|---|---|---|---|",
            ]
        )
        for f in active[:MAX_PR_SUMMARY_ROWS]:
            loc = _sanitize_md_cell(f"{f.file_path}:{f.line_start}")
            algo = _sanitize_md_cell(f.algorithm)
            target = _sanitize_md_cell(f.recommended_target)
            lines.append(
                f"| Wave {f.migration_wave} | `{_tier_name(f)}` | {algo} | "
                f"`{loc}` | {f.risk_score:.1f} | {target} |"
            )
        if len(active) > MAX_PR_SUMMARY_ROWS:
            omitted = len(active) - MAX_PR_SUMMARY_ROWS
            lines.append("")
            lines.append(
                f"*Showing first {MAX_PR_SUMMARY_ROWS} of {len(active)} findings "
                f"({omitted} omitted — see SARIF upload or CI artifacts for the full list).*"
            )
        if notes := _stage_notes(active):
            lines += ["", f"<sub>{' '.join(notes)}</sub>"]
        lines.append("")
    if violations:
        lines.append("### Policy Gate Violations")
        for v in violations:
            lines.append(f"- {v}")
        lines.append("")

    rendered = "\n".join(lines)
    if len(rendered) > max_chars:
        notice = "\n\n*Comment truncated to stay within GitHub's size limit. See CI artifacts for full results.*\n"
        budget = max(0, max_chars - len(notice))
        rendered = rendered[:budget].rstrip() + notice
    return rendered


def _candidates_to_findings(
    scan_id: str,
    scan_result: Any,
    *,
    include_noise: bool = False,
) -> tuple[list[Finding], int]:
    out: list[Finding] = []
    noise_hidden = 0
    for c in scan_result.candidates:
        if c.likely_noise and not include_noise:
            noise_hidden += 1
            continue
        f = c.to_finding(
            scan_id,
            is_false_positive=bool(c.in_comment or c.detector == "mention"),
            base_urgency_score=min(10.0, max(4.0, round(c.vulnerability_score * 0.85, 2))),
            urgency_score=min(10.0, max(4.0, round(c.vulnerability_score * 0.85, 2))),
            exposure_score=7.0 if not c.in_test_file else 3.0,
        )
        out.append(f)
    return out, noise_hidden


def _make_scan_detail(
    scan_id: str,
    repo_root: Path,
    repo_url: str,
    profile: str,
    shelf_life: int,
    findings: list[Finding],
    before_score: float,
    after_score: float | None = None,
    total_candidates: int | None = None,
    duration_ms: int = 0,
) -> ScanDetail:
    now = datetime.now(timezone.utc).isoformat()
    active_count = sum(1 for f in findings if not f.is_false_positive)
    fp_count = sum(1 for f in findings if f.is_false_positive)
    denom = max(total_candidates or len(findings), 1)
    metrics = ScanMetrics(
        total_candidates=denom,
        confirmed_findings=active_count,
        false_positives=fp_count,
        fp_reduction_pct=round((fp_count / denom) * 100.0, 1),
        total_cost_usd=0.0,
        latency_ms=duration_ms,
    )
    return ScanDetail(
        id=scan_id,
        repo_url=repo_url or repo_root.name,
        status=ScanStatus.DONE,
        compliance_profile=profile,
        data_shelf_life_years=shelf_life,
        before_score=before_score,
        after_score=after_score,
        metrics_json=metrics,
        created_at=now,
        updated_at=now,
        repo_local_path=str(repo_root),
        findings=findings,
    )


def _validate_cbom_dict(cbom: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if cbom.get("bomFormat") != "CycloneDX":
        errors.append("bomFormat must equal 'CycloneDX'")
    if cbom.get("specVersion") != "1.6":
        errors.append("specVersion must equal '1.6'")
    if not str(cbom.get("serialNumber", "")).startswith("urn:uuid:"):
        errors.append("serialNumber must be a valid urn:uuid:")
    if not isinstance(cbom.get("metadata"), dict):
        errors.append("metadata object is missing")
    components = cbom.get("components")
    if not isinstance(components, list):
        errors.append("components must be a list")
    else:
        for idx, comp in enumerate(components):
            if comp.get("type") == "cryptographic-asset" and not isinstance(comp.get("cryptoProperties"), dict):
                errors.append(f"component[{idx}] missing cryptoProperties")
    return errors


def _cli_version() -> str:
    try:
        return importlib.metadata.version("quantumpatch")
    except importlib.metadata.PackageNotFoundError:
        return "0.1.0"


@click.group()
@click.version_option(version=_cli_version(), prog_name="quantumpatch")
def cli() -> None:
    """QuantumPatch: Post-Quantum Cryptography scanner, auto-fix verifier, CBOM & TLS probe."""


@cli.command("scan")
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--diff", "diff_ref", default=None, help="Scan only lines changed relative to git ref (e.g. origin/main...HEAD).")
@click.option("--config", "config_path", default=None, help="Path to quantumpatch.yaml policy config.")
@click.option("--profile", type=click.Choice(["NIST_PQC", "CNSA_2_0", "EU_PQC"]), default=None, help="Override compliance profile.")
@click.option("--shelf-life", type=click.IntRange(1, 50), default=None, help="Override data shelf-life in years.")
@click.option("--format", "out_format", type=click.Choice(["table", "json", "sarif", "markdown"]), default="table", help="Primary output format.")
@click.option("--out", "out_path", default=None, help="Write primary output to file instead of stdout.")
@click.option("--cbom-out", default=None, help="Also write CycloneDX 1.6 CBOM JSON to this file.")
@click.option("--markdown-summary", default=None, help="Write PR sticky summary Markdown to this file.")
@click.option("--metrics-out", default=None, help="Also write JSON scan metrics and gate summary to this file.")
@click.option("--min-score", type=float, default=None, help="Override minimum readiness score gate (0-100).")
@click.option("--fail-on-tier1", is_flag=True, default=False, help="Fail gate if any active Tier-1 finding remains.")
@click.option(
    "--fail-on-severity",
    type=click.Choice(["critical", "high", "medium", "low"], case_sensitive=False),
    default=None,
    help="Fail gate if any active finding is at or above this severity threshold.",
)
@click.option(
    "--fail-on-wave",
    type=click.IntRange(1, 3),
    default=None,
    help="Fail gate if any active finding is in migration wave <= N (1=urgent, 2=asymmetric, 3=all).",
)
@click.option("--include-noise", is_flag=True, default=False, help="Include likely_noise findings (hidden by default).")
@click.option(
    "--max-sarif-results",
    type=click.IntRange(0, 100_000),
    default=DEFAULT_MAX_SARIF_RESULTS,
    help="Maximum SARIF results per run (default 5000 for GitHub Code Scanning; 0 = unlimited).",
)
@click.option(
    "--policy-changed-warning",
    default="",
    help="Optional warning banner to show in --markdown-summary when a PR modifies quantumpatch.yaml.",
)
@click.option("--repo-url", default="", help="Optional repository URL for SARIF/CBOM metadata.")
def scan_cmd(
    path: Path,
    diff_ref: str | None,
    config_path: str | None,
    profile: str | None,
    shelf_life: int | None,
    out_format: str,
    out_path: str | None,
    cbom_out: str | None,
    markdown_summary: str | None,
    metrics_out: str | None,
    min_score: float | None,
    fail_on_tier1: bool,
    fail_on_severity: str | None,
    fail_on_wave: int | None,
    include_noise: bool,
    max_sarif_results: int,
    policy_changed_warning: str,
    repo_url: str,
) -> None:
    """Run a deterministic PQC scan (full workspace or git diff) with policy gates."""
    root = path.resolve()
    try:
        policy = load_policy(root, config_path=config_path)
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc

    if profile is not None:
        policy = policy.model_copy(update={"compliance_profile": profile})
    if shelf_life is not None:
        policy = policy.model_copy(update={"data_shelf_life_years": shelf_life})

    gates_update: dict[str, Any] = {}
    if min_score is not None:
        gates_update["min_readiness_score"] = min_score
    if fail_on_tier1:
        gates_update["fail_on_tier1"] = True
    if gates_update:
        policy = policy.model_copy(update={"gates": policy.gates.model_copy(update=gates_update)})

    is_diff = diff_ref is not None
    try:
        scan_result = (
            scan_git_diff(root, diff_ref=diff_ref or "HEAD", max_candidates=10_000, per_algorithm_cap=10_000)
            if is_diff
            else scan_repo_detailed(root, max_candidates=10_000, per_algorithm_cap=10_000)
        )
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc

    raw_findings, noise_hidden = _candidates_to_findings("cli", scan_result, include_noise=include_noise)
    active_findings, suppressed = apply_policy(raw_findings, policy)
    readiness = compute_readiness_score(active_findings, exclude_verified_fixes=False)
    gate_res = evaluate_gates(
        active_findings,
        readiness_score=readiness,
        policy=policy,
        is_diff_mode=is_diff,
        suppressed_count=len(suppressed),
    )
    extra_violations = _evaluate_cli_extra_gates(
        active_findings,
        fail_on_severity=fail_on_severity.lower() if fail_on_severity else None,
        fail_on_wave=fail_on_wave,
    )
    if extra_violations:
        gate_res = gate_res.model_copy(
            update={
                "passed": False,
                "violations": [*gate_res.violations, *extra_violations],
            }
        )

    confirmed = [f for f in active_findings if not f.is_false_positive]
    detail = _make_scan_detail(
        scan_id="cli",
        repo_root=root,
        repo_url=repo_url,
        profile=policy.compliance_profile,
        shelf_life=policy.data_shelf_life_years,
        findings=active_findings,
        before_score=readiness,
        total_candidates=scan_result.total_candidates,
        duration_ms=scan_result.duration_ms,
    )

    json_payload = {
        "readiness_score": readiness,
        "compliance_profile": policy.compliance_profile,
        "data_shelf_life_years": policy.data_shelf_life_years,
        "files_scanned": scan_result.files_scanned,
        "confirmed_count": len(confirmed),
        "tier1_count": sum(1 for f in confirmed if f.fix_tier == FixTier.TIER_1_AUTO),
        "tier2_count": sum(1 for f in confirmed if f.fix_tier == FixTier.TIER_2_REVIEW),
        "suppressed_count": len(suppressed),
        "noise_hidden_count": noise_hidden,
        "test_paths": dict(scan_result.test_paths),
        "gate": gate_res.model_dump(),
        "findings": [f.model_dump(mode="json") for f in confirmed],
    }

    if cbom_out:
        cbom = build_cbom(detail)
        _write_or_echo(json.dumps(cbom, indent=2) + "\n", cbom_out)

    if markdown_summary:
        pr_md = _build_pr_markdown_summary(
            findings=active_findings,
            readiness_score=readiness,
            suppressed_count=len(suppressed),
            violations=gate_res.violations,
            compliance_profile=policy.compliance_profile,
            is_diff=is_diff,
            policy_warning=policy_changed_warning,
        )
        _write_or_echo(pr_md, markdown_summary)

    if metrics_out:
        _write_or_echo(json.dumps(json_payload, indent=2) + "\n", metrics_out)

    if out_format == "sarif":
        sarif_doc = _truncate_sarif(build_sarif(active_findings, repo_url=repo_url), max_sarif_results)
        rendered = json.dumps(sarif_doc, indent=2) + "\n"
    elif out_format == "json":
        rendered = json.dumps(json_payload, indent=2) + "\n"
    elif out_format == "markdown":
        deps = audit_repo_dependencies("cli", str(root))
        rendered = str(build_executive_report(detail, dep_audit=deps)["markdown"])
    else:
        rendered = _format_table(
            findings=active_findings,
            readiness_score=readiness,
            suppressed_count=len(suppressed),
            violations=gate_res.violations,
            compliance_profile=policy.compliance_profile,
            noise_hidden_count=noise_hidden,
        )

    _write_or_echo(rendered, out_path)
    if not gate_res.passed:
        if out_path or out_format != "table":  # the table on screen already lists them
            click.echo("Policy gate failed:", err=True)
            for violation in gate_res.violations:
                click.echo(f"  - {violation}", err=True)
        raise click.exceptions.Exit(1)


def _resolve_writable_repo_file(root: Path, rel_path: str) -> Path | None:
    """Resolve ``rel_path`` strictly inside ``root`` and refuse any symlink or path escape."""
    if not rel_path or "\x00" in rel_path:
        return None
    normalized = rel_path.replace("\\", "/")
    if Path(rel_path).is_absolute() or normalized.startswith("/"):
        return None
    parts = [p for p in normalized.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return None

    cursor = root
    for part in parts:
        cursor = cursor / part
        try:
            if cursor.is_symlink():
                return None
        except OSError:
            return None

    try:
        resolved = safe_resolve_path(root, "/".join(parts))
        if resolved.is_symlink() or not resolved.is_file():
            return None
        return resolved
    except (OSError, ValueError):
        return None


def _verif_to_dict(verif: Any) -> dict[str, Any]:
    if isinstance(verif, dict):
        return dict(verif)
    if hasattr(verif, "model_dump"):
        return verif.model_dump()
    return {}


@cli.command("fix")
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--tier1/--no-tier1", default=True, help="Apply deterministic Tier-1 upgrades (Tier-2 is never auto-applied).")
@click.option("--verify/--no-verify", default=True, help="Run syntax + re-scan verification before committing edits.")
@click.option("--dry-run", is_flag=True, default=False, help="Verify candidate patches without modifying files on disk.")
@click.option("--config", "config_path", default=None, help="Path to quantumpatch.yaml policy config.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit JSON summary.")
@click.option("--sandbox", is_flag=True, default=False,
              help="After fixing, build / typecheck / test in a network-less Docker sandbox; undo fixes that break it.")
def fix_cmd(
    path: Path,
    tier1: bool,
    verify: bool,
    dry_run: bool,
    config_path: str | None,
    as_json: bool,
    sandbox: bool,
) -> None:
    """Apply verified deterministic Tier-1 PQC upgrades in a local workspace."""
    root = path.resolve()
    try:
        policy = load_policy(root, config_path=config_path)
    except Exception as exc:
        raise click.ClickException(str(exc)) from exc

    scan_res = scan_repo_detailed(root, max_candidates=10_000, per_algorithm_cap=10_000)
    raw_findings, _noise_hidden = _candidates_to_findings("cli", scan_res, include_noise=False)
    findings, _suppressed = apply_policy(raw_findings, policy)
    before_score = compute_readiness_score(findings, exclude_verified_fixes=True)

    if not tier1:
        click.echo("Tier-1 auto-fix skipped (--no-tier1). Tier-2 asymmetric migrations are review-only.")
        return

    updated_findings: list[Finding] = []
    results_summary: list[dict[str, Any]] = []
    staged_texts: dict[str, str] = {}
    originals: dict[str, bytes] = {}  # file bytes before any fix, to undo what the sandbox rejects

    for f in findings:
        if not f.is_false_positive and f.data_impact in {"stored", "external"}:
            # Tier 2c: the swap would break existing data or another system. Say why, with the migration plan.
            updated_findings.append(f)
            results_summary.append(
                {
                    "file_path": f.file_path,
                    "line_start": f.line_start,
                    "algorithm": f.algorithm,
                    "status": "declined",
                    "reason": f"Tier-2c, existing data depends on it: {f.data_impact_reason}",
                    "migration_plan": f.data_impact_plan,
                }
            )
            continue
        if f.is_false_positive or f.fix_tier != FixTier.TIER_1_AUTO:
            updated_findings.append(f)
            continue

        target_file = _resolve_writable_repo_file(root, f.file_path)
        if target_file is None:
            updated_findings.append(f)
            results_summary.append(
                {
                    "file_path": f.file_path,
                    "line_start": f.line_start,
                    "algorithm": f.algorithm,
                    "status": "skipped_unsafe_path",
                    "reason": "Refused to modify symlink, missing file, or path outside workspace root.",
                }
            )
            continue

        cur_text = staged_texts.get(f.file_path)
        if cur_text is None:
            originals.setdefault(f.file_path, target_file.read_bytes())
            cur_text = target_file.read_text(encoding="utf-8", errors="replace")

        cm = codemod_fix(
            cur_text,
            algorithm=f.algorithm,
            language=f.language,
            line_start=f.line_start,
            line_end=f.line_end,
            file_path=f.file_path,
            fingerprint=f.fingerprint,
            repo_root=root,
        )
        if not cm.applied or cm.content == cur_text:
            updated_findings.append(f)
            results_summary.append(
                {
                    "file_path": f.file_path,
                    "line_start": f.line_start,
                    "algorithm": f.algorithm,
                    "status": "declined" if cm.reason else "no_codemod",
                    "reason": cm.reason,
                    **({"migration_plan": cm.migration_plan} if cm.migration_plan else {}),
                }
            )
            continue

        patched_text = cm.content
        if verify:
            outcome = asyncio.run(verify_patch(root, f, patched_text, apply=(not dry_run)))
            passed = outcome.passed
            if passed:
                staged_texts[f.file_path] = patched_text
            updated_findings.append(
                f.model_copy(
                    update={
                        "patch_diff": outcome.patch_diff,
                        "verification_json": outcome.verification,
                    }
                )
            )
            status_label = ("dry_run_verified" if dry_run else "applied") if passed else "failed"
            results_summary.append(
                {
                    "file_path": f.file_path,
                    "line_start": f.line_start,
                    "algorithm": f.algorithm,
                    "status": status_label,
                    "rule": cm.rule,
                    "summary": cm.summary,
                    "syntax_ok": outcome.verification.syntax_ok,
                    "rescan_clean": outcome.verification.rescan_clean,
                    "errors": outcome.verification.errors,
                }
            )
        else:
            if not dry_run:
                target_file.write_text(patched_text, encoding="utf-8")
            staged_texts[f.file_path] = patched_text
            updated_findings.append(f)
            results_summary.append(
                {
                    "file_path": f.file_path,
                    "line_start": f.line_start,
                    "algorithm": f.algorithm,
                    "status": "dry_run_unverified" if dry_run else "applied_unverified",
                    "rule": cm.rule,
                    "summary": cm.summary,
                }
            )

    sandbox_report: dict[str, Any] | None = None
    if sandbox:
        sandbox_report, updated_findings = _sandbox_fixed_files(root, dry_run, originals, results_summary,
                                                                updated_findings)

    after_score = compute_readiness_score(updated_findings, exclude_verified_fixes=True)
    if as_json:
        click.echo(
            json.dumps(
                {
                    "before_score": before_score,
                    "after_score": after_score,
                    "dry_run": dry_run,
                    "fixes": results_summary,
                    **({"sandbox": sandbox_report} if sandbox_report is not None else {}),
                },
                indent=2,
            )
        )
        return

    click.echo(f"Readiness Score: {before_score:.1f} -> {after_score:.1f} ({'dry-run' if dry_run else 'applied'})")
    if sandbox_report is not None:
        click.echo(f"Sandbox: {sandbox_report['status']} — {sandbox_report['reason']}")
    for item in results_summary:
        reason = f" — {item['reason']}" if item.get("reason") else ""
        click.echo(f"  [{item['status']}] {item['file_path']}:{item.get('line_start', 1)} ({item['algorithm']}){reason}")
        if item.get("migration_plan"):
            click.echo(f"      Migration plan: {item['migration_plan']}")


def _sandbox_fixed_files(root: Path, dry_run: bool, originals: dict[str, bytes], results: list[dict[str, Any]],
                         findings: list[Finding]) -> tuple[dict[str, Any], list[Finding]]:
    """Run the network-less sandbox over the fixed files; undo the fixes in files a regression names
    (or all of them when none is named)."""
    applied = sorted({i["file_path"] for i in results if i["status"] in {"applied", "applied_unverified"}})
    if dry_run:
        return {"status": "skipped", "reason": "--dry-run writes nothing to build", "checks": []}, findings
    if not applied:
        return {"status": "skipped", "reason": "no fixes were applied", "checks": []}, findings
    try:
        report = run_sandbox(root, applied)
    except Exception as exc:  # noqa: BLE001
        return {"status": "unavailable", "reason": f"sandbox failed to run: {exc}", "checks": []}, findings
    if report.status == "failed":
        named = {f for f in applied if any(f in r.output for r in report.regressions)} or set(applied)
        for rel in named:
            rollback_target = _resolve_writable_repo_file(root, rel)
            if rollback_target is not None and rel in originals:
                rollback_target.write_bytes(originals[rel])
        for item in results:
            if item["file_path"] in named and item["status"] in {"applied", "applied_unverified"}:
                item["status"] = "reverted_by_sandbox"
                item["reason"] = report.reason
        findings = [
            f.model_copy(
                update={
                    "verification_json": {
                        **_verif_to_dict(f.verification_json),
                        "reverted": True,
                        "sandbox": "failed",
                        "sandbox_ok": False,
                    }
                }
            )
            if f.file_path in named and (f.patch_diff or f.verification_json is not None)
            else f
            for f in findings
        ]
    return report.to_dict(), findings


@cli.command("cbom")
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--out", "out_path", default=None, help="Output file path for CycloneDX 1.6 JSON.")
@click.option("--profile", type=click.Choice(["NIST_PQC", "CNSA_2_0", "EU_PQC"]), default="NIST_PQC")
@click.option("--shelf-life", type=click.IntRange(1, 50), default=10)
@click.option("--repo-url", default="")
@click.option("--include-noise", is_flag=True, default=False, help="Include likely_noise findings (hidden by default).")
@click.option("--validate", is_flag=True, default=False, help="Validate CycloneDX 1.6 required structure.")
def cbom_cmd(
    path: Path,
    out_path: str | None,
    profile: str,
    shelf_life: int,
    repo_url: str,
    include_noise: bool,
    validate: bool,
) -> None:
    """Export and optionally validate a CycloneDX 1.6 Cryptographic Bill of Materials."""
    root = path.resolve()
    scan_res = scan_repo_detailed(root, max_candidates=10_000, per_algorithm_cap=10_000)
    raw_findings, _noise_hidden = _candidates_to_findings("cli", scan_res, include_noise=include_noise)
    findings = rescore_findings(
        raw_findings,
        compliance_profile=profile,
        data_shelf_life_years=shelf_life,
    )
    score = compute_readiness_score(findings, exclude_verified_fixes=False)
    detail = _make_scan_detail("cli", root, repo_url, profile, shelf_life, findings, score)
    cbom = build_cbom(detail)

    if validate:
        errors = _validate_cbom_dict(cbom)
        if errors:
            raise click.ClickException("CBOM validation failed: " + "; ".join(errors))
        click.echo("CBOM structure is valid (CycloneDX 1.6)", err=True)

    _write_or_echo(json.dumps(cbom, indent=2) + "\n", out_path)


@cli.command("deps")
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit JSON output.")
def deps_cmd(path: Path, as_json: bool) -> None:
    """Audit cryptographic dependencies & lockfiles for PQC readiness."""
    root = path.resolve()
    audit = audit_repo_dependencies("cli", str(root))
    if as_json:
        click.echo(json.dumps(audit, indent=2))
        return

    s = audit["summary"]
    click.echo(
        f"Manifests: {len(audit['manifests_scanned'])} | Crypto Deps: {audit['total_crypto_deps']} "
        f"(pqc_ready={s['pqc_ready']}, hybrid_capable={s['hybrid_capable']}, "
        f"classical_only={s['classical_only']}, deprecated_unsafe={s['deprecated_unsafe']})"
    )
    for d in audit["dependencies"]:
        click.echo(f"  - {d['name']} ({d['version']}) [{d['pqc_status']}] in {d['manifest_file']}")


@cli.command("tls-probe")
@click.argument("domain")
@click.option("--port", type=int, default=443)
@click.option("--require-pqc", is_flag=True, default=False, help="Exit non-zero unless X25519MLKEM768 hybrid KEX is supported.")
@click.option("--no-legacy", is_flag=True, default=False, help="Exit non-zero if TLS 1.0 or TLS 1.1 is accepted.")
@click.option("--json", "as_json", is_flag=True, default=False, help="Emit JSON output.")
def tls_probe_cmd(domain: str, port: int, require_pqc: bool, no_legacy: bool, as_json: bool) -> None:
    """Probe a live endpoint for TLS 1.3 + X25519MLKEM768 hybrid key exchange."""
    try:
        result = probe_tls_sync(domain=domain, port=port)
    except TLSProbeError as exc:
        raise click.ClickException(f"{exc.code}: {exc.detail}") from exc

    raw = result.get("raw_json") or {}
    legacy = raw.get("legacy_versions") or {}
    has_legacy = bool(legacy.get("TLSv1.0") or legacy.get("TLSv1.1"))

    if as_json:
        click.echo(json.dumps(result, indent=2, default=str))
    else:
        click.echo(
            f"{result['domain']}:{result['port']} | TLS={result.get('tls_version')} | "
            f"PQC Hybrid={result.get('pqc_hybrid_supported')} ({result.get('negotiated_group')}) | "
            f"Cert={result.get('cert_algo')}"
        )
        if raw.get("verdict"):
            click.echo(f"Verdict: {raw['verdict']}")

    if require_pqc and not result.get("pqc_hybrid_supported"):
        raise click.exceptions.Exit(1)
    if no_legacy and has_legacy:
        raise click.exceptions.Exit(1)


@cli.command("init")
@click.argument("path", default=".", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--force", is_flag=True, default=False, help="Overwrite an existing quantumpatch.yaml.")
def init_cmd(path: Path, force: bool) -> None:
    """Create a starter `quantumpatch.yaml` policy-as-code file."""
    target = path.resolve() / "quantumpatch.yaml"
    if target.exists() and not force:
        raise click.ClickException(f"{target} already exists (pass --force to overwrite)")
    target.write_text(render_starter_policy_yaml(), encoding="utf-8")
    click.echo(f"Created {target}")


if __name__ == "__main__":
    cli()
