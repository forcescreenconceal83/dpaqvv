"""Tests for the quantumpatch CLI commands (scan, fix, cbom, deps, tls-probe, init)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from click.testing import CliRunner

from quantumpatch_cli.main import cli


def _make_sample_repo(root: Path) -> None:
    (root / "auth.py").write_text(
        "import hashlib\n\ndef token_digest(v: bytes) -> str:\n    return hashlib.md5(v).hexdigest()\n",
        encoding="utf-8",
    )
    (root / "asym.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
        encoding="utf-8",
    )
    (root / "requirements.txt").write_text("cryptography==42.0.0\npyjwt==2.8.0\n", encoding="utf-8")


def test_cli_init_scan_formats_and_policy_gates(tmp_path: Path) -> None:
    _make_sample_repo(tmp_path)
    runner = CliRunner()

    r_init = runner.invoke(cli, ["init", str(tmp_path)])
    assert r_init.exit_code == 0, r_init.output
    assert (tmp_path / "quantumpatch.yaml").is_file()

    sarif_file = tmp_path / "out.sarif"
    cbom_file = tmp_path / "out.cbom.json"
    md_file = tmp_path / "summary.md"

    r_sarif = runner.invoke(
        cli,
        [
            "scan",
            str(tmp_path),
            "--format",
            "sarif",
            "--out",
            str(sarif_file),
            "--cbom-out",
            str(cbom_file),
            "--markdown-summary",
            str(md_file),
            "--min-score",
            "0",
        ],
    )
    assert r_sarif.exit_code == 0, r_sarif.output
    sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
    cbom = json.loads(cbom_file.read_text(encoding="utf-8"))
    summary_md = md_file.read_text(encoding="utf-8")
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) >= 2
    assert cbom["specVersion"] == "1.6"
    assert "<!-- quantumpatch-pr-summary -->" in summary_md

    r_json = runner.invoke(cli, ["scan", str(tmp_path), "--format", "json", "--min-score", "0"])
    assert r_json.exit_code == 0, r_json.output
    data = json.loads(r_json.output)
    assert data["confirmed_count"] >= 2
    assert data["tier1_count"] >= 1
    assert data["tier2_count"] >= 1

    # Gate failure: --fail-on-tier1 must exit 1
    r_fail = runner.invoke(cli, ["scan", str(tmp_path), "--fail-on-tier1"])
    assert r_fail.exit_code == 1


def test_cli_scan_diff_mode(tmp_path: Path) -> None:
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True, capture_output=True)
    f = tmp_path / "old.py"
    f.write_text("import hashlib\nx = hashlib.sha1(b'x').hexdigest()\n", encoding="utf-8")
    subprocess.run(["git", "add", "old.py"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=tmp_path, check=True, capture_output=True)

    f.write_text(
        "import hashlib\nx = hashlib.sha1(b'x').hexdigest()\n\ny = hashlib.md5(b'y').hexdigest()\n",
        encoding="utf-8",
    )
    runner = CliRunner()
    res = runner.invoke(cli, ["scan", str(tmp_path), "--diff", "HEAD", "--format", "json"])
    assert res.exit_code == 0, res.output
    payload = json.loads(res.output)
    algos = [item["algorithm"] for item in payload["findings"]]
    assert algos == ["MD5"]


def test_cli_fix_cbom_deps_and_tls_probe(tmp_path: Path, monkeypatch) -> None:
    _make_sample_repo(tmp_path)
    runner = CliRunner()

    # Dry run does not mutate disk
    r_dry = runner.invoke(cli, ["fix", str(tmp_path), "--tier1", "--verify", "--dry-run", "--json"])
    assert r_dry.exit_code == 0, r_dry.output
    assert "hashlib.md5" in (tmp_path / "auth.py").read_text(encoding="utf-8")

    # Live verified fix updates Tier-1 (auth.py) and never touches Tier-2 (asym.py)
    asym_before = (tmp_path / "asym.py").read_text(encoding="utf-8")
    r_fix = runner.invoke(cli, ["fix", str(tmp_path), "--tier1", "--verify", "--json"])
    assert r_fix.exit_code == 0, r_fix.output
    fix_data = json.loads(r_fix.output)
    assert fix_data["after_score"] > fix_data["before_score"]
    assert "hashlib.sha256" in (tmp_path / "auth.py").read_text(encoding="utf-8")
    assert (tmp_path / "asym.py").read_text(encoding="utf-8") == asym_before

    cbom_out = tmp_path / "validated-cbom.json"
    r_cbom = runner.invoke(cli, ["cbom", str(tmp_path), "--validate", "--out", str(cbom_out)])
    assert r_cbom.exit_code == 0, r_cbom.output
    assert json.loads(cbom_out.read_text(encoding="utf-8"))["specVersion"] == "1.6"

    r_deps = runner.invoke(cli, ["deps", str(tmp_path), "--json"])
    assert r_deps.exit_code == 0, r_deps.output
    deps_data = json.loads(r_deps.output)
    assert deps_data["total_crypto_deps"] == 2

    monkeypatch.setattr(
        "quantumpatch_cli.main.probe_tls_sync",
        lambda domain, port=443: {
            "domain": domain,
            "port": port,
            "tls_version": "TLSv1.3",
            "cipher": "TLS_AES_256_GCM_SHA384",
            "cert_algo": "ECDSA P-256",
            "pqc_hybrid_supported": False,
            "negotiated_group": "x25519",
            "raw_json": {
                "legacy_versions": {"TLSv1.0": False, "TLSv1.1": False},
                "verdict": "TLS 1.3 classical",
            },
        },
    )
    r_tls_ok = runner.invoke(cli, ["tls-probe", "example.com", "--no-legacy", "--json"])
    assert r_tls_ok.exit_code == 0, r_tls_ok.output
    r_tls_req = runner.invoke(cli, ["tls-probe", "example.com", "--require-pqc"])
    assert r_tls_req.exit_code == 1


def test_cli_hides_likely_noise_by_default_and_reports_test_paths(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "import hashlib\ndef digest(b: bytes) -> str:\n    return hashlib.md5(b).hexdigest()\n",
        encoding="utf-8",
    )
    # Test file inside a pytest-configured directory triggers likely_noise and test_paths
    (tmp_path / "pytest.ini").write_text("[pytest]\ntestpaths = qa_suite\n", encoding="utf-8")
    qa_dir = tmp_path / "qa_suite"
    qa_dir.mkdir()
    (qa_dir / "check_hash.py").write_text(
        "import hashlib\ndef test_md5():\n    assert hashlib.md5(b'a').hexdigest()\n",
        encoding="utf-8",
    )

    runner = CliRunner()
    r_default = runner.invoke(cli, ["scan", str(tmp_path), "--format", "json", "--min-score", "0"])
    assert r_default.exit_code == 0, r_default.output
    default_data = json.loads(r_default.output)
    assert any(k.rstrip("/") == "qa_suite" for k in default_data["test_paths"])
    assert default_data["noise_hidden_count"] >= 1
    assert all(f["file_path"] == "app.py" for f in default_data["findings"])

    r_with_noise = runner.invoke(cli, ["scan", str(tmp_path), "--format", "json", "--include-noise", "--min-score", "0"])
    assert r_with_noise.exit_code == 0, r_with_noise.output
    noisy_data = json.loads(r_with_noise.output)
    assert noisy_data["noise_hidden_count"] == 0
    assert noisy_data["confirmed_count"] > default_data["confirmed_count"]


def test_cli_fix_uses_codemod_fix_and_declines_password_hash(tmp_path: Path) -> None:
    (tmp_path / "plain.py").write_text(
        "import hashlib\ndef checksum(data: bytes) -> str:\n    return hashlib.md5(data).hexdigest()\n",
        encoding="utf-8",
    )
    (tmp_path / "passwords.py").write_text(
        "import hashlib\ndef hash_password(password: str) -> str:\n    return hashlib.md5(password.encode()).hexdigest()\n",
        encoding="utf-8",
    )

    runner = CliRunner()
    res = runner.invoke(cli, ["fix", str(tmp_path), "--tier1", "--verify", "--json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    by_file = {item["file_path"]: item for item in data["fixes"]}

    assert by_file["plain.py"]["status"] == "applied"
    assert by_file["plain.py"]["rule"]
    assert "hashlib.sha256" in (tmp_path / "plain.py").read_text(encoding="utf-8")

    # Password hashing must be declined by codemod_fix with a clear reason, not swapped to SHA-256
    assert by_file["passwords.py"]["status"] == "declined"
    assert by_file["passwords.py"]["reason"]
    assert "Rehash on login" in by_file["passwords.py"]["migration_plan"]
    assert "hashlib.md5" in (tmp_path / "passwords.py").read_text(encoding="utf-8")


def test_cli_policy_gates_severity_wave_and_metrics_out(tmp_path: Path) -> None:
    # MD5 is Wave 1 / HIGH (not CRITICAL); RSA is Wave 2 / CRITICAL or HIGH
    (tmp_path / "hash_only.py").write_text(
        "import hashlib\ndef digest(v: bytes) -> str:\n    return hashlib.md5(v).hexdigest()\n",
        encoding="utf-8",
    )
    runner = CliRunner()
    sarif_out = tmp_path / "out.sarif"
    metrics_out = tmp_path / "metrics.json"
    summary_out = tmp_path / "summary.md"

    # Single-pass scan with --metrics-out + --fail-on-severity high must fail and still write all files
    r_high = runner.invoke(
        cli,
        [
            "scan",
            str(tmp_path),
            "--format",
            "sarif",
            "--out",
            str(sarif_out),
            "--metrics-out",
            str(metrics_out),
            "--markdown-summary",
            str(summary_out),
            "--min-score",
            "0",
            "--fail-on-severity",
            "high",
        ],
    )
    assert r_high.exit_code == 1
    assert sarif_out.is_file()
    metrics = json.loads(metrics_out.read_text(encoding="utf-8"))
    assert metrics["gate"]["passed"] is False
    assert any("fail_on_severity=high" in v for v in metrics["gate"]["violations"])
    assert "FAIL" in summary_out.read_text(encoding="utf-8")

    # --fail-on-severity critical passes when only HIGH findings exist
    r_crit = runner.invoke(
        cli,
        ["scan", str(tmp_path), "--format", "json", "--min-score", "0", "--fail-on-severity", "critical"],
    )
    assert r_crit.exit_code == 0, r_crit.output
    assert json.loads(r_crit.stdout)["gate"]["passed"] is True

    # --fail-on-wave 1 fails on Wave 1 MD5
    r_wave1 = runner.invoke(
        cli,
        ["scan", str(tmp_path), "--format", "json", "--min-score", "0", "--fail-on-wave", "1"],
    )
    assert r_wave1.exit_code == 1
    wave1_data = json.loads(r_wave1.stdout)
    assert any("fail_on_wave=1" in v for v in wave1_data["gate"]["violations"])

    # With only a Wave 2 finding (RSA), --fail-on-wave 1 passes while --fail-on-wave 2 fails
    (tmp_path / "hash_only.py").unlink()
    (tmp_path / "rsa_only.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
        encoding="utf-8",
    )
    r_w1_rsa = runner.invoke(
        cli,
        ["scan", str(tmp_path), "--format", "json", "--min-score", "0", "--fail-on-wave", "1"],
    )
    assert r_w1_rsa.exit_code == 0, r_w1_rsa.output

    r_w2_rsa = runner.invoke(
        cli,
        ["scan", str(tmp_path), "--format", "json", "--min-score", "0", "--fail-on-wave", "2"],
    )
    assert r_w2_rsa.exit_code == 1
    assert any("fail_on_wave=2" in v for v in json.loads(r_w2_rsa.stdout)["gate"]["violations"])


def test_cli_sarif_and_pr_comment_truncation_and_sanitization() -> None:
    from quantumpatch_engine import Finding, FixTier, Severity, build_sarif
    from quantumpatch_cli.main import MAX_PR_SUMMARY_CHARS, _build_pr_markdown_summary, _truncate_sarif

    findings = [
        Finding(
            id=f"f-{i}",
            scan_id="cli",
            file_path=f"src/dir_{i}|injected\nheading/mod_{i}.py",
            line_start=i + 1,
            line_end=i + 1,
            language="python",
            algorithm="MD5",
            standard_ref="NIST FIPS 180-4",
            severity=Severity.HIGH,
            fix_tier=FixTier.TIER_1_AUTO,
            recommended_target="SHA-256",
            migration_wave=1,
            risk_score=7.5,
        )
        for i in range(6_000)
    ]

    # SARIF caps at 5,000 results with clear truncation metadata
    sarif = _truncate_sarif(build_sarif(findings), 5_000)
    run = sarif["runs"][0]
    assert len(run["results"]) == 5_000
    assert run["properties"]["truncated"] is True
    assert run["properties"]["total_results"] == 6_000
    assert run["properties"]["omitted_results"] == 1_000
    assert "truncated" in run["properties"]["truncation_note"].lower()

    # PR summary stays well below GitHub's 65,536-char limit, notes omitted rows, sanitizes pipes/newlines,
    # and renders policy-change warnings cleanly.
    md = _build_pr_markdown_summary(
        findings=findings,
        readiness_score=10.0,
        suppressed_count=0,
        violations=[f"Violation {i}: " + ("x" * 200) for i in range(500)],
        compliance_profile="NIST_PQC",
        is_diff=True,
        policy_warning="PR modified quantumpatch.yaml (gates/suppressions/tier2); base policy enforced.",
    )
    assert len(md) <= MAX_PR_SUMMARY_CHARS < 65_536
    assert "Policy Review Required" in md
    assert "omitted" in md
    assert "Comment truncated" in md
    assert "\nheading/" not in md


def test_cli_scan_accepts_dash_prefixed_path_after_double_dash(tmp_path: Path) -> None:
    weird = tmp_path / "-weird-repo"
    weird.mkdir()
    (weird / "app.py").write_text("import hashlib\nx = hashlib.md5(b'a').hexdigest()\n", encoding="utf-8")

    runner = CliRunner()
    res = runner.invoke(cli, ["scan", "--format", "json", "--min-score", "0", "--", str(weird)])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["confirmed_count"] == 1
    assert data["findings"][0]["algorithm"] == "MD5"


def test_cli_fix_sandbox_undoes_fixes_that_break_the_build(tmp_path: Path, monkeypatch) -> None:
    from quantumpatch_engine.sandbox import CheckRun, SandboxReport

    from quantumpatch_cli import main

    original = b"import hashlib\r\ndef checksum(data: bytes) -> str:\r\n    return hashlib.md5(data).hexdigest()\r\n"
    (tmp_path / "plain.py").write_bytes(original)
    seen: list[list[str]] = []

    def broken(root, changed, **_):
        seen.append(changed)
        return SandboxReport("failed", "the patch breaks python-compile",
                             [CheckRun("python-compile", "build", "failed", 1, "plain.py: error", 0)])

    monkeypatch.setattr(main, "run_sandbox", broken)
    res = CliRunner().invoke(cli, ["fix", str(tmp_path), "--sandbox", "--json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert seen == [["plain.py"]] and data["sandbox"]["status"] == "failed"
    assert data["fixes"][0]["status"] == "reverted_by_sandbox"
    assert (tmp_path / "plain.py").read_bytes() == original           # byte for byte, line endings included
    assert data["after_score"] == data["before_score"]

    monkeypatch.setattr(main, "run_sandbox", lambda root, changed, **_: SandboxReport("passed", "1 of 1 checks passed"))
    data = json.loads(CliRunner().invoke(cli, ["fix", str(tmp_path), "--sandbox", "--json"]).output)
    assert data["sandbox"]["status"] == "passed" and data["fixes"][0]["status"] == "applied"
    assert b"hashlib.sha256" in (tmp_path / "plain.py").read_bytes()

    data = json.loads(CliRunner().invoke(cli, ["fix", str(tmp_path), "--sandbox", "--dry-run", "--json"]).output)
    assert data["sandbox"]["status"] == "skipped"


def test_cli_fix_refuses_symlinks_and_paths_outside_root(tmp_path: Path, monkeypatch) -> None:
    from quantumpatch_engine import Finding, FixTier, Severity
    from quantumpatch_cli import main

    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()

    outside_file = outside / "secret.py"
    outside_original = "import hashlib\ndef digest(v: bytes) -> str:\n    return hashlib.md5(v).hexdigest()\n"
    outside_file.write_text(outside_original, encoding="utf-8")

    # Also create an in-repo file and test both traversal strings and symlink targets
    in_repo = repo / "safe.py"
    in_repo.write_text(outside_original, encoding="utf-8")

    symlink_created = False
    link = repo / "escape.py"
    try:
        link.symlink_to(outside_file)
        symlink_created = True
    except OSError:
        symlink_created = False

    fake_findings = [
        Finding(
            id="f-escape",
            scan_id="cli",
            file_path="../outside/secret.py",
            line_start=3,
            line_end=3,
            language="python",
            algorithm="MD5",
            standard_ref="NIST FIPS 180-4",
            severity=Severity.HIGH,
            fix_tier=FixTier.TIER_1_AUTO,
            recommended_target="SHA-256",
        ),
        Finding(
            id="f-abs",
            scan_id="cli",
            file_path=str(outside_file),
            line_start=3,
            line_end=3,
            language="python",
            algorithm="MD5",
            standard_ref="NIST FIPS 180-4",
            severity=Severity.HIGH,
            fix_tier=FixTier.TIER_1_AUTO,
            recommended_target="SHA-256",
        ),
        Finding(
            id="f-link",
            scan_id="cli",
            file_path="escape.py" if symlink_created else "safe.py",
            line_start=3,
            line_end=3,
            language="python",
            algorithm="MD5",
            standard_ref="NIST FIPS 180-4",
            severity=Severity.HIGH,
            fix_tier=FixTier.TIER_1_AUTO,
            recommended_target="SHA-256",
        ),
    ]

    if not symlink_created:
        real_is_symlink = Path.is_symlink
        monkeypatch.setattr(
            Path,
            "is_symlink",
            lambda self: True if self.name == "safe.py" else real_is_symlink(self),
        )

    monkeypatch.setattr(main, "_candidates_to_findings", lambda *a, **kw: (fake_findings, 0))

    # Even with --no-verify (direct write path), none of the unsafe paths may be modified
    res = CliRunner().invoke(cli, ["fix", str(repo), "--no-verify", "--json"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert len(data["fixes"]) == 3
    assert all(item["status"] == "skipped_unsafe_path" for item in data["fixes"])
    assert outside_file.read_text(encoding="utf-8") == outside_original
    assert in_repo.read_text(encoding="utf-8") == outside_original


def test_cli_fix_sandbox_handles_missing_and_broken_docker(tmp_path: Path, monkeypatch) -> None:
    from quantumpatch_engine import SandboxReport
    from quantumpatch_cli import main

    original = "import hashlib\ndef checksum(data: bytes) -> str:\n    return hashlib.md5(data).hexdigest()\n"
    target = tmp_path / "plain.py"

    # 1. Missing Docker -> sandbox reports "unavailable", CLI exits 0 cleanly
    target.write_text(original, encoding="utf-8")
    monkeypatch.setattr(
        main,
        "run_sandbox",
        lambda root, changed, **_: SandboxReport("unavailable", "docker is not installed"),
    )
    res_missing = CliRunner().invoke(cli, ["fix", str(tmp_path), "--sandbox", "--json"])
    assert res_missing.exit_code == 0, res_missing.output
    data_missing = json.loads(res_missing.output)
    assert data_missing["sandbox"]["status"] == "unavailable"
    assert "not installed" in data_missing["sandbox"]["reason"]

    # 2. Broken Docker raising an exception -> caught cleanly, no traceback, exit 0
    target.write_text(original, encoding="utf-8")

    def _boom(root, changed, **_):
        raise OSError("permission denied connecting to docker socket")

    monkeypatch.setattr(main, "run_sandbox", _boom)
    res_broken = CliRunner().invoke(cli, ["fix", str(tmp_path), "--sandbox", "--json"])
    assert res_broken.exit_code == 0, res_broken.output
    data_broken = json.loads(res_broken.output)
    assert data_broken["sandbox"]["status"] == "unavailable"
    assert "sandbox failed to run" in data_broken["sandbox"]["reason"]

    # 3. --no-verify --sandbox rollback does not crash when verification_json is None
    target.write_text(original, encoding="utf-8")
    monkeypatch.setattr(
        main,
        "run_sandbox",
        lambda root, changed, **_: SandboxReport("failed", "regression in plain.py"),
    )
    res_noverify = CliRunner().invoke(cli, ["fix", str(tmp_path), "--no-verify", "--sandbox", "--json"])
    assert res_noverify.exit_code == 0, res_noverify.output
    data_noverify = json.loads(res_noverify.output)
    assert data_noverify["fixes"][0]["status"] == "reverted_by_sandbox"
    assert target.read_text(encoding="utf-8") == original


def test_cli_labels_tier2_classes_with_their_stage() -> None:
    from quantumpatch_engine import Finding, FixTier, Severity
    from quantumpatch_cli.main import _build_pr_markdown_summary, _tier_name

    def finding(tier2_class: str, tier: FixTier = FixTier.TIER_2_REVIEW) -> Finding:
        return Finding(id=tier2_class or tier.value, scan_id="cli", file_path="a.go", line_start=1, line_end=1,
                       language="go", algorithm="Ed25519", severity=Severity.HIGH, fix_tier=tier,
                       recommended_target="ML-DSA", tier2_class=tier2_class)

    names = {c: _tier_name(finding(c)) for c in ("config", "in_repo", "cross_boundary", "")}
    assert names == {"config": "tier_2a (preview)", "in_repo": "tier_2b (beta)", "cross_boundary": "tier_2c",
                     "": "tier_2_review"}
    assert _tier_name(finding("", FixTier.TIER_1_AUTO)) == "tier_1_auto"

    def summary(*findings: Finding) -> str:
        return _build_pr_markdown_summary(list(findings), 50.0, 0, [], "NIST_PQC", False)

    beta = summary(finding("in_repo"))
    assert "`tier_2b (beta)`" in beta and "an AI writes the change" in beta and "tier2_feedback.yml" in beta
    assert "Tier 2a is a preview" not in beta                       # only the labels that appear are explained
    assert "tier2_feedback.yml" not in summary(finding(""), finding("cross_boundary"))


def test_cli_scan_table_explains_a_preview_finding(tmp_path: Path) -> None:
    (tmp_path / "nginx.conf").write_text(
        "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519:prime256v1;\n}\n")
    out = CliRunner().invoke(cli, ["scan", str(tmp_path)]).output
    row = next(line for line in out.splitlines() if "nginx.conf:4" in line)
    header = next(line for line in out.splitlines() if line.startswith("WAVE"))
    assert "tier_2a (preview)" in row and row.index("ECDH") == header.index("ALGORITHM")   # columns still line up
    assert "Tier 2a is a preview" in out and "Tier 2b is in beta" not in out


def test_cli_says_why_it_failed_when_the_report_goes_to_a_file(tmp_path: Path) -> None:
    _make_sample_repo(tmp_path)
    out = tmp_path / "r.sarif"
    res = CliRunner().invoke(cli, ["scan", str(tmp_path), "--format", "sarif", "--out", str(out), "--fail-on-tier1"])
    assert res.exit_code == 1 and res.stdout == ""
    assert f"Wrote {out}" in res.stderr and "Policy gate failed:" in res.stderr and "  - " in res.stderr
    to_screen = CliRunner().invoke(cli, ["scan", str(tmp_path), "--format", "json", "--fail-on-tier1"])
    assert json.loads(to_screen.stdout)["gate"]["passed"] is False      # stdout stays pure JSON
    assert "Policy gate failed:" in to_screen.stderr
    table = CliRunner().invoke(cli, ["scan", str(tmp_path), "--fail-on-tier1"])
    assert table.exit_code == 1 and "Policy Gate Violations:" in table.stdout and table.stderr == ""   # not said twice


def test_cli_cbom_of_a_local_folder_has_no_invented_address(tmp_path: Path) -> None:
    repo = tmp_path / "shop"
    repo.mkdir()
    _make_sample_repo(repo)
    for args in (["scan", str(repo), "--cbom-out", str(tmp_path / "c.json")], ["cbom", str(repo), "--out", str(tmp_path / "c.json"), "--validate"]):
        res = CliRunner().invoke(cli, args)
        component = json.loads((tmp_path / "c.json").read_text())["metadata"]["component"]
        assert component["name"] == "shop" and "externalReferences" not in component, args
    assert "CBOM structure is valid" in res.stderr
