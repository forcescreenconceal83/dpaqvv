"""LangGraph Graph 1 — Scan & Plan Pipeline (POST /api/scans).

Flow: recon_node -> scanner_node -> analyst_node (Sem=4) -> planner_node
"""

from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from collections.abc import Callable
from typing import Any

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage
from langgraph.graph import END, START, StateGraph
from quantumpatch_engine import ALGOS
from quantumpatch_engine.cbom import generate_cbom
from quantumpatch_engine.llm import ANALYST_SYSTEM_PROMPT, CostTelemetry, LLMRouter
from quantumpatch_engine.scanner import clone_repo, scan_repo, validate_github_repo_url
from quantumpatch_engine.schemas import (
    Finding,
    FixTier,
    ScanStatus,
    Severity,
    TraceEventType,
)
from quantumpatch_engine.scoring import (
    compute_readiness_score,
    compute_scan_metrics,
    rescore_findings,
)
from quantumpatch_engine.tools import (
    ANALYST_TOOL_SCHEMAS,
    build_unified_diff,
    dispatch_tool,
    read_file_lines,
    read_manifest,
    safe_resolve_path,
    wrap_untrusted,
)

from app.db import (
    apply_suppressions_to_findings,
    emit_event,
    get_scan_tenant_meta,
    list_active_suppressions,
    save_findings,
    update_scan,
)
from app.graphs.state import CandidateFinding, ScanGraphState
from app.graphs.triage import ai_triage_limit, carry_over, plan_triage
from app.llm_access import llm_for_scan


def _content_to_text(content: Any) -> str:
    """Normalize plain str or OpenAI/Gemini multi-part list content blocks into text."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict):
                if "text" in block:
                    parts.append(str(block["text"]))
                elif "content" in block:
                    parts.append(str(block["content"]))
        return "\n".join(parts)
    return str(content)


def _extract_json_object(text: str) -> dict[str, Any] | None:
    """Robustly extract a JSON object from LLM output (with or without markdown fences)."""
    if not text:
        return None
    cleaned = text.strip()
    cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end != -1 and end > start:
        try:
            parsed = json.loads(cleaned[start : end + 1])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            return None
    return None


_BLOCKING_IMPACTS = {"stored", "external"}


def _data_impact(candidate: dict) -> dict[str, object]:
    """The engine's data-impact (stateful.py) and Tier-2 (tier2.py) fields for a candidate."""
    out: dict = {k: str(candidate.get(k) or "") for k in ("data_impact", "data_impact_reason", "data_impact_plan",
                                                        "tier2_class", "tier2_reason")}
    out["tier2_preconditions"] = list(candidate.get("tier2_preconditions") or [])
    return out


def _guard_data_impact(candidate: dict, fix_tier: FixTier) -> FixTier:
    """Tier-2c guardrail: a swap that would break stored or external data is never Tier-1, whatever the
    algorithm table or the LLM says."""
    if str(candidate.get("data_impact") or "") in _BLOCKING_IMPACTS:
        return FixTier.TIER_2_REVIEW
    return fix_tier


def _default_matrix_metadata(algorithm: str, fix_tier_hint: str = "") -> tuple[FixTier, str, str]:
    """Return (fix_tier, standard_ref, recommended_target) aligned with the locked crypto matrix.

    Algorithms the scanner reports come from the engine catalog (ALGOS); the keyword rules below
    only cover other names (e.g. ones an LLM writes freely).
    """
    info = ALGOS.get(algorithm)
    if info is not None:
        return (FixTier(info.fix_tier), info.standard_ref, info.recommended_target)
    alg = algorithm.upper()
    if any(tok in alg for tok in ("RSA", "DH", "ECDH")):
        if "JWT" in alg or "RS256" in alg or "SIGN" in alg:
            return (FixTier.TIER_2_REVIEW, "NIST FIPS 204", "ML-DSA-65 / ML-DSA-87 (FIPS 204)")
        return (FixTier.TIER_2_REVIEW, "NIST FIPS 203", "ML-KEM-768 / Hybrid X25519MLKEM768 (FIPS 203)")
    if any(tok in alg for tok in ("ECDSA", "DSA", "ES256", "JWT", "X.509", "X509")):
        return (FixTier.TIER_2_REVIEW, "NIST FIPS 204", "ML-DSA-65 / SLH-DSA (FIPS 204/205)")
    if any(tok in alg for tok in ("TLS", "SSL")):
        return (FixTier.TIER_1_AUTO, "RFC 8446 / NIST FIPS 203", "TLS 1.3 + X25519MLKEM768")
    if any(tok in alg for tok in ("DES", "3DES", "RC4", "AES-128", "ECB")):
        return (FixTier.TIER_1_AUTO, "NIST SP 800-38D", "AES-256-GCM")
    if any(tok in alg for tok in ("MD5", "SHA-1", "SHA1", "SHA-224", "KDF", "PRNG")):
        return (FixTier.TIER_1_AUTO, "NIST FIPS 180-4 / SP 800-131A", "SHA-256 / SHA-384 (or Argon2id for passwords)")
    tier = FixTier.TIER_1_AUTO if fix_tier_hint == FixTier.TIER_1_AUTO.value else FixTier.TIER_2_REVIEW
    return (tier, "NIST PQC", "NIST PQC Compliant Algorithm")


def _deterministic_preview_patch(repo_local_path: str, finding: Finding) -> str:
    """Create a guaranteed valid difflib.unified_diff preview so diff2html always renders."""
    try:
        target = safe_resolve_path(repo_local_path, finding.file_path)
        if not target.is_file():
            return ""
        orig = target.read_text(encoding="utf-8", errors="replace")
    except Exception:
        return ""

    updated = orig
    alg = finding.algorithm.upper()
    if "MD5" in alg:
        updated = re.sub(r"\bhashlib\.md5\b", "hashlib.sha256", updated)
        updated = re.sub(r"createHash\(\s*['\"]md5['\"]\s*\)", "createHash('sha256')", updated, flags=re.IGNORECASE)
        updated = re.sub(r"hashlib\.new\(\s*['\"]md5['\"]", "hashlib.new('sha256'", updated, flags=re.IGNORECASE)
        updated = re.sub(r"CryptoJS\.MD5\b", "CryptoJS.SHA256", updated)
    elif "SHA-1" in alg or "SHA1" in alg:
        updated = re.sub(r"\bhashlib\.sha1\b", "hashlib.sha256", updated)
        updated = re.sub(r"createHash\(\s*['\"]sha1['\"]\s*\)", "createHash('sha256')", updated, flags=re.IGNORECASE)
        updated = re.sub(r"hashlib\.new\(\s*['\"]sha-?1['\"]", "hashlib.new('sha256'", updated, flags=re.IGNORECASE)
        updated = re.sub(r"CryptoJS\.SHA1\b", "CryptoJS.SHA256", updated)
    elif "TLS" in alg:
        updated = re.sub(r"PROTOCOL_TLSv1(?:_1|_2)?", "PROTOCOL_TLS_CLIENT", updated)
        updated = re.sub(r"TLSv1(?:\.0|\.1|\.2)?", "TLSv1.3", updated)
    elif "AES-128" in alg:
        updated = re.sub(r"aes-128-(cbc|ecb|ctr|gcm)", "aes-256-gcm", updated, flags=re.IGNORECASE)
        updated = re.sub(r"AES\.MODE_ECB", "AES.MODE_GCM", updated)

    if updated == orig:
        # Concrete language-aware Tier-2 NIST FIPS 203/204 PQC migration diff (review-only; never auto-applied)
        lines = orig.splitlines(keepends=True)
        idx = max(0, min(len(lines) - 1, finding.line_start - 1))
        if lines:
            lang = (finding.language or "").lower()
            target_line = lines[idx]
            indent = re.match(r"^(\s*)", target_line).group(1) if target_line else ""
            is_js = lang in ("javascript", "typescript")
            is_go = lang == "go"
            is_java = lang in ("java", "kotlin")

            if "JWT" in alg or "RS256" in alg or "ES256" in alg:
                if is_js:
                    replacement = [
                        f"{indent}// NIST FIPS 204 (ML-DSA-65): replace classical {finding.algorithm} JWS with PQC signature\n",
                        f"{indent}// const {{ ml_dsa65 }} = require('@noble/post-quantum/ml-dsa');\n",
                        f"{indent}// const signature = ml_dsa65.sign(pqcPrivateKey, Buffer.from(signingInput));\n",
                        f"{indent}{target_line.lstrip()}",
                    ]
                else:
                    replacement = [
                        f"{indent}# NIST FIPS 204 (ML-DSA-65): transition {finding.algorithm} -> ML-DSA-65 JWS (draft-ietf-cose-dilithium)\n",
                        f"{indent}# import oqs  # liboqs-python >=0.10.0\n",
                        f"{indent}# with oqs.Signature('ML-DSA-65', secret_key=pqc_signing_key) as signer:\n",
                        f"{indent}#     pqc_token_sig = signer.sign(signing_input)\n",
                        f"{indent}{target_line.lstrip()}",
                    ]
            elif any(tok in alg for tok in ("ECDSA", "DSA", "ED25519", "SIGNATURE")):
                if is_js:
                    replacement = [
                        f"{indent}// NIST FIPS 204 (ML-DSA-65): migrate {finding.algorithm} signature -> ML-DSA-65\n",
                        f"{indent}// const {{ ml_dsa65 }} = require('@noble/post-quantum/ml-dsa');\n",
                        f"{indent}// const sig = ml_dsa65.sign(secretKey, payload);\n",
                        f"{indent}{target_line.lstrip()}",
                    ]
                elif is_go:
                    replacement = [
                        f"{indent}// NIST FIPS 204 (ML-DSA-65): replace {finding.algorithm} with hybrid/PQC ML-DSA-65 signer\n",
                        f"{indent}{target_line.lstrip()}",
                    ]
                else:
                    replacement = [
                        f"{indent}# NIST FIPS 204 (ML-DSA-65): migrate {finding.algorithm} signature -> ML-DSA-65\n",
                        f"{indent}# import oqs\n",
                        f"{indent}# with oqs.Signature('ML-DSA-65') as signer:\n",
                        f"{indent}#     public_key = signer.generate_keypair()\n",
                        f"{indent}#     signature = signer.sign(message)\n",
                        f"{indent}{target_line.lstrip()}",
                    ]
            else:
                # Asymmetric Key Exchange / RSA / ECDH / DH -> NIST FIPS 203 (ML-KEM-768 / Hybrid X25519MLKEM768)
                if is_js:
                    replacement = [
                        f"{indent}// NIST FIPS 203 (ML-KEM-768): replace classical {finding.algorithm} KEX with hybrid X25519MLKEM768\n",
                        f"{indent}// const {{ ml_kem768 }} = require('@noble/post-quantum/ml-kem');\n",
                        f"{indent}// const {{ cipherText, sharedSecret }} = ml_kem768.encapsulate(recipientPublicKey);\n",
                        f"{indent}{target_line.lstrip()}",
                    ]
                elif is_go:
                    replacement = [
                        f"{indent}// NIST FIPS 203 (Go 1.24+ crypto/mlkem): migrate {finding.algorithm} -> mlkem.NewEncapsulationKey768\n",
                        f"{indent}{target_line.lstrip()}",
                    ]
                elif is_java:
                    replacement = [
                        f"{indent}// NIST FIPS 203 (BouncyCastle >=1.79): migrate {finding.algorithm} -> KeyGenerator.getInstance(\"ML-KEM-768\", \"BC\")\n",
                        f"{indent}{target_line.lstrip()}",
                    ]
                else:
                    replacement = [
                        f"{indent}# NIST FIPS 203 (ML-KEM-768 / X25519MLKEM768): replace Shor-vulnerable {finding.algorithm}\n",
                        f"{indent}# import oqs  # liboqs-python >=0.10.0\n",
                        f"{indent}# with oqs.KeyEncapsulation('ML-KEM-768') as kem:\n",
                        f"{indent}#     pqc_public_key = kem.generate_keypair()\n",
                        f"{indent}#     ciphertext, shared_secret = kem.encap_secret(peer_public_key)\n",
                        f"{indent}{target_line.lstrip()}",
                    ]

            # Show concrete replacement preview as -/+ hunk in diff2html
            lines[idx : idx + 1] = replacement
            updated = "".join(lines)

    return build_unified_diff(finding.file_path, orig, updated)


def _heuristic_analyze_candidate(
    scan_id: str,
    repo_local_path: str,
    candidate: CandidateFinding,
) -> Finding:
    """Deterministic evidence-backed fallback when LLM API key is missing or unreachable."""
    file_path = candidate["file_path"]
    low_path = file_path.lower()
    snippet = candidate.get("code_snippet", "")
    low_snip = snippet.lower()
    algo = candidate.get("algorithm", "Unknown")

    # False-positive detection heuristics aligned with Q&A Precision Rules & scanner hints
    is_fp = False
    fp_reason = ""
    detector = str(candidate.get("detector") or "")
    in_comment = bool(candidate.get("in_comment", False))
    in_test_file = bool(candidate.get("in_test_file", False))
    if detector == "mention" or in_comment:
        is_fp = True
        fp_reason = f"Low-confidence text/comment mention at {file_path}:{candidate['line_start']} (not an executable cryptographic call)."
    elif in_test_file or any(tok in low_path for tok in ("/test", "test_", "_test.", ".spec.", "fixture", "mock", "docs/", "readme")):
        is_fp = True
        fp_reason = f"Located in non-production test/documentation file ({file_path}); no production secret confidentiality risk."
    elif any(tok in low_snip for tok in ("etag", "cache_key", "checksum", "gravatar", "git commit", "commit_sha")):
        is_fp = True
        fp_reason = f"Non-security checksum/cache usage at {file_path}:{candidate['line_start']}; carries no HNDL confidentiality impact."

    fix_tier, std_ref, target = _default_matrix_metadata(algo, candidate.get("fix_tier", ""))
    fix_tier = _guard_data_impact(candidate, fix_tier)

    # Infer HNDL data context & exposure from path + snippet
    if any(tok in low_path + low_snip for tok in ("auth", "login", "password", "jwt", "token", "session", "user")):
        data_context = "Authentication credentials, session tokens, or user identity records."
        exposure = 9.0
        urgency = 8.5
    elif any(tok in low_path + low_snip for tok in ("tls", "ssl", "nginx", "server", "http", "api", "route")):
        data_context = "Network-exposed transport traffic subject to passive Harvest-Now-Decrypt-Later capture."
        exposure = 9.5
        urgency = 8.5
    elif any(tok in low_path + low_snip for tok in ("pay", "bill", "health", "pii", "secret", "key", "crypto")):
        data_context = "Long-lived sensitive application data or cryptographic key material."
        exposure = 8.0
        urgency = 9.0
    else:
        data_context = "Application data processed by legacy cryptographic primitive."
        exposure = 6.5
        urgency = 6.5

    vuln = 9.0 if fix_tier == FixTier.TIER_2_REVIEW else 8.0
    if is_fp:
        reasoning = fp_reason
        vuln = 0.0
        urgency = 0.0
        exposure = 0.0
    else:
        if fix_tier == FixTier.TIER_1_AUTO:
            tier_note = "Eligible for Tier-1 automated remediation and syntax/re-scan verification."
        elif candidate.get("data_impact") in _BLOCKING_IMPACTS:
            tier_note = (f"Tier-2c: existing data depends on it ({candidate.get('data_impact_reason')}); "
                         "migrate with the plan instead of swapping (never auto-applied).")
        else:
            tier_note = "Shor-broken asymmetric primitive; classified as Tier-2 review-only (never auto-applied)."
        reasoning = (
            f"Confirmed {algo} usage at {file_path}:{candidate['line_start']} handling {data_context.lower()} "
            f"Target: {target} ({std_ref}). {tier_note}"
        )

    return Finding(
        id=candidate.get("id") or str(uuid.uuid4())[:12],
        scan_id=scan_id,
        file_path=file_path,
        line_start=int(candidate.get("line_start", 1)),
        line_end=int(candidate.get("line_end", candidate.get("line_start", 1))),
        language=candidate.get("language", "unknown"),
        algorithm=algo,
        standard_ref=std_ref,
        is_false_positive=is_fp,
        severity=Severity.INFO if is_fp else Severity.HIGH,
        migration_wave=3 if is_fp else (1 if fix_tier == FixTier.TIER_1_AUTO else 2),
        vulnerability_score=vuln,
        base_urgency_score=urgency,
        urgency_score=urgency,
        exposure_score=exposure,
        risk_score=0.0,
        data_context=data_context,
        ai_reasoning=reasoning,
        code_snippet=snippet,
        fix_tier=fix_tier,
        recommended_target=target,
        patch_diff="",
        verification_json={},
        **_data_impact(candidate),
    )


async def _investigate_single_candidate(
    scan_id: str,
    repo_local_path: str,
    candidate: CandidateFinding,
    compliance_profile: str,
    data_shelf_life_years: int,
    router: LLMRouter,
    telemetry: CostTelemetry,
    semaphore: asyncio.Semaphore,
    use_ai: bool = True,
    budget_ok: Callable[[], bool] | None = None,
    verdict_sink: dict[str, dict[str, Any]] | None = None,
) -> Finding:
    """Investigate one scanner candidate using LLM tool calls under Semaphore(4)."""
    async with semaphore:
        t_cand0 = time.perf_counter()
        file_path = candidate["file_path"]
        line_start = int(candidate.get("line_start", 1))
        algo = candidate.get("algorithm", "Unknown")

        await emit_event(
            scan_id=scan_id,
            event_type=TraceEventType.THOUGHT,
            stage="analyst",
            message=f"Investigating {algo} candidate at {file_path}:{line_start}...",
            payload={"candidate_id": candidate.get("id"), "file_path": file_path, "algorithm": algo},
        )

        # Always pull immediate local context first so even heuristic mode has evidence
        # Over the AI limit, or this month's AI budget ran out mid-scan: local heuristic.
        if not router.is_configured or not use_ai or (budget_ok is not None and not budget_ok()):
            ctx_preview = read_file_lines(repo_local_path, file_path, max(1, line_start - 10), line_start + 15)
            await emit_event(
                scan_id=scan_id,
                event_type=TraceEventType.TOOL_CALL,
                stage="analyst",
                tool_name="read_file_lines",
                message=f"read_file_lines({file_path}, {max(1, line_start - 10)}-{line_start + 15})",
                payload={"rel_path": file_path, "start_line": max(1, line_start - 10), "end_line": line_start + 15},
            )
            await emit_event(
                scan_id=scan_id,
                event_type=TraceEventType.OBSERVATION,
                stage="analyst",
                tool_name="read_file_lines",
                message=f"Read context around {file_path}:{line_start} ({len(ctx_preview)} chars)",
            )
            finding = _heuristic_analyze_candidate(scan_id, repo_local_path, candidate)
        else:
            finding = await _run_llm_analyst_loop(
                scan_id=scan_id,
                repo_local_path=repo_local_path,
                candidate=candidate,
                compliance_profile=compliance_profile,
                data_shelf_life_years=data_shelf_life_years,
                router=router,
                telemetry=telemetry,
                verdict_sink=verdict_sink,
            )

        elapsed_ms = int((time.perf_counter() - t_cand0) * 1000)
        verdict_label = "FALSE POSITIVE dismissed" if finding.is_false_positive else f"CONFIRMED ({finding.fix_tier.value})"
        await emit_event(
            scan_id=scan_id,
            event_type=TraceEventType.FINDING_VERDICT,
            stage="analyst",
            message=f"{verdict_label}: {finding.algorithm} in {finding.file_path}:{finding.line_start} — {finding.ai_reasoning[:140]}",
            payload={
                "finding_id": finding.id,
                "file_path": finding.file_path,
                "is_false_positive": finding.is_false_positive,
                "algorithm": finding.algorithm,
                "fix_tier": finding.fix_tier.value,
                "severity": finding.severity.value,
                "cost_usd": telemetry.total_cost_usd,
                "elapsed_ms": elapsed_ms,
            },
        )
        return finding.model_copy(update={"fingerprint": candidate.get("fingerprint", "")})


def _finding_from_verdict(scan_id: str, candidate: CandidateFinding, parsed: dict[str, Any]) -> Finding:
    """An analyst verdict (fresh, batched, or remembered) as a Finding, through the same guardrails."""
    file_path = candidate["file_path"]
    line_start = int(candidate.get("line_start", 1))
    line_end = int(candidate.get("line_end", line_start))
    algo = candidate.get("algorithm", "Unknown")
    # Preserve canonical scanner algorithm name whenever the deterministic scanner detected a known primitive
    # so verifier.rescan_sync (c.algorithm == algorithm) and CBOM ALGOS lookup match 100% reliably.
    llm_algo = str(parsed.get("algorithm") or "").strip()
    canonical_known = {
        "RSA", "RSA-Signature", "ECDSA", "DSA", "Ed25519", "ECDH", "DH",
        "JWT-RS256", "JWT-ES256", "DES", "3DES", "RC4", "Blowfish",
        "AES-128", "AES-ECB", "MD5", "SHA-1", "SHA-224", "Weak-PRNG",
        "Weak-KDF", "TLS-Legacy", "TLS-1.2",
    }
    if algo in canonical_known:
        norm_algo = algo
    elif algo and (not llm_algo or algo.lower() in llm_algo.lower() or llm_algo.lower() in algo.lower()):
        norm_algo = algo
    else:
        norm_algo = llm_algo or algo

    default_tier, default_std, default_target = _default_matrix_metadata(
        norm_algo,
        str(parsed.get("fix_tier") or candidate.get("fix_tier") or ""),
    )
    # Hard guardrail: asymmetric Shor-broken primitives are ALWAYS tier_2_review
    raw_tier = str(parsed.get("fix_tier") or default_tier.value)
    if default_tier == FixTier.TIER_2_REVIEW:
        fix_tier = FixTier.TIER_2_REVIEW
    elif raw_tier == FixTier.TIER_1_AUTO.value:
        fix_tier = FixTier.TIER_1_AUTO
    else:
        fix_tier = default_tier
    fix_tier = _guard_data_impact(candidate, fix_tier)

    is_fp = bool(parsed.get("is_false_positive", False))
    raw_sev = str(parsed.get("severity") or ("info" if is_fp else "high")).lower()
    sev = Severity(raw_sev) if raw_sev in {s.value for s in Severity} else Severity.HIGH
    parsed_urgency = float(parsed.get("urgency_score", 0.0 if is_fp else 7.0))

    return Finding(
        id=candidate.get("id") or str(uuid.uuid4())[:12],
        scan_id=scan_id,
        file_path=file_path,
        line_start=line_start,
        line_end=line_end,
        language=candidate.get("language", "unknown"),
        algorithm=norm_algo,
        standard_ref=str(parsed.get("standard_ref") or default_std),
        is_false_positive=is_fp,
        severity=Severity.INFO if is_fp else sev,
        migration_wave=3 if is_fp else (1 if fix_tier == FixTier.TIER_1_AUTO else 2),
        vulnerability_score=float(parsed.get("vulnerability_score", 0.0 if is_fp else 8.0)),
        base_urgency_score=parsed_urgency,
        urgency_score=parsed_urgency,
        exposure_score=float(parsed.get("exposure_score", 0.0 if is_fp else 7.0)),
        risk_score=0.0,
        data_context=str(parsed.get("data_context") or ""),
        ai_reasoning=str(parsed.get("ai_reasoning") or ""),
        code_snippet=candidate.get("code_snippet", ""),
        fix_tier=fix_tier,
        recommended_target=str(parsed.get("recommended_target") or default_target),
        patch_diff="",
        verification_json={},
        **_data_impact(candidate),
    )


async def _run_llm_analyst_loop(
    scan_id: str,
    repo_local_path: str,
    candidate: CandidateFinding,
    compliance_profile: str,
    data_shelf_life_years: int,
    router: LLMRouter,
    telemetry: CostTelemetry,
    verdict_sink: dict[str, dict[str, Any]] | None = None,
) -> Finding:
    """Execute bounded multi-turn tool-calling triage on LLM_FAST_MODEL. A usable verdict is also put in
    `verdict_sink` (by candidate id), so it can be remembered."""
    file_path = candidate["file_path"]
    line_start = int(candidate.get("line_start", 1))
    line_end = int(candidate.get("line_end", line_start))
    algo = candidate.get("algorithm", "Unknown")

    user_prompt = (
        f"Investigate this static scanner candidate:\n"
        f"- File: {file_path}\n"
        f"- Lines: {line_start}-{line_end}\n"
        f"- Language: {candidate.get('language', 'unknown')}\n"
        f"- Detected Algorithm: {algo}\n"
        f"- Scanner Detector/Hint: {candidate.get('detector', 'regex')} | {candidate.get('context_hint', '')}\n"
        f"- Data impact (engine): {candidate.get('data_impact') or 'unknown'}"
        f"{' - ' + str(candidate.get('data_impact_reason')) if candidate.get('data_impact_reason') else ''}\n"
        f"- Compliance Profile: {compliance_profile}\n"
        f"- Data Shelf-Life Horizon: {data_shelf_life_years} years\n\n"
        f"Candidate snippet:\n{wrap_untrusted(candidate.get('code_snippet', ''), source=file_path)}\n\n"
        f"Use read_file_lines / search_repo / read_manifest (1-3 calls max) to confirm dataflow, "
        f"false-positive status, and HNDL urgency, then output ONLY the final JSON verdict."
    )

    messages: list[Any] = [
        SystemMessage(content=ANALYST_SYSTEM_PROMPT),
        HumanMessage(content=user_prompt),
    ]

    try:
        llm = router.fast(temperature=0.0, tools=ANALYST_TOOL_SCHEMAS)
        parsed: dict[str, Any] | None = None

        for turn in range(3):
            response = await llm.ainvoke(messages)
            telemetry.record_response(response, tier="fast", router=router, label=f"analyst:{file_path}:{line_start}:t{turn}")

            tool_calls = getattr(response, "tool_calls", None) or []
            if tool_calls and turn < 2:
                calls: list[str] = []
                results: list[str] = []
                for tc in tool_calls[:3]:
                    t_name = tc.get("name", "")
                    raw_args = tc.get("args", {}) or {}
                    if isinstance(raw_args, str):
                        try:
                            t_args = json.loads(raw_args)
                        except json.JSONDecodeError:
                            t_args = {}
                    else:
                        t_args = dict(raw_args)

                    await emit_event(
                        scan_id=scan_id,
                        event_type=TraceEventType.TOOL_CALL,
                        stage="analyst",
                        tool_name=t_name,
                        message=f"{t_name}({json.dumps(t_args)[:140]})",
                        payload={"tool": t_name, "args": t_args, "candidate_id": candidate.get("id")},
                    )
                    output = await asyncio.to_thread(dispatch_tool, repo_local_path, t_name, t_args)
                    await emit_event(
                        scan_id=scan_id,
                        event_type=TraceEventType.OBSERVATION,
                        stage="analyst",
                        tool_name=t_name,
                        message=f"{t_name} returned {len(output)} chars of context",
                    )
                    calls.append(f"{t_name}({json.dumps(t_args)})")
                    results.append(f"### {t_name}({json.dumps(t_args)})\n{output[:5000]}")

                # Send tool results as plain text instead of AIMessage(tool_calls) + ToolMessage
                # because Gemini 3 rejects tool-call history missing thought_signature with HTTP 400.
                messages.append(AIMessage(content="I called tools: " + "; ".join(calls)))
                messages.append(
                    HumanMessage(
                        content="Tool results:\n"
                        + "\n\n".join(results)
                        + "\n\nCall more tools if needed, else output ONLY the final JSON verdict."
                    )
                )
                continue

            content = _content_to_text(response.content)
            parsed = _extract_json_object(content)
            if parsed is not None:
                break

            # Ask once more for strict JSON without echoing raw tool_calls back to Gemini 3
            messages.append(AIMessage(content=content or "I need to provide the final JSON verdict."))
            messages.append(
                HumanMessage(content="Return ONLY the valid JSON verdict object now with no extra prose or markdown fences.")
            )

        if not parsed:
            return _heuristic_analyze_candidate(scan_id, repo_local_path, candidate)

        finding = _finding_from_verdict(scan_id, candidate, parsed)
        if verdict_sink is not None:
            verdict_sink[str(candidate.get("id"))] = parsed
        return finding
    except Exception as exc:
        await emit_event(
            scan_id=scan_id,
            event_type=TraceEventType.OBSERVATION,
            stage="analyst",
            message=f"LLM triage fallback for {file_path}:{line_start} ({type(exc).__name__}: {str(exc)[:100]})",
        )
        return _heuristic_analyze_candidate(scan_id, repo_local_path, candidate)


# =============================================================================
# LangGraph Graph 1 Nodes
# =============================================================================

async def recon_node(state: ScanGraphState) -> ScanGraphState:
    scan_id = state["scan_id"]
    repo_url = validate_github_repo_url(state["repo_url"])
    await update_scan(scan_id, status=ScanStatus.SCANNING)
    await emit_event(
        scan_id=scan_id,
        event_type=TraceEventType.STAGE,
        stage="recon",
        message=f"Starting shallow clone (--depth 1, <50 MB cap) for {repo_url}",
        payload={"repo_url": repo_url},
    )
    repo_local_path = str(await clone_repo(repo_url, scan_id))
    await update_scan(scan_id, repo_local_path=repo_local_path)

    await emit_event(
        scan_id=scan_id,
        event_type=TraceEventType.TOOL_CALL,
        stage="recon",
        tool_name="read_manifest",
        message="Inspecting repository manifests and dependency stack",
    )
    manifest_text = await asyncio.to_thread(read_manifest, repo_local_path)
    await emit_event(
        scan_id=scan_id,
        event_type=TraceEventType.OBSERVATION,
        stage="recon",
        tool_name="read_manifest",
        message=f"Repository cloned and manifests inspected ({len(manifest_text)} chars)",
        payload={"repo_local_path": repo_local_path},
    )
    return {
        "repo_local_path": repo_local_path,
        "manifests": {"summary": manifest_text[:4000]},
    }


async def scanner_node(state: ScanGraphState) -> ScanGraphState:
    scan_id = state["scan_id"]
    repo_local_path = state["repo_local_path"]
    await emit_event(
        scan_id=scan_id,
        event_type=TraceEventType.STAGE,
        stage="scanner",
        message="Running deterministic AST + regex cryptographic scan (every hit is kept)...",
    )
    t0 = time.perf_counter()
    raw_candidates = await asyncio.to_thread(scan_repo, repo_local_path, None)
    # Deduplicate overlapping TLS-Legacy hit when TLS-1.2 already flagged the exact same file:line
    tls12_lines = {(c.get("file_path"), c.get("line_start")) for c in raw_candidates if c.get("algorithm") == "TLS-1.2"}
    candidates = [
        c
        for c in raw_candidates
        if not (c.get("algorithm") == "TLS-Legacy" and (c.get("file_path"), c.get("line_start")) in tls12_lines)
    ]
    # Scope finding IDs per scan_id so re-scanning the same repo never collides on findings.id PK
    for idx, c in enumerate(candidates):
        raw_id = str(c.get("id") or f"{idx}_{uuid.uuid4().hex[:6]}")
        if not raw_id.startswith(f"{scan_id[:6]}_"):
            c["id"] = f"{scan_id[:6]}_{raw_id}"
    elapsed_ms = int((time.perf_counter() - t0) * 1000)

    algos = sorted({c.get("algorithm", "Unknown") for c in candidates})
    await emit_event(
        scan_id=scan_id,
        event_type=TraceEventType.OBSERVATION,
        stage="scanner",
        message=f"Deterministic scan finished in {elapsed_ms}ms — {len(candidates)} candidates queued ({', '.join(algos) or 'none'})",
        payload={"candidate_count": len(candidates), "scan_ms": elapsed_ms, "algorithms": algos},
    )
    return {"candidates": candidates}


async def analyst_node(state: ScanGraphState) -> ScanGraphState:
    scan_id = state["scan_id"]
    repo_local_path = state["repo_local_path"]
    candidates = state.get("candidates", [])
    compliance_profile = state.get("compliance_profile", "NIST_PQC")
    data_shelf_life_years = int(state.get("data_shelf_life_years", 10))

    await update_scan(scan_id, status=ScanStatus.ANALYZING)
    access = await llm_for_scan(scan_id)
    router = access.router
    telemetry = CostTelemetry()

    mode_desc = access.model_label
    plan = plan_triage(candidates, ai_triage_limit() if router.is_configured else 0)
    investigate = plan.ai + plan.heuristic
    await emit_event(
        scan_id=scan_id,
        event_type=TraceEventType.STAGE,
        stage="analyst",
        message=(
            f"{len(candidates)} hits: {len(plan.noise)} likely noise dismissed locally, "
            f"{plan.groups} distinct code patterns to investigate ({len(plan.ai)} by the AI analyst, model={mode_desc}), "
            f"{plan.copied} repeats get their pattern's verdict"
        ),
        payload={
            "candidate_count": len(candidates),
            "noise": len(plan.noise),
            "groups": plan.groups,
            "ai": len(plan.ai),
            "heuristic": len(plan.heuristic),
            "copied": plan.copied,
            "model": router.config.fast_model,
        },
    )

    noise_findings = [
        _heuristic_analyze_candidate(scan_id, repo_local_path, c).model_copy(
            update={"fingerprint": c.get("fingerprint", "")}
        )
        for c in plan.noise
    ]

    from app.graphs.batch_triage import triage_patterns  # imports this module

    meta = await get_scan_tenant_meta(scan_id)
    by_id = await triage_patterns(
        scan_id=scan_id,
        org_id=(meta or {}).get("org_id"),
        repo_url=str(state.get("repo_url") or (meta or {}).get("repo_url") or ""),
        repo_local_path=repo_local_path,
        patterns=investigate,
        ai_limit=len(plan.ai),
        compliance_profile=compliance_profile,
        data_shelf_life_years=data_shelf_life_years,
        router=router,
        telemetry=telemetry,
        budget_ok=lambda: access.usable(telemetry),
        copies=plan.copies,
    )
    verdicts: list[Finding] = [by_id[str(c["id"])] for c in investigate]
    await access.record(telemetry, "triage", scan_id)
    if access.is_configured and access.over_budget():
        await emit_event(scan_id=scan_id, event_type=TraceEventType.STAGE, stage="analyst",
                         message=f"This month's AI budget (${access.budget_usd:.2f}) ran out during this scan: the "
                                 "remaining code patterns were judged by local heuristics.")
    findings = list(noise_findings)
    for c, verdict in zip(investigate, verdicts, strict=True):
        findings.append(verdict)
        findings.extend(carry_over(verdict, other) for other in plan.copies[str(c["id"])])
    return {
        "findings": [f.model_dump() for f in findings],
        "cost_usd": telemetry.total_cost_usd,
    }


async def planner_node(state: ScanGraphState) -> ScanGraphState:
    scan_id = state["scan_id"]
    repo_url = state["repo_url"]
    repo_local_path = state["repo_local_path"]
    compliance_profile = state.get("compliance_profile", "NIST_PQC")
    data_shelf_life_years = int(state.get("data_shelf_life_years", 10))
    started_at_ms = int(state.get("started_at_ms", int(time.time() * 1000)))
    cost_usd = float(state.get("cost_usd", 0.0))

    await emit_event(
        scan_id=scan_id,
        event_type=TraceEventType.STAGE,
        stage="planner",
        message="Computing V x U x E risk scores, Waves 1-3 migration plan, unified diffs, and CycloneDX 1.6 CBOM...",
    )

    raw_findings = [Finding(**f) for f in state.get("findings", [])]
    tenant_meta = await get_scan_tenant_meta(scan_id)
    if tenant_meta:
        active_sups = await list_active_suppressions(
            str(tenant_meta["org_id"]),
            repo_id=tenant_meta.get("repo_id"),
        )
        raw_findings, sup_count = apply_suppressions_to_findings(raw_findings, active_sups)
        if sup_count > 0:
            await emit_event(
                scan_id=scan_id,
                event_type=TraceEventType.OBSERVATION,
                stage="planner",
                message=f"Applied {sup_count} active workspace suppression rule(s) prior to readiness scoring.",
                payload={"suppressed_count": sup_count},
            )
    scored = rescore_findings(
        raw_findings,
        compliance_profile=compliance_profile,
        data_shelf_life_years=data_shelf_life_years,
    )

    # Guarantee every confirmed finding has a valid difflib.unified_diff ready for diff2html
    enriched: list[Finding] = []
    for f in scored:
        if not f.is_false_positive and not f.patch_diff:
            diff = await asyncio.to_thread(_deterministic_preview_patch, repo_local_path, f)
            enriched.append(f.model_copy(update={"patch_diff": diff}))
        else:
            enriched.append(f)

    before_score = compute_readiness_score(enriched, exclude_verified_fixes=False)
    cbom_json = generate_cbom(
        scan_id=scan_id,
        repo_url=repo_url,
        findings=enriched,
        compliance_profile=compliance_profile,
        data_shelf_life_years=data_shelf_life_years,
        before_score=before_score,
    )
    latency_ms = max(1, int(time.time() * 1000) - started_at_ms)
    metrics = compute_scan_metrics(
        findings=enriched,
        total_candidates=len(state.get("candidates", [])),
        total_cost_usd=cost_usd,
        latency_ms=latency_ms,
    )

    await save_findings(scan_id, enriched)
    await update_scan(
        scan_id,
        status=ScanStatus.DONE,
        before_score=before_score,
        metrics_json=metrics.model_dump(),
        cbom_json=cbom_json,
    )

    await emit_event(
        scan_id=scan_id,
        event_type=TraceEventType.SCAN_COMPLETE,
        stage="planner",
        message=(
            f"Scan complete — Readiness Score: {before_score}/100 | "
            f"{metrics.confirmed_findings} confirmed, {metrics.false_positives} FPs dismissed "
            f"({metrics.fp_reduction_pct}% FP reduction) | Cost: ${metrics.total_cost_usd:.4f}"
        ),
        payload={
            "before_score": before_score,
            "metrics": metrics.model_dump(),
            "status": ScanStatus.DONE.value,
        },
    )

    return {
        "findings": [f.model_dump() for f in enriched],
        "before_score": before_score,
        "cbom_json": cbom_json,
        "metrics_json": metrics.model_dump(),
    }


def build_scan_graph():
    """Compile LangGraph Graph 1 (Scan & Plan)."""
    builder = StateGraph(ScanGraphState)
    builder.add_node("recon_node", recon_node)
    builder.add_node("scanner_node", scanner_node)
    builder.add_node("analyst_node", analyst_node)
    builder.add_node("planner_node", planner_node)

    builder.add_edge(START, "recon_node")
    builder.add_edge("recon_node", "scanner_node")
    builder.add_edge("scanner_node", "analyst_node")
    builder.add_edge("analyst_node", "planner_node")
    builder.add_edge("planner_node", END)
    return builder.compile()


scan_graph = build_scan_graph()


async def run_scan_pipeline(
    scan_id: str,
    repo_url: str,
    compliance_profile: str = "NIST_PQC",
    data_shelf_life_years: int = 10,
) -> ScanGraphState:
    """Execute Graph 1 with top-level error handling and SSE error emission."""
    initial_state: ScanGraphState = {
        "scan_id": scan_id,
        "repo_url": repo_url,
        "compliance_profile": compliance_profile,
        "data_shelf_life_years": data_shelf_life_years,
        "started_at_ms": int(time.time() * 1000),
        "cost_usd": 0.0,
    }
    try:
        from app.graphs.llm_waits import show_waits

        with show_waits(scan_id, "analyst"):
            return await scan_graph.ainvoke(initial_state)
    except Exception as exc:
        err_msg = f"{type(exc).__name__}: {exc}"
        await update_scan(scan_id, status=ScanStatus.ERROR, error_message=err_msg)
        await emit_event(
            scan_id=scan_id,
            event_type=TraceEventType.ERROR,
            stage="pipeline",
            message=f"Scan failed: {err_msg}",
            payload={"error": err_msg},
        )
        raise
