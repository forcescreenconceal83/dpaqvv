"""The engine's public API: the contract with the CLI, the MCP server and the agent plugins.

These packages import only from ``quantumpatch_engine``. If a test here fails, you changed
something they rely on: keep the old name or field working, or agree the change with the people
who maintain those packages first (see "Public API" in packages/engine/README.md).
Adding new names or fields is always fine.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import quantumpatch_engine as engine

# Names other packages import. Removing or renaming one breaks them.
CONTRACT = {
    # scanning
    "scan_text", "scan_repo", "scan_repo_detailed", "scan_git_diff", "get_git_diff_changed_lines",
    "detect_language", "Candidate", "ScanResult", "ALGOS", "audit_repo_dependencies", "compute_fingerprint",
    "validate_github_repo_url", "detect_test_layout", "TestLayout",
    # results, scoring and reports
    "Finding", "FixTier", "Severity", "ScanStatus", "ScanDetail", "ScanMetrics",
    "compute_readiness_score", "rescore_findings", "build_cbom", "generate_cbom", "build_sarif",
    "build_executive_report", "CRYPTO_TARGET_MATRIX",
    # fixes and verification
    "apply_deterministic_tier1_fix", "codemod_fix", "CodemodResult", "classify_data_impact", "DataImpact", "run_sandbox", "SandboxReport", "docker_available", "assess_tier2", "TIER2_STAGES", "TIER2_FEEDBACK_URL", "Tier2Assessment", "Precondition", "hybrid_kex_fix", "analyze_protocols", "Protocol", "ProtocolMap", "verify_file", "verify_patch", "make_unified_diff", "safe_resolve_path",
    # policy
    "PolicyConfig", "load_policy", "apply_policy", "evaluate_gates", "render_starter_policy_yaml",
    # TLS
    "probe_tls", "probe_tls_sync", "TLSProbeError",
}

# Fields that consumers read. New fields may be added; these must stay.
CANDIDATE_FIELDS = {
    "id", "file_path", "line_start", "line_end", "language", "algorithm", "category", "rule_id",
    "detector", "confidence", "matched_text", "code_snippet", "snippet_start_line", "in_comment",
    "in_test_file", "likely_noise", "fingerprint", "fix_tier", "recommended_target", "standard_ref", "severity",
    "vulnerability_score", "quantum_threat", "rank_score",
}
FINDING_FIELDS = {
    "id", "scan_id", "file_path", "line_start", "line_end", "language", "algorithm", "standard_ref",
    "severity", "vulnerability_score", "code_snippet", "fix_tier", "recommended_target",
    "is_false_positive", "ai_reasoning", "data_context", "base_urgency_score", "urgency_score",
    "exposure_score", "risk_score", "migration_wave", "patch_diff", "verification_json", "fingerprint",
}
DETECTORS = {"ast", "key", "regex", "mention"}


def test_every_contract_name_is_public_and_importable() -> None:
    missing = sorted(name for name in CONTRACT if name not in engine.__all__ or not hasattr(engine, name))
    assert missing == [], f"removed from the public API: {missing}"


def test_candidate_and_finding_keep_their_fields() -> None:
    assert CANDIDATE_FIELDS <= set(engine.Candidate.model_fields)
    assert FINDING_FIELDS <= set(engine.Finding.model_fields)


def test_scan_text_reports_known_detectors_and_comment_flags() -> None:
    source = "import hashlib\n# TODO: replace MD5 here\ndigest = hashlib.md5(b'x').hexdigest()\n"
    found = engine.scan_text("app.py", source, engine.detect_language(Path("app.py")))
    assert {c.detector for c in found} <= DETECTORS
    real = [c for c in found if c.detector != "mention" and not c.in_comment]
    assert [(c.algorithm, c.line_start) for c in real] == [("MD5", 3)]
    without_mentions = engine.scan_text("app.py", source, "python", include_mentions=False)
    assert all(c.detector != "mention" for c in without_mentions)


def test_detect_language() -> None:
    assert engine.detect_language(Path("src/app.ts")) == "typescript"
    assert engine.detect_language(Path("src/App.java")) == "java"
    assert engine.detect_language(Path("src/App.kt")) == "kotlin"
    assert engine.detect_language(Path("cmd/main.go")) == "go"
    assert engine.detect_language(Path("Program.cs")) == "csharp"
    assert engine.detect_language(Path("src/main.c")) == "c"
    assert engine.detect_language(Path("include/api.h")) == "c"
    assert engine.detect_language(Path("src/main.cpp")) == "cpp"
    assert engine.detect_language(Path("infra/main.tf")) == "terraform"
    assert engine.detect_language(Path("Dockerfile")) == "dockerfile"
    assert engine.detect_language(Path("README.md")) is None


def test_importing_the_engine_stays_light() -> None:
    """Hooks and the CLI import the engine on every run: it must not pull in the LLM stack, and
    Tree-sitter only once a JS/TS or Java/Kotlin file could have something to find."""
    code = ("import sys, quantumpatch_engine as q; "
            "q.scan_text('a.ts', 'export const add = (a, b) => a + b;\\n'); "
            "q.scan_text('A.java', 'class A { int add(int a, int b) { return a + b; } }\\n'); "
            "q.scan_text('A.kt', 'fun add(a: Int, b: Int) = a + b\\n'); "
            "q.scan_text('main.go', 'package main\\nfunc add(a, b int) int { return a + b }\\n'); "
            "q.scan_text('Program.cs', 'class A { int Plus(int a, int b) => a + b; }\\n'); "
            "q.scan_text('main.c', 'int add(int a, int b) { return a + b; }\\n'); "
            "q.scan_text('main.cpp', 'int add(int a, int b) { return a + b; }\\n'); "
            "q.scan_text('main.tf', 'variable \"name\" { default = \"demo\" }\\n'); "
            "print(sorted(m for m in sys.modules if m.split('.')[0] in "
            "{'litellm', 'openai', 'langchain', 'langgraph', 'tree_sitter'} or m.startswith('quantumpatch_engine.llm')))")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout.strip()
    assert out == "[]", f"importing quantumpatch_engine loaded heavy modules: {out}"
