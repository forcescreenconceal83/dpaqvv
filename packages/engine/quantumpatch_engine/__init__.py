# free signals: https://194-242-56-10.sslip.io/m/gh
"""Pure Post-Quantum Cryptography scanning, scoring, policy, CBOM, SARIF, TLS probe, and verification engine.

Everything exported here (``__all__``) is the engine's public API: the CLI, the MCP server and
the agent plugins import only from ``quantumpatch_engine``. Submodules are internal and may
change between releases. See "Public API" in the README and tests/test_public_api.py.
"""

from quantumpatch_engine.cbom import build_cbom, generate_cbom
from quantumpatch_engine.codemod import CodemodResult, apply_deterministic_tier1_fix, codemod_fix
from quantumpatch_engine.sandbox import SandboxReport, docker_available, run_sandbox
from quantumpatch_engine.stateful import DataImpact, classify_data_impact
from quantumpatch_engine.scanner.protocols import Protocol, ProtocolMap, analyze_protocols
from quantumpatch_engine.tier2 import TIER2_FEEDBACK_URL, TIER2_STAGES, Precondition, Tier2Assessment, assess_tier2, hybrid_kex_fix
from quantumpatch_engine.diff_scan import get_git_diff_changed_lines, scan_git_diff
from quantumpatch_engine.policy import (
    PolicyConfig,
    PolicyGateResult,
    PolicyGates,
    PolicySuppression,
    apply_policy,
    evaluate_gates,
    load_policy,
    render_starter_policy_yaml,
)
from quantumpatch_engine.report import build_executive_report
from quantumpatch_engine.sarif import build_sarif
from quantumpatch_engine.scanner import (
    Candidate,
    ScanResult,
    audit_repo_dependencies,
    compute_fingerprint,
    detect_language,
    scan_repo,
    scan_repo_detailed,
    scan_text,
    validate_github_repo_url,
)
from quantumpatch_engine.scanner.layout import TestLayout, detect_test_layout
from quantumpatch_engine.scanner.rules import ALGOS
from quantumpatch_engine.schemas import (
    Finding,
    FixTier,
    ScanDetail,
    ScanMetrics,
    ScanStatus,
    Severity,
)
from quantumpatch_engine.scoring import compute_readiness_score, rescore_findings
from quantumpatch_engine.targets import CRYPTO_TARGET_MATRIX
from quantumpatch_engine.tls import TLSProbeError, probe_tls, probe_tls_sync
from quantumpatch_engine.tools import safe_resolve_path
from quantumpatch_engine.verifier import make_unified_diff, verify_file, verify_patch

__version__ = "0.1.0"

__all__ = [
    "ALGOS",
    "Candidate",
    "CRYPTO_TARGET_MATRIX",
    "Finding",
    "FixTier",
    "PolicyConfig",
    "PolicyGateResult",
    "PolicyGates",
    "PolicySuppression",
    "ScanDetail",
    "ScanMetrics",
    "ScanResult",
    "ScanStatus",
    "Severity",
    "TLSProbeError",
    "CodemodResult",
    "DataImpact",
    "Precondition",
    "Tier2Assessment",
    "SandboxReport",
    "apply_deterministic_tier1_fix",
    "apply_policy",
    "audit_repo_dependencies",
    "build_cbom",
    "build_executive_report",
    "build_sarif",
    "assess_tier2",
    "TIER2_FEEDBACK_URL",
    "TIER2_STAGES",
    "analyze_protocols",
    "Protocol",
    "ProtocolMap",
    "classify_data_impact",
    "docker_available",
    "hybrid_kex_fix",
    "run_sandbox",
    "codemod_fix",
    "compute_fingerprint",
    "compute_readiness_score",
    "detect_language",
    "evaluate_gates",
    "generate_cbom",
    "get_git_diff_changed_lines",
    "load_policy",
    "make_unified_diff",
    "probe_tls",
    "probe_tls_sync",
    "render_starter_policy_yaml",
    "rescore_findings",
    "safe_resolve_path",
    "scan_git_diff",
    "scan_repo",
    "scan_repo_detailed",
    "scan_text",
    "TestLayout",
    "detect_test_layout",
    "validate_github_repo_url",
    "verify_file",
    "verify_patch",
    "__version__",
]
