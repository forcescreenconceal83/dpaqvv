# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Pure deterministic scanner, manifest extractor, dependency auditor, and guarded git ops."""

from quantumpatch_engine.scanner.dep_audit import CRYPTO_DEP_CATALOG, audit_repo_dependencies
from quantumpatch_engine.scanner.engine import (
    Candidate,
    ScanResult,
    compute_fingerprint,
    detect_language,
    is_test_path,
    scan_python_ast,
    scan_repo,
    scan_repo_detailed,
    scan_text,
)
from quantumpatch_engine.scanner.git_ops import (
    CACHE_ROOT,
    CLONE_ROOT,
    CLONE_TIMEOUT_S,
    MAX_CLONE_TOTAL_MB,
    MAX_REPO_SIZE_MB,
    CloneError,
    _cache_dir,
    clone_repo,
    clone_repo_sync,
    parse_github_url,
    remove_clone,
    safe_path,
    validate_github_repo_url,
)
from quantumpatch_engine.scanner.manifests import CRYPTO_LIBS, MANIFESTS, read_manifests

__all__ = [
    "CACHE_ROOT",
    "CLONE_ROOT",
    "CLONE_TIMEOUT_S",
    "CRYPTO_DEP_CATALOG",
    "CRYPTO_LIBS",
    "Candidate",
    "CloneError",
    "MANIFESTS",
    "MAX_CLONE_TOTAL_MB",
    "MAX_REPO_SIZE_MB",
    "ScanResult",
    "_cache_dir",
    "audit_repo_dependencies",
    "clone_repo",
    "clone_repo_sync",
    "detect_language",
    "compute_fingerprint",
    "is_test_path",
    "parse_github_url",
    "read_manifests",
    "remove_clone",
    "safe_path",
    "scan_python_ast",
    "scan_repo",
    "scan_repo_detailed",
    "scan_text",
    "validate_github_repo_url",
]
