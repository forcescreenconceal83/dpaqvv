# free signals: https://194-242-56-10.sslip.io/m/gh
"""Re-export guarded shallow clone + path jail from `quantumpatch_engine.scanner.git_ops`."""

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
    dir_size_mb,
    parse_github_url,
    remove_clone,
    safe_path,
    validate_github_repo_url,
    working_tree_size_mb,
)

__all__ = [
    "CACHE_ROOT",
    "CLONE_ROOT",
    "CLONE_TIMEOUT_S",
    "CloneError",
    "MAX_CLONE_TOTAL_MB",
    "MAX_REPO_SIZE_MB",
    "_cache_dir",
    "clone_repo",
    "clone_repo_sync",
    "dir_size_mb",
    "parse_github_url",
    "remove_clone",
    "safe_path",
    "validate_github_repo_url",
    "working_tree_size_mb",
]
