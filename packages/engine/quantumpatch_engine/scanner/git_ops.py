"""Guarded shallow clone + GitHub HTTPS URL validator + path jail."""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

MAX_REPO_SIZE_MB = float(os.getenv("MAX_REPO_SIZE_MB", "50"))  # checked-out working tree (what we scan)
MAX_CLONE_TOTAL_MB = float(os.getenv("MAX_CLONE_TOTAL_MB", "150"))  # hard bound incl. .git pack
CLONE_TIMEOUT_S = int(os.getenv("CLONE_TIMEOUT_S", "90"))
CACHED_CLONE_TIMEOUT_S = int(os.getenv("CACHED_CLONE_TIMEOUT_S", "20"))

_GITHUB_URL = re.compile(
    r"^https://github\.com/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)


def _clone_root() -> Path:
    raw = (
        os.getenv("CLONE_ROOT")
        or os.getenv("TMP_REPOS_DIR")
        or str(Path(tempfile.gettempdir()) / "quantumpatch_repos")
    )
    return Path(raw).resolve()


CLONE_ROOT = _clone_root()
CACHE_ROOT = CLONE_ROOT / "_cache"


class CloneError(Exception):
    """Raised with an API-friendly code: INVALID_REPO_URL | CLONE_FAILED | REPO_TOO_LARGE."""

    def __init__(self, detail: str, code: str) -> None:
        super().__init__(detail)
        self.detail = detail
        self.code = code


def validate_github_repo_url(repo_url: str) -> str:
    """Validate and normalize a public GitHub HTTPS URL, rejecting local paths & unsafe schemes."""
    cleaned = repo_url.strip()
    m = _GITHUB_URL.match(cleaned)
    if not m:
        raise ValueError(
            "Invalid repository URL. Only https://github.com/<owner>/<repo> URLs are permitted."
        )
    owner, repo = m.group("owner"), m.group("repo")
    if owner in (".", "..") or repo in (".", ".."):
        raise ValueError("Invalid repository owner or name.")
    return f"https://github.com/{owner}/{repo}"


def parse_github_url(repo_url: str) -> tuple[str, str]:
    """Return (owner, repo) for https://github.com/owner/repo[.git]; raises CloneError."""
    m = _GITHUB_URL.match(repo_url.strip())
    if not m or m.group("owner") in {".", ".."} or m.group("repo") in {".", ".."}:
        raise CloneError("Only public https://github.com/<owner>/<repo> URLs are supported", "INVALID_REPO_URL")
    return m.group("owner"), m.group("repo")


def safe_path(root: str | Path, relative: str | Path) -> Path:
    """Resolve `relative` inside `root`; raise ValueError if it escapes the jail."""
    root_p = Path(root).resolve()
    target = (root_p / relative).resolve()
    if target != root_p and root_p not in target.parents:
        raise ValueError(f"Path escapes repository jail: {relative}")
    return target


def dir_size_mb(path: Path) -> float:
    total = 0
    for p in path.rglob("*"):
        try:
            if p.is_file() and not p.is_symlink():
                total += p.stat().st_size
        except OSError:
            continue
    return total / (1024 * 1024)


def working_tree_size_mb(path: Path) -> float:
    """Size of the checked-out files only, excluding the top-level .git directory."""
    total = 0
    for p in path.rglob("*"):
        try:
            rel = p.relative_to(path).parts
            if rel and rel[0] == ".git":
                continue
            if p.is_file() and not p.is_symlink():
                total += p.stat().st_size
        except (OSError, ValueError):
            continue
    return total / (1024 * 1024)


def _on_rm_error(func, path, _exc):  # git pack files are read-only on Windows
    os.chmod(path, stat.S_IWRITE)
    func(path)


def remove_clone(path: str | Path) -> None:
    p = Path(path).resolve()
    clone_root = _clone_root()
    if p.exists() and clone_root in p.parents:
        shutil.rmtree(p, onerror=_on_rm_error)


def _cache_dir(owner: str, repo: str) -> Path:
    return safe_path(_clone_root() / "_cache", f"{owner}_{repo}".lower())


def _git_clone(owner: str, repo: str, dest: Path, timeout: int) -> str | None:
    """Run the shallow clone; return an error message or None on success."""
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
    cmd = [
        "git", "-c", "core.symlinks=false", "-c", "core.longpaths=true",
        "clone", "--depth", "1", "--single-branch", "--no-tags",
        f"https://github.com/{owner}/{repo}.git", str(dest),
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return f"git clone timed out after {timeout}s"
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout).strip().splitlines()
        return f"git clone failed: {msg[-1] if msg else 'unknown error'}"
    return None


def clone_repo_sync(repo_url: str, scan_id: str) -> Path:
    """Shallow clone with an offline-safe fallback."""
    owner, repo = parse_github_url(repo_url)
    clone_root = _clone_root()
    clone_root.mkdir(parents=True, exist_ok=True)
    dest = safe_path(clone_root, f"{scan_id}_{owner}_{repo}")
    cache = _cache_dir(owner, repo)
    has_cache = (cache / ".git").is_dir()
    remove_clone(dest)

    err = _git_clone(owner, repo, dest, CACHED_CLONE_TIMEOUT_S if has_cache else CLONE_TIMEOUT_S)
    if err is None:
        size = working_tree_size_mb(dest)
        total = dir_size_mb(dest)
        if size > MAX_REPO_SIZE_MB or total > MAX_CLONE_TOTAL_MB:
            remove_clone(dest)
            raise CloneError(
                f"Repository is {size:.1f} MB checked out / {total:.1f} MB with history "
                f"(limits {MAX_REPO_SIZE_MB:.0f} MB / {MAX_CLONE_TOTAL_MB:.0f} MB)", "REPO_TOO_LARGE"
            )
        try:  # refresh cache from the pristine clone (before any fix touches it)
            remove_clone(cache)
            cache.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(dest, cache)
        except OSError:
            pass
        clone_repo_sync.last_source = "network"
        return dest

    remove_clone(dest)
    if has_cache:
        shutil.copytree(cache, dest)
        clone_repo_sync.last_source = "cache"
        return dest
    raise CloneError(err, "CLONE_FAILED")


clone_repo_sync.last_source = "network"


async def clone_repo(repo_url: str, scan_id: str) -> Path:
    """Async wrapper: shallow-clone into clone_root/<scan_id>_<owner>_<repo>; returns local path."""
    return await asyncio.to_thread(clone_repo_sync, repo_url, scan_id)
