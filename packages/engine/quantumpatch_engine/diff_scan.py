# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Git diff incremental scanner (`quantumpatch scan --diff <ref>`)."""

from __future__ import annotations

import hashlib
import re
import subprocess
import time
from collections import Counter, defaultdict
from pathlib import Path

from quantumpatch_engine.scanner.engine import (
    MAX_FILE_BYTES,
    SKIP_DIRS,
    SKIP_SUFFIXES,
    Candidate,
    ScanResult,
    _read_text,
    detect_language,
    scan_text,
)
from quantumpatch_engine.scanner.layout import detect_test_layout

_HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
# The output format must not depend on the user's git config: diff.mnemonicPrefix / diff.noprefix change
# the a/ b/ prefixes, color.diff=always adds escape codes, core.quotePath quotes non-ASCII names.
_GIT = ["git", "-c", "core.quotePath=false", "-c", "diff.noprefix=false", "-c", "diff.mnemonicPrefix=false",
        "-c", "color.ui=never"]
_C_ESCAPES = {"a": "\a", "b": "\b", "t": "\t", "n": "\n", "v": "\v", "f": "\f", "r": "\r", '"': '"', "\\": "\\"}


def _unquote(path: str) -> str:
    """Undo git's C-style quoting ("a\\tb", "\\303\\251.py") of a path."""
    if len(path) < 2 or not (path.startswith('"') and path.endswith('"')):
        return path
    body, out, i = path[1:-1], bytearray(), 0
    while i < len(body):
        c = body[i]
        if c == "\\" and i + 1 < len(body):
            nxt = body[i + 1]
            octal = body[i + 1:i + 4]
            if len(octal) == 3 and all(ch in "01234567" for ch in octal):
                out.append(int(octal, 8))
                i += 4
                continue
            out.extend(_C_ESCAPES.get(nxt, nxt).encode())
            i += 2
            continue
        out.extend(c.encode())
        i += 1
    return out.decode("utf-8", errors="replace")


def get_git_diff_changed_lines(repo_root: str | Path, diff_ref: str = "HEAD") -> dict[str, set[int]]:
    """Return {posix_rel_path: set_of_1_based_added_or_modified_lines} for `git diff`."""
    root = Path(repo_root).resolve()
    cmd = [*_GIT, "-C", str(root), "diff", "--unified=0", "--no-color", "--no-ext-diff",
           "--src-prefix=a/", "--dst-prefix=b/"]
    if diff_ref.strip():
        cmd.append(diff_ref.strip())
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip() or f"git diff exited with code {proc.returncode}"
        raise RuntimeError(f"git diff failed: {err}")

    changed: dict[str, set[int]] = {}
    current_file: str | None = None

    for line in proc.stdout.splitlines():
        if line.startswith("+++ "):
            target = _unquote(line[4:].rstrip("\n").rstrip("\t"))
            if target == "/dev/null":
                current_file = None
            else:
                current_file = target.removeprefix("b/")
                changed.setdefault(current_file, set())
            continue

        if current_file is None:
            continue

        m = _HUNK_RE.match(line)
        if m:
            start = int(m.group(1))
            count = int(m.group(2)) if m.group(2) is not None else 1
            if count > 0:
                changed[current_file].update(range(start, start + count))

    # Also cover untracked non-ignored files when diffing working tree against HEAD
    if diff_ref.strip() in ("", "HEAD"):
        untracked = subprocess.run(
            [*_GIT, "-C", str(root), "ls-files", "-z", "--others", "--exclude-standard"],
            capture_output=True,
            text=True,
            timeout=20,
        )
        if untracked.returncode == 0:
            for rel_raw in untracked.stdout.split("\0"):
                rel = rel_raw.strip().replace("\\", "/")
                if not rel or rel in changed:
                    continue
                fpath = root / rel
                try:
                    if fpath.is_file() and fpath.stat().st_size <= MAX_FILE_BYTES:
                        line_count = len(fpath.read_text(encoding="utf-8", errors="replace").splitlines())
                        changed[rel] = set(range(1, max(1, line_count) + 1))
                except OSError:
                    continue

    return {path: lines for path, lines in changed.items() if lines}


def scan_git_diff(
    repo_root: str | Path,
    diff_ref: str = "HEAD",
    max_candidates: int = 10_000,
    per_algorithm_cap: int = 10_000,
) -> ScanResult:
    """Scan only added/modified lines in `git diff <diff_ref>` and return matching Candidates."""
    t0 = time.perf_counter()
    root = Path(repo_root).resolve()
    changed = get_git_diff_changed_lines(root, diff_ref=diff_ref)

    all_cands: list[Candidate] = []
    langs: Counter[str] = Counter()
    files_scanned = 0
    layout = detect_test_layout(root)

    for rel, changed_lines in sorted(changed.items()):
        parts = rel.split("/")
        if any(part in SKIP_DIRS or part.startswith(".") for part in parts[:-1]):
            continue
        if rel.endswith(SKIP_SUFFIXES):
            continue
        fpath = (root / rel).resolve()
        if fpath != root and root not in fpath.parents:
            continue
        if not fpath.is_file() or fpath.is_symlink():
            continue
        lang = detect_language(fpath)
        if lang is None:
            continue
        try:
            if fpath.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        text = _read_text(fpath)
        if text is None:
            continue

        files_scanned += 1
        langs[lang] += 1
        for cand in scan_text(rel, text, lang, test_layout=layout):
            span = range(cand.line_start, max(cand.line_start, cand.line_end) + 1)
            if any(ln in changed_lines for ln in span):
                all_cands.append(cand)

    salt = root.as_posix()
    all_cands = [
        c.model_copy(update={"id": hashlib.sha256(f"{salt}:{c.id}".encode()).hexdigest()[:12]})
        for c in all_cands
    ]
    ranked = sorted(all_cands, key=lambda c: (-c.rank_score, c.file_path, c.line_start))

    top: list[Candidate] = []
    per_algo: defaultdict[str, int] = defaultdict(int)
    for c in ranked:
        if per_algo[c.algorithm] >= per_algorithm_cap:
            continue
        top.append(c)
        per_algo[c.algorithm] += 1
        if len(top) >= max_candidates:
            break
    if len(top) < max_candidates:
        chosen = {c.id for c in top}
        top.extend([c for c in ranked if c.id not in chosen][: max_candidates - len(top)])

    return ScanResult(
        candidates=top,
        all_candidates=ranked,
        total_candidates=len(all_cands),
        files_scanned=files_scanned,
        test_paths=layout.reasons(),
        languages=dict(langs),
        algorithms=dict(Counter(c.algorithm for c in all_cands)),
        duration_ms=int((time.perf_counter() - t0) * 1000),
    )


__all__ = ["get_git_diff_changed_lines", "scan_git_diff"]
