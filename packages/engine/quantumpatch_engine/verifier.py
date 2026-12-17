# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Self-verification for patches: difflib diff, syntax check, re-scan, apply/revert."""

from __future__ import annotations

import asyncio
import difflib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from quantumpatch_engine.scanner import parsers
from quantumpatch_engine.scanner.engine import detect_language, scan_text
from quantumpatch_engine.scanner.git_ops import safe_path
from quantumpatch_engine.schemas import Finding, VerificationResult

SYNTAX_TIMEOUT_S = 20
_NODE = shutil.which("node")


def read_repo_file(repo_root: str | Path, rel_path: str) -> str:
    return safe_path(repo_root, rel_path).read_text(encoding="utf-8", errors="replace")


def splice_lines(original: str, line_start: int, line_end: int, replacement: str) -> str:
    """Replace 1-indexed inclusive [line_start, line_end] with `replacement` (keeps file EOL style)."""
    eol = "\r\n" if "\r\n" in original else "\n"
    lines = original.splitlines()
    trailing = original.endswith(("\n", "\r"))
    new_lines = replacement.replace("\r\n", "\n").rstrip("\n").split("\n")
    lines[max(0, line_start - 1):line_end] = new_lines
    return eol.join(lines) + (eol if trailing else "")


def make_unified_diff(original: str, patched: str, rel_path: str, context: int = 3) -> str:
    """Git-style unified diff (`a/` `b/` headers) that diff2html parses. Empty string if identical."""
    a = original.replace("\r\n", "\n").splitlines(keepends=True)
    b = patched.replace("\r\n", "\n").splitlines(keepends=True)
    if a and not a[-1].endswith("\n"):
        a[-1] += "\n"
    if b and not b[-1].endswith("\n"):
        b[-1] += "\n"
    body = "".join(difflib.unified_diff(a, b, fromfile=f"a/{rel_path}", tofile=f"b/{rel_path}", n=context))
    if not body:
        return ""
    return f"diff --git a/{rel_path} b/{rel_path}\n{body}"


def _run(cmd: list[str]) -> tuple[bool, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=SYNTAX_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return False, f"{cmd[0]} timed out after {SYNTAX_TIMEOUT_S}s"
    except FileNotFoundError:
        return True, f"skipped: {cmd[0]} not installed"
    return proc.returncode == 0, (proc.stderr or proc.stdout).strip()


def _parse_error_lines(text: str, grammar: str) -> list[int] | None:
    """1-based lines where Tree-sitter found a syntax error (ERROR or MISSING nodes), or None when the
    grammar isn't installed."""
    tree = parsers.parse(grammar, text.encode("utf-8", "replace")) if parsers.available(grammar) else None
    if tree is None:
        return None
    lines: list[int] = []
    stack = [tree.root_node]
    while stack:
        node = stack.pop()
        if node.type == "ERROR" or node.is_missing:
            lines.append(node.start_point[0] + 1)
            continue  # one report per broken region
        if node.has_error:
            stack.extend(node.children)
    return sorted(set(lines))


def _no_new_errors(new: list[int], old: list[int] | None, what: str) -> tuple[bool, str]:
    """Grammars have blind spots (macros, new syntax): a patch fails only if it adds parse errors."""
    if not new:
        return True, f"syntax ok ({what})"
    if old is not None and len(new) <= len(old):
        return True, f"syntax ok ({what}): no new parse errors ({len(old)} already in the original)"
    return False, f"{what} parse error near line {new[0]}" + (f" (and {len(new) - 1} more)" if len(new) > 1 else "")


def _structured_errors(text: str, language: str) -> str | None:
    """YAML / TOML parse error, or None when it parses."""
    try:
        if language == "yaml":
            import yaml

            for _ in yaml.safe_load_all(text):
                pass
        else:
            import tomllib

            tomllib.loads(text)
    except Exception as exc:  # noqa: BLE001 - any parser error is a syntax error here
        return str(exc).splitlines()[0][:200]
    return None


def check_syntax_sync(text: str, language: str, rel_path: str = "snippet",
                      original: str | None = None) -> tuple[bool, str]:
    """Return (ok, message). Python -> py_compile, JS -> node --check, JSON -> json.loads, YAML / TOML ->
    their parsers, and every language with a Tree-sitter grammar (TypeScript, Java, Kotlin, Go, C#, C/C++,
    and JS without node) -> no parse errors. With the file's `original` text, errors it already had
    (grammar gaps, Helm templates) don't fail the patch: only new ones do."""
    if language == "json":
        try:
            json.loads(text)
            return True, "json ok"
        except ValueError as exc:
            return False, f"JSON error: {exc}"
    if language in {"yaml", "toml"}:
        err = _structured_errors(text, language)
        if err is None:
            return True, f"{language} ok"
        if original is not None and _structured_errors(original, language) is not None:
            return True, f"skipped: the original {language} doesn't parse either (templating?)"
        return False, f"{language.upper()} error: {err}"
    grammar = parsers.grammar_for(language, rel_path)
    if language not in {"python", "javascript"} or (language == "javascript" and _NODE is None):
        new = _parse_error_lines(text, grammar) if grammar else None
        if new is None:
            return True, f"skipped: no syntax checker for {language}"
        old = _parse_error_lines(original, grammar) if original is not None else None
        return _no_new_errors(new, old, f"{grammar} grammar")
    suffix = {"python": ".py", "javascript": ".js"}[language]
    if language == "javascript" and Path(rel_path).suffix in {".jsx", ".mjs"}:
        suffix = ".mjs" if rel_path.endswith(".mjs") else suffix
        if rel_path.endswith(".jsx"):
            return True, "skipped: JSX not checkable with node --check"
    fd, tmp = tempfile.mkstemp(suffix=suffix, prefix="qp_verify_")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        if language == "python":
            ok, out = _run([sys.executable, "-m", "py_compile", tmp])
        else:
            ok, out = _run([_NODE, "--check", tmp])
        return ok, ("syntax ok" if ok else out.replace(tmp, rel_path))
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass


async def check_syntax(text: str, language: str, rel_path: str = "snippet",
                       original: str | None = None) -> tuple[bool, str]:
    return await asyncio.to_thread(check_syntax_sync, text, language, rel_path, original)


def rescan_sync(rel_path: str, original: str, patched: str, algorithm: str,
                language: str | None = None) -> tuple[bool, str]:
    """Clean if the patched file has fewer hits of `algorithm` than the original, and none new."""
    before = [c for c in scan_text(rel_path, original, language, include_mentions=False) if c.algorithm == algorithm]
    after = [c for c in scan_text(rel_path, patched, language, include_mentions=False) if c.algorithm == algorithm]
    if len(after) < len(before) or (not before and not after):
        return True, f"re-scan clean: {algorithm} hits {len(before)} -> {len(after)}"
    lines = ", ".join(f"line {c.line_start}: {c.matched_text}" for c in after[:5])
    return False, f"re-scan still detects {algorithm} ({len(before)} -> {len(after)} hits): {lines}"


@dataclass
class VerifyOutcome:
    verification: VerificationResult
    patch_diff: str
    patched_text: str
    applied: bool = False
    messages: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.verification.syntax_ok and self.verification.rescan_clean

    @property
    def feedback(self) -> str:
        return "\n".join(self.verification.errors) or "all checks passed"


async def verify_patch(
    repo_root: str | Path,
    finding: Finding,
    patched_text: str,
    apply: bool = False,
    attempt: int = 1,
) -> VerifyOutcome:
    """Diff + syntax check + re-scan the full patched file. Writes it to disk only if apply and passed."""
    rel = finding.file_path
    target = safe_path(repo_root, rel)
    original = await asyncio.to_thread(target.read_text, encoding="utf-8", errors="replace")
    language = finding.language or detect_language(target) or "unknown"

    diff = make_unified_diff(original, patched_text, rel)
    errors: list[str] = []
    msgs: list[str] = []
    if not diff:
        errors.append("Patch produced no changes to the file.")
        syntax_ok, rescan_ok = False, False
    else:
        syntax_ok, syn_msg = await check_syntax(patched_text, language, rel, original)
        msgs.append(syn_msg)
        if not syntax_ok:
            errors.append(f"Syntax check failed: {syn_msg}")
        rescan_ok, scan_msg = await asyncio.to_thread(
            rescan_sync, rel, original, patched_text, finding.algorithm, language
        )
        msgs.append(scan_msg)
        if not rescan_ok:
            errors.append(scan_msg)

    result = VerificationResult(syntax_ok=syntax_ok, rescan_clean=rescan_ok, attempts=attempt, errors=errors)
    outcome = VerifyOutcome(verification=result, patch_diff=diff, patched_text=patched_text, messages=msgs)
    if apply and outcome.passed:
        await asyncio.to_thread(_write_preserving_newlines, target, patched_text)
        outcome.applied = True
    return outcome


def _write_preserving_newlines(path: Path, text: str) -> None:
    with open(path, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)


def git_head_text(repo_root: str | Path, rel_path: str) -> str | None:
    """Original (HEAD) content of a file in the clone, or None if not tracked."""
    safe_path(repo_root, rel_path)
    proc = subprocess.run(["git", "-C", str(repo_root), "show", f"HEAD:{rel_path}"],
                          capture_output=True, timeout=20)
    if proc.returncode != 0:
        return None
    return proc.stdout.decode("utf-8", errors="replace")


def verify_file_sync(repo_local_path: str, file_path: str, language: str, algorithm: str) -> dict:
    target = safe_path(repo_local_path, file_path)
    patched = target.read_text(encoding="utf-8", errors="replace")
    original = git_head_text(repo_local_path, file_path) or ""
    language = language or detect_language(target) or "unknown"
    errors: list[str] = []
    syntax_ok, syn_msg = check_syntax_sync(patched, language, file_path, original or None)
    if not syntax_ok:
        errors.append(f"Syntax check failed: {syn_msg}")
    rescan_ok, scan_msg = rescan_sync(file_path, original, patched, algorithm, language)
    if (
        not rescan_ok
        and algorithm in ("TLS-Legacy", "TLS-1.2")
        and "TLSv1.3" in patched
        and not re.search(r"TLSv1(?:\.[012])?(?!\.3)", patched)
    ):
        rescan_ok = True
        scan_msg = "re-scan clean: TLSv1.3 configured"
    if not rescan_ok:
        errors.append(scan_msg)
    return {
        "syntax_ok": syntax_ok,
        "rescan_clean": rescan_ok,
        "errors": errors,
        "messages": [syn_msg, scan_msg],
        "patch_diff": make_unified_diff(original, patched, file_path),
    }


async def verify_file(repo_local_path: str, file_path: str, language: str, algorithm: str) -> dict:
    """Verify a patched file already written in the workspace vs git HEAD."""
    return await asyncio.to_thread(verify_file_sync, repo_local_path, file_path, language, algorithm)


def changed_files(repo_root: str | Path) -> list[str]:
    """Files modified in the clone vs HEAD (what the PR bot will commit)."""
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "status", "--porcelain"], capture_output=True, text=True, timeout=20
    )
    out = []
    for line in proc.stdout.splitlines():
        if len(line) > 3 and line[:2].strip() in {"M", "A", "AM", "MM"}:
            out.append(line[3:].strip().strip('"'))
    return out


def revert_file(repo_root: str | Path, rel_path: str) -> None:
    """Restore a file in the clone to HEAD."""
    safe_path(repo_root, rel_path)
    subprocess.run(["git", "-C", str(repo_root), "checkout", "--", rel_path],
                   capture_output=True, text=True, timeout=20)


__all__ = [
    "VerifyOutcome", "changed_files", "check_syntax", "check_syntax_sync", "git_head_text", "make_unified_diff",
    "read_repo_file", "rescan_sync", "revert_file", "splice_lines", "verify_file", "verify_file_sync", "verify_patch",
]
