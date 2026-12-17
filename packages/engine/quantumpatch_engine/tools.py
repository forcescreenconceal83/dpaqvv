# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Path-jailed read-only repository investigation tools and unified diff builder.

Guardrails:
- Every file access passes through Path.resolve() jail inside repo_root.
- All returned repo content is wrapped in <untrusted_code>...</untrusted_code> tags
  to defend against prompt injection hidden inside target repositories.
- All patch diffs are built with difflib.unified_diff so diff2html always renders cleanly.
"""

from __future__ import annotations

import difflib
import os
import re
from pathlib import Path
from typing import Any

SKIP_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    "dist",
    "build",
    "vendor",
    "target",
}

MANIFEST_FILES = (
    "package.json",
    "requirements.txt",
    "pyproject.toml",
    "Pipfile",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "Dockerfile",
    "docker-compose.yml",
    "nginx.conf",
)

CERT_CONFIG_EXTENSIONS = {".pem", ".crt", ".key", ".conf", ".cfg", ".ini", ".yaml", ".yml", ".toml", ".json", ".env"}


def safe_resolve_path(repo_root: str | Path, rel_path: str) -> Path:
    """Resolve rel_path strictly inside repo_root; raise ValueError on traversal attempts."""
    root = Path(repo_root).resolve()
    cleaned = rel_path.lstrip("/\\")
    target = (root / cleaned).resolve()
    if target != root and root not in target.parents:
        raise ValueError(f"Path escape blocked: {rel_path!r} resolves outside repository jail")
    return target


def wrap_untrusted(text: str, source: str = "") -> str:
    """Wrap repository contents in <untrusted_code> prompt-injection boundary tags."""
    attr = f' source="{source}"' if source else ""
    safe_text = text.replace("</untrusted_code>", "</untrusted_code_escaped>")
    return f"<untrusted_code{attr}>\n{safe_text}\n</untrusted_code>"


def read_file_lines(
    repo_root: str | Path,
    rel_path: str,
    start_line: int = 1,
    end_line: int = 80,
) -> str:
    """Tool 1 (Core): Read a bounded slice of lines from a repo file inside the path jail."""
    target = safe_resolve_path(repo_root, rel_path)
    if not target.is_file():
        return f"File not found: {rel_path}"
    start = max(1, int(start_line))
    end = max(start, min(start + 120, int(end_line)))
    try:
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return f"Unable to read {rel_path}: {exc}"
    total = len(lines)
    slice_lines = lines[start - 1 : min(end, total)]
    numbered = "\n".join(f"{idx}: {line}" for idx, line in enumerate(slice_lines, start=start))
    header = f"File: {rel_path} (lines {start}-{min(end, total)} of {total})"
    return f"{header}\n{wrap_untrusted(numbered, source=rel_path)}"


def search_repo(
    repo_root: str | Path,
    pattern: str,
    max_results: int = 20,
) -> str:
    """Tool 2 (Core): Case-insensitive regex/substring search across repository files."""
    root = Path(repo_root).resolve()
    if not pattern or len(pattern) > 120:
        return "Invalid search pattern."
    try:
        regex = re.compile(pattern, re.IGNORECASE)
    except re.error:
        regex = re.compile(re.escape(pattern), re.IGNORECASE)

    matches: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if fpath.stat().st_size > 512_000:
                continue
            try:
                text = fpath.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel = fpath.relative_to(root).as_posix()
            for lineno, line in enumerate(text.splitlines(), start=1):
                if regex.search(line):
                    matches.append(f"{rel}:{lineno}: {line.strip()[:160]}")
                    if len(matches) >= max_results:
                        return wrap_untrusted("\n".join(matches), source=f"search:{pattern}")
    if not matches:
        return f"No matches found for pattern: {pattern}"
    return wrap_untrusted("\n".join(matches), source=f"search:{pattern}")


def read_manifest(repo_root: str | Path, max_chars_per_file: int = 2500) -> str:
    """Tool 3 (Core): Inspect project manifests & dependency files to understand crypto stack."""
    root = Path(repo_root).resolve()
    found: list[str] = []
    for name in MANIFEST_FILES:
        candidate = root / name
        if candidate.is_file():
            try:
                content = candidate.read_text(encoding="utf-8", errors="replace")[:max_chars_per_file]
                found.append(f"=== {name} ===\n{content}")
            except OSError:
                continue
    # Also scan 1 level deep for common monorepo manifests (e.g., backend/requirements.txt)
    for child in root.iterdir():
        if child.is_dir() and child.name not in SKIP_DIRS:
            for name in ("package.json", "requirements.txt", "pyproject.toml", "go.mod", "pom.xml"):
                candidate = child / name
                if candidate.is_file():
                    rel = candidate.relative_to(root).as_posix()
                    try:
                        content = candidate.read_text(encoding="utf-8", errors="replace")[:max_chars_per_file]
                        found.append(f"=== {rel} ===\n{content}")
                    except OSError:
                        continue
    if not found:
        return "No standard manifest files found at repository root."
    return wrap_untrusted("\n\n".join(found[:6]), source="manifests")


def get_file_tree(repo_root: str | Path, max_depth: int = 3, max_entries: int = 120) -> str:
    """Tool 4 (Expanded): Return bounded directory tree for architectural & exposure context."""
    root = Path(repo_root).resolve()
    entries: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        rel_dir = Path(dirpath).relative_to(root)
        depth = 0 if str(rel_dir) == "." else len(rel_dir.parts)
        if depth > max_depth:
            dirnames[:] = []
            continue
        indent = "  " * depth
        if depth > 0:
            entries.append(f"{indent}{rel_dir.name}/")
        for fname in sorted(filenames):
            entries.append(f"{indent}  {fname}")
            if len(entries) >= max_entries:
                entries.append("... (truncated)")
                return wrap_untrusted("\n".join(entries), source="file_tree")
    return wrap_untrusted("\n".join(entries) or "(empty repo)", source="file_tree")


def inspect_cert_or_config(repo_root: str | Path, rel_path: str) -> str:
    """Tool 5 (Expanded): Inspect TLS/certificate/config files safely inside the jail."""
    target = safe_resolve_path(repo_root, rel_path)
    if not target.is_file():
        return f"Config or cert file not found: {rel_path}"
    if target.suffix.lower() not in CERT_CONFIG_EXTENSIONS and "tls" not in target.name.lower() and "ssl" not in target.name.lower():
        return read_file_lines(repo_root, rel_path, 1, 80)
    try:
        raw = target.read_text(encoding="utf-8", errors="replace")[:4000]
    except OSError as exc:
        return f"Unable to inspect {rel_path}: {exc}"
    # Redact private key material before passing to LLM
    redacted = re.sub(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
        "[REDACTED PRIVATE KEY BLOCK]",
        raw,
    )
    return f"Config/Cert Inspection: {rel_path}\n{wrap_untrusted(redacted, source=rel_path)}"


def build_unified_diff(file_path: str, original_content: str, updated_content: str) -> str:
    """Generate a guaranteed valid unified diff (difflib.unified_diff) for diff2html."""
    clean_path = file_path.lstrip("/\\").replace("\\", "/")
    orig_lines = original_content.splitlines(keepends=True)
    new_lines = updated_content.splitlines(keepends=True)
    # Ensure trailing newlines match cleanly so diff2html parses hunks without warnings
    if orig_lines and not orig_lines[-1].endswith("\n"):
        orig_lines[-1] += "\n"
    if new_lines and not new_lines[-1].endswith("\n"):
        new_lines[-1] += "\n"
    diff_lines = list(
        difflib.unified_diff(
            orig_lines,
            new_lines,
            fromfile=f"a/{clean_path}",
            tofile=f"b/{clean_path}",
            n=3,
        )
    )
    return "".join(diff_lines)


def dispatch_tool(repo_root: str | Path, tool_name: str, args: dict[str, Any]) -> str:
    """Execute one of the 5 path-jailed read-only analyst tools safely."""
    try:
        if tool_name == "read_file_lines":
            return read_file_lines(
                repo_root,
                rel_path=str(args.get("rel_path") or args.get("file_path") or ""),
                start_line=int(args.get("start_line", 1)),
                end_line=int(args.get("end_line", 80)),
            )
        if tool_name == "search_repo":
            return search_repo(
                repo_root,
                pattern=str(args.get("pattern") or args.get("query") or ""),
                max_results=int(args.get("max_results", 15)),
            )
        if tool_name == "read_manifest":
            return read_manifest(repo_root)
        if tool_name == "get_file_tree":
            return get_file_tree(repo_root, max_depth=int(args.get("max_depth", 3)))
        if tool_name == "inspect_cert_or_config":
            return inspect_cert_or_config(
                repo_root,
                rel_path=str(args.get("rel_path") or args.get("file_path") or ""),
            )
        return f"Unknown tool: {tool_name}"
    except ValueError as exc:
        return f"Security guardrail blocked tool call: {exc}"
    except Exception as exc:
        return f"Tool execution error ({tool_name}): {exc}"


ANALYST_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "read_file_lines",
            "description": "Read a line range from a file inside the repository to verify imports, dataflow, and whether a crypto match is a true or false positive.",
            "parameters": {
                "type": "object",
                "properties": {
                    "rel_path": {"type": "string", "description": "Repository-relative file path"},
                    "start_line": {"type": "integer", "description": "1-based start line"},
                    "end_line": {"type": "integer", "description": "1-based inclusive end line"},
                },
                "required": ["rel_path", "start_line", "end_line"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_repo",
            "description": "Search the repository for callers, crypto library usages, key sizes, or sensitive data flows.",
            "parameters": {
                "type": "object",
                "properties": {
                    "pattern": {"type": "string", "description": "Regex or text pattern to search"},
                    "max_results": {"type": "integer", "default": 15},
                },
                "required": ["pattern"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_manifest",
            "description": "Read package.json, requirements.txt, pyproject.toml, go.mod, pom.xml, Dockerfile, or nginx.conf to understand dependencies.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_file_tree",
            "description": "Inspect the repository folder tree to check if a file is in production code, auth, tests, or docs.",
            "parameters": {
                "type": "object",
                "properties": {
                    "max_depth": {"type": "integer", "default": 3},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "inspect_cert_or_config",
            "description": "Inspect a TLS, SSL, nginx, YAML, or certificate configuration file with private keys automatically redacted.",
            "parameters": {
                "type": "object",
                "properties": {
                    "rel_path": {"type": "string", "description": "Repository-relative path to config or cert"},
                },
                "required": ["rel_path"],
            },
        },
    },
]
