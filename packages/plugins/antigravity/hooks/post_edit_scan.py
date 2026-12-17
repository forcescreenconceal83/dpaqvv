# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Universal optional PostToolUse hook for QuantumPatch across Claude Code, Codex, and Antigravity.

Off by default. Set ``QUANTUMPATCH_POST_EDIT_HOOK=1`` (or ``true``/``yes``/``on``) to enable.
Imports exclusively from the top-level ``quantumpatch_engine`` public API.
Fails open (exit 0) on malformed input, oversized/binary files, or unexpected errors so it
never blocks an agent's edit. Never invokes a shell or subprocess.
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from pathlib import Path

ENABLED_VALUES = {"1", "true", "yes", "on"}
MAX_FILE_BYTES = 512 * 1024
MAX_STDIN_BYTES = 2 * 1024 * 1024
MAX_PATH_CHARS = 4096
VALID_AGENTS = ("auto", "claude", "codex", "antigravity")


def is_hook_enabled() -> bool:
    return os.environ.get("QUANTUMPATCH_POST_EDIT_HOOK", "").strip().lower() in ENABLED_VALUES


def detect_agent(payload: dict, requested: str) -> str:
    if requested != "auto":
        return requested
    if "toolCall" in payload or "hookEventName" in payload:
        return "antigravity"
    if "hook_event_name" in payload or "tool_output" in payload:
        return "codex"
    return "claude"


def extract_file_and_cwd(payload: dict) -> tuple[str | None, str | None]:
    cwd = payload.get("cwd") if isinstance(payload.get("cwd"), str) else None
    if not cwd:
        ws = payload.get("workspacePaths")
        if isinstance(ws, list) and ws and isinstance(ws[0], str):
            cwd = ws[0]

    # Claude Code & Codex shape: {"tool_input": {"file_path": "..."}}
    tool_input = payload.get("tool_input")
    if isinstance(tool_input, dict):
        for key in ("file_path", "path", "target_file"):
            val = tool_input.get(key)
            if isinstance(val, str) and val.strip():
                return val, cwd

    # Antigravity camelCase shape: {"toolCall": {"args": {"Path": "..."}}}
    tool_call = payload.get("toolCall")
    if isinstance(tool_call, dict):
        args = tool_call.get("args")
        if isinstance(args, dict):
            for key in ("Path", "TargetFile", "file_path", "path"):
                val = args.get(key)
                if isinstance(val, str) and val.strip():
                    return val, cwd

    return None, cwd


def resolve_edited_file(payload: dict) -> tuple[Path, str, Path] | None:
    raw_path, cwd_raw = extract_file_and_cwd(payload)
    if not raw_path or "\x00" in raw_path or len(raw_path) > MAX_PATH_CHARS:
        return None
    if cwd_raw and ("\x00" in cwd_raw or len(cwd_raw) > MAX_PATH_CHARS):
        return None

    try:
        cwd = Path(cwd_raw).resolve() if cwd_raw and cwd_raw.strip() else Path.cwd().resolve()
        candidate = Path(raw_path)
        joined = candidate if candidate.is_absolute() else (cwd / candidate)
        target = joined.resolve()
        # Reject files outside the workspace root (including symlinks pointing outside cwd).
        rel = target.relative_to(cwd).as_posix()
        st = target.stat()
    except (OSError, ValueError):
        return None

    # Only scan regular files (never FIFOs, sockets, devices, or directories).
    if not stat.S_ISREG(st.st_mode):
        return None

    return target, rel, cwd


def scan_edited_file(target: Path, rel_path: str, cwd: Path) -> list[dict]:
    st = target.stat()
    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_FILE_BYTES:
        return []

    raw_bytes = target.read_bytes()
    if len(raw_bytes) > MAX_FILE_BYTES or b"\x00" in raw_bytes[:8192]:
        return []

    from quantumpatch_engine import detect_language, detect_test_layout, scan_text

    lang = detect_language(target)
    if not lang:
        return []

    text = raw_bytes.decode("utf-8", errors="replace")
    layout = detect_test_layout(cwd) if cwd.is_dir() else None
    candidates = scan_text(rel_path, text, lang, include_mentions=False, test_layout=layout)
    return [
        {
            "line": c.line_start,
            "algorithm": c.algorithm,
            "fix_tier": c.fix_tier,
            "recommended_target": c.recommended_target,
        }
        for c in candidates
        if not c.in_comment and not c.likely_noise and c.detector != "mention"
    ]


def format_summary(rel_path: str, findings: list[dict], agent: str) -> str:
    fix_hint = "/quantumpatch:pqc-fix" if agent == "claude" else "the pqc-fix skill"
    lines = [f"QuantumPatch post-edit scan found {len(findings)} crypto issue(s) in {rel_path}:"]
    for item in findings[:10]:
        lines.append(
            f"- Line {item['line']}: {item['algorithm']} ({item['fix_tier']}) -> {item['recommended_target']}"
        )
    if len(findings) > 10:
        lines.append(f"- ...and {len(findings) - 10} more. Run {fix_hint} for details.")
    return "\n".join(lines)


def format_output(agent: str, summary: str) -> dict:
    if agent == "antigravity":
        # Antigravity PostToolUse uses strict protojson ({} or {"overwriteResult": "..."}).
        # Never called when payload["error"] is present so tool errors are never hidden.
        return {"overwriteResult": f"File updated.\n\n{summary}"}
    if agent == "codex":
        return {"additionalContext": summary}
    return {
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": summary,
        }
    }


def _emit_noop(agent: str) -> int:
    if agent == "antigravity":
        sys.stdout.write("{}\n")
    return 0


def _read_stdin_safe() -> str:
    buf = getattr(sys.stdin, "buffer", None)
    if buf is not None:
        raw_bytes = buf.read(MAX_STDIN_BYTES + 1)
        if len(raw_bytes) > MAX_STDIN_BYTES:
            return ""
        return raw_bytes.decode("utf-8", errors="replace")
    raw_text = sys.stdin.read(MAX_STDIN_BYTES + 1)
    if len(raw_text) > MAX_STDIN_BYTES:
        return ""
    return raw_text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QuantumPatch post-edit cryptographic scan hook.")
    parser.add_argument("--agent", choices=VALID_AGENTS, default="auto")
    args = parser.parse_args(argv)
    agent = args.agent

    try:
        if not is_hook_enabled():
            return _emit_noop(agent)

        raw = _read_stdin_safe()
        if not raw.strip():
            return _emit_noop(agent)

        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            return _emit_noop(agent)

        if not isinstance(payload, dict):
            return _emit_noop(agent)

        agent = detect_agent(payload, args.agent)

        # Never overwrite or hide a failed edit/write tool call (critical for Antigravity overwriteResult).
        if payload.get("error"):
            return _emit_noop(agent)

        resolved = resolve_edited_file(payload)
        if resolved is None:
            return _emit_noop(agent)

        target, rel_path, cwd = resolved
        try:
            findings = scan_edited_file(target, rel_path, cwd)
        except ImportError as exc:
            sys.stderr.write(
                f"quantumpatch post-edit hook: could not import quantumpatch_engine ({exc}). "
                "Install from source (pip install ./packages/engine) in this Python interpreter or unset QUANTUMPATCH_POST_EDIT_HOOK.\n"
            )
            return _emit_noop(agent)

        if not findings:
            return _emit_noop(agent)

        summary = format_summary(rel_path, findings, agent)
        sys.stdout.write(json.dumps(format_output(agent, summary)) + "\n")
        return 0
    except Exception:
        return _emit_noop(agent)


if __name__ == "__main__":
    raise SystemExit(main())
