# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Validation and parity tests for the QuantumPatch multi-agent plugins (Claude Code, Codex, Antigravity)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

PLUGINS_ROOT = Path(__file__).resolve().parents[1]
AGENTS = ("claude", "codex", "antigravity")
EXPECTED_SKILLS = ("pqc-audit", "pqc-fix", "pqc-review-pr", "cbom")
MCP_TOOL_NAMES = (
    "scan_workspace",
    "scan_file",
    "scan_git_diff",
    "suggest_and_verify_fix",
    "generate_cbom",
    "audit_crypto_dependencies",
    "probe_tls_endpoint",
)
ANTIGRAVITY_ALLOWED_MANIFEST_KEYS = {
    "name",
    "displayName",
    "version",
    "description",
    "author",
    "homepage",
    "repository",
    "logo",
    "suggestedPrompts",
    "disabled",
}
ANTIGRAVITY_ALLOWED_MCP_KEYS = {
    "command",
    "args",
    "env",
    "cwd",
    "url",
    "headers",
    "disabled",
    "variables",
}
CLAUDE_ONLY_SKILL_KEYS = {"allowed-tools", "disable-model-invocation", "context", "argument-hint"}


def _parse_frontmatter(text: str) -> tuple[dict, str]:
    assert text.startswith("---\n"), "Markdown file must start with YAML frontmatter '---'"
    parts = text.split("---\n", 2)
    assert len(parts) == 3, "YAML frontmatter must be closed with '---'"
    meta = yaml.safe_load(parts[1])
    assert isinstance(meta, dict), "YAML frontmatter must parse to a mapping"
    return meta, parts[2].strip()


def test_shared_assets_in_sync() -> None:
    res = subprocess.run(
        [sys.executable, str(PLUGINS_ROOT / "scripts" / "sync_shared.py"), "--check"],
        text=True,
        capture_output=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr


@pytest.mark.parametrize("agent", AGENTS)
def test_common_bundle_completeness(agent: str) -> None:
    root = PLUGINS_ROOT / agent
    assert (root / "LICENSE").is_file()
    assert (root / "README.md").is_file()
    assert (root / "hooks" / "post_edit_scan.py").is_file()
    assert (root / "references" / "pqc-migration-guide.md").is_file()

    skills_dir = root / "skills"
    found = sorted(p.name for p in skills_dir.iterdir() if p.is_dir())
    assert found == sorted(EXPECTED_SKILLS)

    for skill_name in EXPECTED_SKILLS:
        skill_file = skills_dir / skill_name / "SKILL.md"
        assert skill_file.is_file()
        meta, body = _parse_frontmatter(skill_file.read_text(encoding="utf-8"))
        assert meta.get("name") == skill_name
        assert isinstance(meta.get("description"), str) and len(meta["description"]) >= 20
        assert len(body) >= 100
        assert any(tool in body for tool in MCP_TOOL_NAMES)

    # Tier 2c and sandbox guidance must be surfaced in every agent's pqc-audit and pqc-fix skills
    audit_body = (skills_dir / "pqc-audit" / "SKILL.md").read_text(encoding="utf-8")
    assert "Tier 2c" in audit_body and "data_impact" in audit_body
    fix_body = (skills_dir / "pqc-fix" / "SKILL.md").read_text(encoding="utf-8")
    assert "Tier 2c" in fix_body and "migration_plan" in fix_body
    assert "--sandbox" in fix_body and "sandbox=true" in fix_body


# ---------------------------------------------------------------------------
# Claude Code tailored assertions
# ---------------------------------------------------------------------------


def test_claude_plugin_tailored_structure() -> None:
    root = PLUGINS_ROOT / "claude"

    manifest = json.loads((root / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert manifest["name"] == "quantumpatch"
    assert manifest["license"] == "Apache-2.0"
    assert isinstance(manifest["version"], str) and manifest["version"]

    mcp = json.loads((root / ".mcp.json").read_text(encoding="utf-8"))
    assert mcp["mcpServers"]["quantumpatch"]["command"] == "quantumpatch-mcp"

    # Dedicated read-only auditor subagent
    agent_meta, agent_body = _parse_frontmatter((root / "agents" / "pqc-auditor.md").read_text(encoding="utf-8"))
    assert agent_meta["name"] == "pqc-auditor"
    assert "Write" not in str(agent_meta.get("tools", ""))
    assert "Edit" not in str(agent_meta.get("tools", ""))
    assert "Bash" not in str(agent_meta.get("tools", ""))
    assert len(agent_body) >= 50

    # Claude-specific skill frontmatter tailoring
    fix_meta, _ = _parse_frontmatter((root / "skills" / "pqc-fix" / "SKILL.md").read_text(encoding="utf-8"))
    assert fix_meta.get("disable-model-invocation") is True
    assert fix_meta.get("argument-hint")

    audit_meta, _ = _parse_frontmatter((root / "skills" / "pqc-audit" / "SKILL.md").read_text(encoding="utf-8"))
    assert "Write" not in (audit_meta.get("allowed-tools") or [])
    assert "Edit" not in (audit_meta.get("allowed-tools") or [])

    pr_meta, _ = _parse_frontmatter((root / "skills" / "pqc-review-pr" / "SKILL.md").read_text(encoding="utf-8"))
    assert pr_meta.get("context") == "fork"
    assert "Write" not in (pr_meta.get("allowed-tools") or [])

    hooks = json.loads((root / "hooks" / "hooks.json").read_text(encoding="utf-8"))
    entry = hooks["hooks"]["PostToolUse"][0]
    assert entry["matcher"] == "Edit|Write"
    assert "${CLAUDE_PLUGIN_ROOT}/hooks/post_edit_scan.py" in entry["hooks"][0]["command"]
    assert "--agent claude" in entry["hooks"][0]["command"]


# ---------------------------------------------------------------------------
# OpenAI Codex tailored assertions
# ---------------------------------------------------------------------------


def test_codex_plugin_tailored_structure() -> None:
    root = PLUGINS_ROOT / "codex"

    manifest = json.loads((root / "plugin.json").read_text(encoding="utf-8"))
    assert manifest["name"] == "quantumpatch"
    assert manifest["skills"] == "./skills/"
    assert manifest["mcpServers"] == "./.mcp.json"
    iface = manifest["extensions"]["com.openai"]["interface"]
    assert iface["displayName"] == "QuantumPatch"
    assert iface["category"] == "Security"
    assert isinstance(iface["defaultPrompt"], list) and len(iface["defaultPrompt"]) == 3

    compat = root / ".codex-plugin" / "plugin.json"
    assert not compat.exists(), "Codex plugin should have a single root plugin.json (no duplicate .codex-plugin manifest)"

    mcp = json.loads((root / ".mcp.json").read_text(encoding="utf-8"))
    assert mcp["mcpServers"]["quantumpatch"]["command"] == "quantumpatch-mcp"

    # Codex skills stay clean (no Claude-only frontmatter or tool-name prefixes)
    for skill_name in EXPECTED_SKILLS:
        text = (root / "skills" / skill_name / "SKILL.md").read_text(encoding="utf-8")
        meta, body = _parse_frontmatter(text)
        assert not (set(meta.keys()) & CLAUDE_ONLY_SKILL_KEYS)
        assert "mcp__quantumpatch__" not in body

    hooks = json.loads((root / "hooks.json").read_text(encoding="utf-8"))
    entry = hooks["hooks"]["PostToolUse"][0]
    assert entry["matcher"] == "Write|Edit"
    assert "${CODEX_PLUGIN_ROOT}/hooks/post_edit_scan.py" in entry["hooks"][0]["command"]
    assert "--agent codex" in entry["hooks"][0]["command"]


# ---------------------------------------------------------------------------
# Google Antigravity tailored assertions
# ---------------------------------------------------------------------------


def test_antigravity_plugin_tailored_structure() -> None:
    root = PLUGINS_ROOT / "antigravity"

    manifest = json.loads((root / "plugin.json").read_text(encoding="utf-8"))
    assert manifest["name"] == "quantumpatch"
    assert manifest["displayName"] == "QuantumPatch"
    unknown_keys = set(manifest.keys()) - ANTIGRAVITY_ALLOWED_MANIFEST_KEYS
    assert not unknown_keys, f"Antigravity silently drops unknown keys: {unknown_keys}"
    assert isinstance(manifest.get("suggestedPrompts"), list) and len(manifest["suggestedPrompts"]) == 3

    mcp = json.loads((root / "mcp_config.json").read_text(encoding="utf-8"))
    qp = mcp["mcpServers"]["quantumpatch"]
    assert qp["command"] == "quantumpatch-mcp"
    assert not (set(qp.keys()) - ANTIGRAVITY_ALLOWED_MCP_KEYS)

    # Always-on plugin rule: plain markdown (no frontmatter) and well under 24 KB limit
    rules_path = root / "rules" / "AGENTS.md"
    assert rules_path.is_file()
    rules_text = rules_path.read_text(encoding="utf-8")
    assert not rules_text.startswith("---\n")
    assert len(rules_text.encode("utf-8")) < 24_000

    # Dedicated Antigravity subagent
    agent_meta, _ = _parse_frontmatter((root / "agents" / "pqc-auditor.md").read_text(encoding="utf-8"))
    assert agent_meta["name"] == "quantumpatch-auditor"
    assert agent_meta["subagent"] is True
    assert agent_meta["mainAgent"] is False
    assert agent_meta["tools"] == ["read_file"]

    # Antigravity skills: clean frontmatter, no Claude-only fields
    for skill_name in EXPECTED_SKILLS:
        text = (root / "skills" / skill_name / "SKILL.md").read_text(encoding="utf-8")
        meta, body = _parse_frontmatter(text)
        assert not (set(meta.keys()) & CLAUDE_ONLY_SKILL_KEYS)
        assert "mcp__quantumpatch__" not in body

    # Antigravity root hooks.json uses named-hook schema with native enabled: false
    hooks = json.loads((root / "hooks.json").read_text(encoding="utf-8"))
    assert "hooks" not in hooks
    hook_def = hooks["quantumpatch-post-edit"]
    assert hook_def["enabled"] is False
    entry = hook_def["PostToolUse"][0]
    assert entry["matcher"] == "edit_file|write_file"
    assert "./hooks/post_edit_scan.py" in entry["hooks"][0]["command"]
    assert "--agent antigravity" in entry["hooks"][0]["command"]


# ---------------------------------------------------------------------------
# Universal post-edit hook runtime tests (all 3 agent contracts)
# ---------------------------------------------------------------------------


def _run_hook(agent: str, payload: str, *, enabled: bool) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "QUANTUMPATCH_POST_EDIT_HOOK"}
    if enabled:
        env["QUANTUMPATCH_POST_EDIT_HOOK"] = "1"
    return subprocess.run(
        [sys.executable, str(PLUGINS_ROOT / "shared" / "post_edit_scan.py"), "--agent", agent],
        input=payload,
        text=True,
        capture_output=True,
        env=env,
        check=False,
    )


def test_hook_off_by_default_across_all_agents(tmp_path: Path) -> None:
    vuln = tmp_path / "weak.py"
    vuln.write_text("import hashlib\nd = hashlib.md5(b'data').hexdigest()\n", encoding="utf-8")

    claude_res = _run_hook("claude", json.dumps({"cwd": str(tmp_path), "tool_input": {"file_path": "weak.py"}}), enabled=False)
    assert claude_res.returncode == 0 and claude_res.stdout.strip() == ""

    codex_res = _run_hook("codex", json.dumps({"cwd": str(tmp_path), "tool_input": {"file_path": "weak.py"}}), enabled=False)
    assert codex_res.returncode == 0 and codex_res.stdout.strip() == ""

    agy_payload = json.dumps({"cwd": str(tmp_path), "hookEventName": "PostToolUse", "toolCall": {"args": {"Path": str(vuln)}}})
    agy_res = _run_hook("antigravity", agy_payload, enabled=False)
    assert agy_res.returncode == 0 and json.loads(agy_res.stdout) == {}


def test_hook_enabled_formats_output_per_agent(tmp_path: Path) -> None:
    vuln = tmp_path / "weak.py"
    vuln.write_text("import hashlib\nd = hashlib.md5(b'data').hexdigest()\n", encoding="utf-8")

    # Claude Code contract
    claude_res = _run_hook("claude", json.dumps({"cwd": str(tmp_path), "tool_input": {"file_path": "weak.py"}}), enabled=True)
    assert claude_res.returncode == 0
    claude_out = json.loads(claude_res.stdout)
    assert claude_out["hookSpecificOutput"]["hookEventName"] == "PostToolUse"
    assert "MD5" in claude_out["hookSpecificOutput"]["additionalContext"]

    # Codex contract
    codex_res = _run_hook("codex", json.dumps({"cwd": str(tmp_path), "tool_input": {"file_path": "weak.py"}}), enabled=True)
    assert codex_res.returncode == 0
    codex_out = json.loads(codex_res.stdout)
    assert set(codex_out.keys()) == {"additionalContext"}
    assert "MD5" in codex_out["additionalContext"]

    # Antigravity strict protojson contract (camelCase stdin -> overwriteResult only)
    agy_payload = json.dumps({
        "cwd": str(tmp_path),
        "hookEventName": "PostToolUse",
        "toolCall": {"name": "edit_file", "args": {"Path": str(vuln)}},
    })
    agy_res = _run_hook("antigravity", agy_payload, enabled=True)
    assert agy_res.returncode == 0
    agy_out = json.loads(agy_res.stdout)
    assert set(agy_out.keys()) == {"overwriteResult"}
    assert "MD5" in agy_out["overwriteResult"]


def test_hook_clean_file_and_malformed_input(tmp_path: Path) -> None:
    clean = tmp_path / "clean.py"
    clean.write_text("import hashlib\nd = hashlib.sha256(b'data').hexdigest()\n", encoding="utf-8")

    for raw in (
        json.dumps({"cwd": str(tmp_path), "tool_input": {"file_path": "clean.py"}}),
        json.dumps({"cwd": str(tmp_path), "tool_input": {"file_path": "missing.py"}}),
        "not json",
        "",
    ):
        res_claude = _run_hook("claude", raw, enabled=True)
        assert res_claude.returncode == 0 and res_claude.stdout.strip() == ""
        res_agy = _run_hook("antigravity", raw, enabled=True)
        assert res_agy.returncode == 0 and json.loads(res_agy.stdout) == {}


def test_antigravity_hook_never_hides_tool_error(tmp_path: Path) -> None:
    vuln = tmp_path / "weak.py"
    vuln.write_text("import hashlib\nd = hashlib.md5(b'data').hexdigest()\n", encoding="utf-8")

    # Even when the file contains weak crypto, a failed edit (payload.error set) must NOT emit overwriteResult.
    agy_error_payload = json.dumps({
        "cwd": str(tmp_path),
        "hookEventName": "PostToolUse",
        "error": "edit_file failed: target text not found",
        "toolCall": {"name": "edit_file", "args": {"Path": str(vuln)}},
    })
    res = _run_hook("antigravity", agy_error_payload, enabled=True)
    assert res.returncode == 0
    assert json.loads(res.stdout) == {}


def test_hook_prints_stderr_hint_when_engine_import_fails(tmp_path: Path) -> None:
    vuln = tmp_path / "weak.py"
    vuln.write_text("import hashlib\nd = hashlib.md5(b'data').hexdigest()\n", encoding="utf-8")
    payload = json.dumps({"cwd": str(tmp_path), "tool_input": {"file_path": "weak.py"}})

    # Shadow quantumpatch_engine with a broken stub via PYTHONPATH so ImportError triggers cleanly.
    fake_pkg = tmp_path / "shadow_pkg"
    fake_pkg.mkdir()
    (fake_pkg / "quantumpatch_engine.py").write_text("raise ImportError('simulated missing engine')\n", encoding="utf-8")

    env = dict(os.environ, QUANTUMPATCH_POST_EDIT_HOOK="1", PYTHONPATH=str(fake_pkg))
    res = subprocess.run(
        [sys.executable, str(PLUGINS_ROOT / "shared" / "post_edit_scan.py"), "--agent", "claude"],
        input=payload,
        text=True,
        capture_output=True,
        env=env,
        check=False,
    )
    assert res.returncode == 0
    assert res.stdout.strip() == ""
    assert "could not import quantumpatch_engine" in res.stderr


def test_consumers_import_only_from_engine_public_api() -> None:
    """Enforce that plugins, CLI, and MCP import exclusively from top-level quantumpatch_engine."""
    import ast

    packages_root = PLUGINS_ROOT.parent
    files_to_check = [
        PLUGINS_ROOT / "shared" / "post_edit_scan.py",
        *sorted((packages_root / "cli" / "quantumpatch_cli").glob("*.py")),
        *sorted((packages_root / "mcp" / "quantumpatch_mcp").glob("*.py")),
    ]
    violations: list[str] = []
    for path in files_to_check:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("quantumpatch_engine."):
                violations.append(f"{path.relative_to(packages_root)}:{node.lineno} imports {node.module}")
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("quantumpatch_engine."):
                        violations.append(f"{path.relative_to(packages_root)}:{node.lineno} imports {alias.name}")
    assert violations == [], f"Private engine submodule imports found:\n" + "\n".join(violations)


def test_plugin_hooks_have_no_shell_or_exec_invocations() -> None:
    """Confirm post-edit hooks never invoke subprocess, shell, eval, or exec."""
    import ast

    hook_files = [
        PLUGINS_ROOT / "shared" / "post_edit_scan.py",
        *(PLUGINS_ROOT / agent / "hooks" / "post_edit_scan.py" for agent in AGENTS),
    ]
    forbidden_imports = {"subprocess", "shlex", "pty", "popen2"}
    forbidden_calls = {"eval", "exec", "compile", "system", "popen", "spawnl", "spawnv"}
    violations: list[str] = []

    for path in hook_files:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] in forbidden_imports:
                        violations.append(f"{path}:{node.lineno} imports {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                if node.module.split(".")[0] in forbidden_imports:
                    violations.append(f"{path}:{node.lineno} imports from {node.module}")
            elif isinstance(node, ast.Call):
                name = ""
                if isinstance(node.func, ast.Name):
                    name = node.func.id
                elif isinstance(node.func, ast.Attribute):
                    name = node.func.attr
                if name in forbidden_calls:
                    violations.append(f"{path}:{node.lineno} calls {name}()")
    assert violations == [], "Unsafe shell/exec calls in plugin hooks:\n" + "\n".join(violations)


def _run_hook_bytes(agent: str, payload: bytes, *, enabled: bool = True) -> subprocess.CompletedProcess[bytes]:
    env = {k: v for k, v in os.environ.items() if k != "QUANTUMPATCH_POST_EDIT_HOOK"}
    if enabled:
        env["QUANTUMPATCH_POST_EDIT_HOOK"] = "1"
    return subprocess.run(
        [sys.executable, str(PLUGINS_ROOT / "shared" / "post_edit_scan.py"), "--agent", agent],
        input=payload,
        capture_output=True,
        env=env,
        check=False,
    )


def test_hook_fuzz_odd_filenames_invalid_utf8_long_paths_binary_and_escapes(tmp_path: Path) -> None:
    """Fuzz post_edit_scan.py: it must never crash (non-zero exit) or scan outside cwd."""
    workspace = tmp_path / "ws"
    outside = tmp_path / "outside"
    workspace.mkdir()
    outside.mkdir()

    # 1. Odd filename with spaces, parens, quotes, and shell metacharacters ($HOME, backticks)
    weird_name = "my file (1) $HOME 'test'.py"
    (workspace / weird_name).write_text("import hashlib\nh = hashlib.md5(b'a').hexdigest()\n", encoding="utf-8")
    res_weird = _run_hook("claude", json.dumps({"cwd": str(workspace), "tool_input": {"file_path": weird_name}}), enabled=True)
    assert res_weird.returncode == 0
    out_weird = json.loads(res_weird.stdout)
    assert "MD5" in out_weird["hookSpecificOutput"]["additionalContext"]

    # 2. Binary file disguised with .py extension -> skipped cleanly, exit 0
    (workspace / "binary.py").write_bytes(b"\x00\x01\x02import hashlib\nhashlib.md5(b'x')\x00")
    res_bin = _run_hook("claude", json.dumps({"cwd": str(workspace), "tool_input": {"file_path": "binary.py"}}), enabled=True)
    assert res_bin.returncode == 0 and res_bin.stdout.strip() == ""

    # 3. Oversized file (> 512 KiB) -> skipped cleanly, exit 0
    (workspace / "huge.py").write_text("# " + ("x" * (600 * 1024)) + "\nimport hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    res_huge = _run_hook("claude", json.dumps({"cwd": str(workspace), "tool_input": {"file_path": "huge.py"}}), enabled=True)
    assert res_huge.returncode == 0 and res_huge.stdout.strip() == ""

    # 4. Path escaping cwd (../outside/secret.py and symlink outside cwd) -> never scanned, exit 0
    outside_secret = outside / "secret.py"
    outside_secret.write_text("import hashlib\nh = hashlib.md5(b'secret').hexdigest()\n", encoding="utf-8")
    for escape_path in ("../outside/secret.py", str(outside_secret)):
        res_esc = _run_hook("claude", json.dumps({"cwd": str(workspace), "tool_input": {"file_path": escape_path}}), enabled=True)
        assert res_esc.returncode == 0 and res_esc.stdout.strip() == ""

    escape_link = workspace / "link_out.py"
    try:
        escape_link.symlink_to(outside_secret)
    except OSError:
        pass
    else:
        res_link = _run_hook("claude", json.dumps({"cwd": str(workspace), "tool_input": {"file_path": "link_out.py"}}), enabled=True)
        assert res_link.returncode == 0 and res_link.stdout.strip() == ""

    # 5. Hostile / malformed byte payloads: invalid UTF-8, null bytes, newlines, ultra-long paths, huge stdin, bad JSON shapes
    fuzz_payloads: list[bytes] = [
        b"\xff\xfe\x80\x81not-utf8",
        b'{"cwd": "' + str(workspace).encode("utf-8") + b'", "tool_input": {"file_path": "weak\x00.py"}}',
        json.dumps({"cwd": str(workspace), "tool_input": {"file_path": "odd\nname\r\n.py"}}).encode("utf-8"),
        json.dumps({"cwd": str(workspace), "tool_input": {"file_path": "a/" * 2500 + "weak.py"}}).encode("utf-8"),
        json.dumps({"cwd": "bad\x00cwd", "tool_input": {"file_path": weird_name}}).encode("utf-8"),
        b"[]",
        b"12345",
        b"null",
        json.dumps({"cwd": str(workspace), "tool_input": 42}).encode("utf-8"),
        json.dumps({"cwd": str(workspace), "toolCall": {"args": ["not", "a", "dict"]}}).encode("utf-8"),
        json.dumps({"cwd": str(workspace), "tool_input": {"file_path": str(workspace)}}).encode("utf-8"),  # directory
        b'{"pad": "' + (b"X" * (2 * 1024 * 1024 + 64)) + b'"}',  # > 2 MiB stdin cap
    ]
    for agent in AGENTS:
        for raw_payload in fuzz_payloads:
            res = _run_hook_bytes(agent, raw_payload, enabled=True)
            assert res.returncode == 0, f"Hook crashed for agent={agent} on payload={raw_payload[:80]!r}: stderr={res.stderr!r}"
            if agent == "antigravity":
                assert json.loads(res.stdout.decode("utf-8")) == {}
            else:
                assert res.stdout.strip() == b""


def test_package_pyproject_wheel_scope_and_no_secrets() -> None:
    """Confirm CLI and MCP pyproject.toml only package their own module and contain no .env or key fixtures."""
    import tomllib

    packages_root = PLUGINS_ROOT.parent
    for pkg_dir, mod_name in (("cli", "quantumpatch_cli"), ("mcp", "quantumpatch_mcp"), ("engine", "quantumpatch_engine")):
        root = packages_root / pkg_dir
        cfg = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
        includes = cfg.get("tool", {}).get("setuptools", {}).get("packages", {}).get("find", {}).get("include", [])
        assert includes == [f"{mod_name}*"], f"{pkg_dir}/pyproject.toml unexpected package include: {includes}"
        # Confirm no .env files or fixtures/keys exist inside the package source tree
        src_tree = root / mod_name
        bad_files = [
            p.relative_to(root).as_posix()
            for p in src_tree.rglob("*")
            if p.is_file() and (p.name == ".env" or p.name.startswith(".env.") or "fixtures/keys" in p.as_posix())
        ]
        assert bad_files == [], f"Unexpected sensitive/fixture files in {src_tree}: {bad_files}"
