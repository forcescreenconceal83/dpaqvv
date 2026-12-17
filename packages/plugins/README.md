# QuantumPatch Agent Plugins

Versatile multi-agent plugin suite bundling [`quantumpatch-mcp`](../mcp/README.md) with tailored plugins for **Claude Code**, **OpenAI Codex**, and **Google Antigravity** — built on one shared core so rules and scanning logic never drift.

Licensed under **Apache-2.0** (see [`LICENSE`](LICENSE)).

## Architecture: shared core + tailored bundles

The three coding agents share the same MCP server (`quantumpatch-mcp`) and PQC migration rules, but differ in manifest schemas, MCP filenames, hook contracts, and agent-specific primitives (subagents, rules, skill frontmatter). Each directory under `packages/plugins/` is therefore **100% self-contained and installable standalone**, while shared code stays synced from `shared/`:

| Component | `shared/` (source of truth) | `claude/` (Claude Code) | `codex/` (OpenAI Codex) | `antigravity/` (Google Antigravity) |
|---|---|---|---|---|
| **Manifest** | — | `.claude-plugin/plugin.json` | `plugin.json` (Agent Plugins 1.0 + `extensions.com.openai`) | `plugin.json` (strict schema + 3 `suggestedPrompts`) |
| **MCP config** | `quantumpatch-mcp` | `.mcp.json` | `.mcp.json` | `mcp_config.json` |
| **Skills (4)** | `pqc-migration-guide.md` | `argument-hint`, read-only `allowed-tools`, `context: fork`, `disable-model-invocation: true` on `pqc-fix` | Clean `name`/`description`, terminal & patch-test workflow | Third-person triggers, progressive disclosure, artifact-friendly output |
| **Subagent / Rules** | — | `agents/pqc-auditor.md` (read-only `tools` boundary) | — | `rules/AGENTS.md` (always-on guardrails) + `agents/pqc-auditor.md` (`subagent: true`) |
| **Post-edit hook** | `post_edit_scan.py` (`--agent` adapter) | `hooks/hooks.json` (`Edit\|Write`, `${CLAUDE_PLUGIN_ROOT}`, `hookSpecificOutput.additionalContext`) | `hooks.json` (`Write\|Edit`, `additionalContext`) | `hooks.json` (named hook, `"enabled": false`, `edit_file\|write_file`, camelCase stdin, strict protojson stdout) |

## Quick install

First install the engine and MCP server once:

```bash
pip install "./packages/engine[parsers]" ./packages/mcp
```

Then load the plugin for your agent:

- **Claude Code:** `claude --plugin-dir ./packages/plugins/claude` (validate with `claude plugin validate ./packages/plugins/claude`)
- **OpenAI Codex:** load `./packages/plugins/codex` via your local Codex plugin configuration
- **Google Antigravity:** copy `./packages/plugins/antigravity` to `~/.gemini/config/plugins/quantumpatch` (or `.agents/plugins/quantumpatch` in a workspace)

See each plugin's `README.md` for full instructions:
- [`claude/README.md`](claude/README.md)
- [`codex/README.md`](codex/README.md)
- [`antigravity/README.md`](antigravity/README.md)

## Keeping shared assets in sync

After editing anything in `packages/plugins/shared/`, sync the standalone copies and verify parity:

```bash
python packages/plugins/scripts/sync_shared.py
python packages/plugins/scripts/sync_shared.py --check
pytest packages/plugins/tests -v
```
