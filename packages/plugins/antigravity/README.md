# QuantumPatch Plugin for Google Antigravity

Tailored [Google Antigravity](https://antigravity.google/) plugin for post-quantum cryptography auditing, verified remediation, PR diff review, and CycloneDX 1.6 CBOM generation — without running the QuantumPatch web server.

Licensed under **Apache-2.0** (see [`LICENSE`](LICENSE)).

## Antigravity-specific features

- **Strict native manifest:** [`plugin.json`](plugin.json) declares `displayName` and three `suggestedPrompts` for UI cards with no unsupported keys.
- **Native MCP config:** [`mcp_config.json`](mcp_config.json) registers `quantumpatch-mcp` using Antigravity's plugin MCP schema.
- **Always-on guardrails:** [`rules/AGENTS.md`](rules/AGENTS.md) enforces Tier-1 vs Tier-2 boundaries whenever the plugin is enabled.
- **Read-only subagent:** [`agents/pqc-auditor.md`](agents/pqc-auditor.md) declares `subagent: true`, `mainAgent: false`, and `tools: [read_file]` for isolated full-repo scans.
- **Native `PostToolUse` hook (disabled by default):** [`hooks.json`](hooks.json) uses Antigravity's named-hook format with `"enabled": false`, matching `edit_file|write_file`, and runs `./hooks/post_edit_scan.py --agent antigravity` (Antigravity executes plugin hooks with CWD set to the plugin folder and provides `PLUGIN_ROOT` in the environment; the script reads camelCase `toolCall.args.Path`, skips failed edits when `error` is present so tool errors are never hidden, and returns strict protojson `{}` / `overwriteResult`).

## Prerequisites

Install the QuantumPatch engine and MCP server so `quantumpatch-mcp` is on your `PATH`:

```bash
pip install ./packages/engine ./packages/mcp
```

## Local installation

Copy or link this directory into your global Antigravity plugins folder (or workspace `.agents/plugins/quantumpatch`):

- **macOS / Linux:** `~/.gemini/config/plugins/quantumpatch/`
- **Windows:** `%USERPROFILE%\.gemini\config\plugins\quantumpatch\`

Antigravity discovers the plugin automatically on the next turn.

## Skills

| Skill | Purpose |
|---|---|
| `pqc-audit` | Read-only workspace or diff audit + dependency check grouped by Wave 1–3 |
| `pqc-fix` | Verified Tier-1 drop-in fixes + reviewable Tier-2 NIST PQC migration plans |
| `pqc-review-pr` | Diff-only PR review flagging blocking Tier-1 vs advisory Tier-2 findings |
| `cbom` | CycloneDX 1.6 CBOM generation (`cbom.json`) + compliance summary |

## Optional post-edit scan hook (off by default)

[`hooks.json`](hooks.json) ships with `"enabled": false`, and the script also requires `QUANTUMPATCH_POST_EDIT_HOOK=1`. To enable automatic scanning after `edit_file` / `write_file`:

1. Set `"enabled": true` in `hooks.json`.
2. Set `QUANTUMPATCH_POST_EDIT_HOOK=1` in your environment.
