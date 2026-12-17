# QuantumPatch Plugin for OpenAI Codex

Tailored [OpenAI Codex](https://developers.openai.com/codex) plugin for post-quantum cryptography auditing, verified remediation, PR diff review, and CycloneDX 1.6 CBOM generation — without running the QuantumPatch web server.

Licensed under **Apache-2.0** (see [`LICENSE`](LICENSE)).

## Codex-specific features

- **Agent Plugins 1.0 manifest:** [`plugin.json`](plugin.json) declares `skills`, `mcpServers`, and `extensions.com.openai.interface` (`displayName`, `category: "Security"`, starter `defaultPrompt` entries).
- **Clean Codex skills:** All four `SKILL.md` files use standard `name` / `description` frontmatter tuned for Codex's terminal and patch-verification workflow.
- **Native `PostToolUse` hook:** [`hooks.json`](hooks.json) targets `Write|Edit`, resolves the script via `${CODEX_PLUGIN_ROOT}/hooks/post_edit_scan.py`, and runs with `--agent codex` (returning Codex's `{"additionalContext": "..."}` JSON format; off by default).

## Prerequisites

Install the QuantumPatch engine and MCP server so `quantumpatch-mcp` is on your `PATH`:

```bash
pip install ./packages/engine ./packages/mcp
```

## Local installation

Point your local Codex plugin/marketplace configuration at `./packages/plugins/codex`, or copy the directory into your local Codex plugins directory.

## Skills

| Skill | Purpose |
|---|---|
| `pqc-audit` | Read-only workspace or diff audit + crypto dependency check grouped by Wave 1–3 |
| `pqc-fix` | Verified Tier-1 drop-in fixes + reviewable Tier-2 NIST PQC migration plans |
| `pqc-review-pr` | Diff-only PR review flagging blocking Tier-1 vs advisory Tier-2 findings |
| `cbom` | CycloneDX 1.6 CBOM generation (`cbom.json`) + compliance summary |

## Optional post-edit scan hook (off by default)

[`hooks.json`](hooks.json) runs `hooks/post_edit_scan.py --agent codex` after `Write` or `Edit`, exiting immediately unless enabled. To turn it on, trust the hook in Codex (`/hooks`) and set:

```bash
export QUANTUMPATCH_POST_EDIT_HOOK=1
```
