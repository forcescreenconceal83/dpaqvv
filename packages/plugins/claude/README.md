# QuantumPatch Plugin for Claude Code

Tailored [Claude Code](https://code.claude.com/) plugin for post-quantum cryptography auditing, verified remediation, isolated PR review, and CycloneDX 1.6 CBOM generation — without running the QuantumPatch web server.

Licensed under **Apache-2.0** (see [`LICENSE`](LICENSE)).

## Claude-specific features

- **Policy-bounded skills:** `/quantumpatch:pqc-audit` and `/quantumpatch:pqc-review-pr` restrict `allowed-tools` to read-only tools, and `/quantumpatch:pqc-review-pr` runs with `context: fork`.
- **Manual-only remediation:** `/quantumpatch:pqc-fix` sets `disable-model-invocation: true` so Claude never rewrites cryptography unless you explicitly invoke it.
- **Dedicated read-only subagent:** `agents/pqc-auditor.md` isolates large repository scans from your main conversation context.
- **Native `PostToolUse` hook:** [`hooks/hooks.json`](hooks/hooks.json) uses `${CLAUDE_PLUGIN_ROOT}` and emits Claude's `hookSpecificOutput.additionalContext` JSON (off by default).

## Prerequisites

Install the QuantumPatch engine and MCP server so `quantumpatch-mcp` is on your `PATH`:

```bash
pip install "./packages/engine[parsers]" ./packages/mcp
```

## Validate and run locally

```bash
claude plugin validate ./packages/plugins/claude
claude --plugin-dir ./packages/plugins/claude
```

## Skills

| Skill | Purpose | Example |
|---|---|---|
| `/quantumpatch:pqc-audit` | Read-only workspace/diff scan + dependency audit by Wave 1–3 | `/quantumpatch:pqc-audit --profile NIST_PQC` |
| `/quantumpatch:pqc-fix` | Manual-only verified Tier-1 upgrades + Tier-2 migration plans | `/quantumpatch:pqc-fix src/auth.py` |
| `/quantumpatch:pqc-review-pr` | Forked read-only PR diff review (blocking Tier-1 vs advisory Tier-2) | `/quantumpatch:pqc-review-pr origin/main...HEAD` |
| `/quantumpatch:cbom` | CycloneDX 1.6 CBOM export + compliance summary | `/quantumpatch:cbom --profile CNSA_2_0 --out cbom.json` |

## Optional post-edit scan hook (off by default)

To scan edited files automatically after Claude uses `Edit` or `Write`, set `QUANTUMPATCH_POST_EDIT_HOOK=1` in your shell or `.claude/settings.json`:

```json
{
  "env": {
    "QUANTUMPATCH_POST_EDIT_HOOK": "1"
  }
}
```
