# QuantumPatch MCP Server (`quantumpatch-mcp`)

Official Model Context Protocol (`mcp` SDK) server for Claude Code, OpenAI Codex, Google Antigravity, Cursor, Windsurf, and VS Code Copilot.

Supports both **local `stdio` mode** (default) and **authenticated Streamable HTTP mode** for shared team servers.

## Install

Not on PyPI yet, so install it from GitHub. You need Python 3.11+ and git.

With [uv](https://docs.astral.sh/uv/) (its own isolated environment, `quantumpatch-mcp` on your `PATH`):

```bash
uv tool install --with "quantumpatch-engine[parsers] @ git+https://github.com/Abbas-coding/quantumpatch.git#subdirectory=packages/engine" \
  "quantumpatch-mcp @ git+https://github.com/Abbas-coding/quantumpatch.git#subdirectory=packages/mcp"
```

Or with pip, inside a virtual environment:

```bash
pip install "quantumpatch-engine[parsers] @ git+https://github.com/Abbas-coding/quantumpatch.git#subdirectory=packages/engine" \
  "quantumpatch-mcp @ git+https://github.com/Abbas-coding/quantumpatch.git#subdirectory=packages/mcp"
```

Then add it to your editor. For Claude Code:

```bash
claude mcp add quantumpatch -- quantumpatch-mcp
```

For others, use the JSON under [Local mode](#local-mode-stdio-default). If your editor can't find the command (apps
started from a menu often have a shorter `PATH`), put the full path there, as printed by `which quantumpatch-mcp`.

Then ask your agent something like *"Scan this project for quantum-vulnerable cryptography."*

## Tools & risk profile

Each tool's local filesystem, subprocess, and network capabilities:

| Tool | Local FS read | Local FS write | Subprocess / Docker | Outbound network | Key mitigations |
|---|---|---|---|---|---|
| `scan_workspace` | Reads source files & `quantumpatch.yaml` under `workspace_path` | None | None | None | Optional `--allowed-roots` jail |
| `scan_file` | Reads a single file under `workspace_path` | None | None | None | Path jail (`safe_resolve_path`), rejects `..`, absolute paths & symlinks escaping root, optional `--allowed-roots` |
| `scan_git_diff` | Reads git diff & modified files under `workspace_path` | None | Runs `git diff` locally | None | Optional `--allowed-roots` jail |
| `suggest_and_verify_fix` | Reads target file under `workspace_path` | Only when `apply=True` on verified Tier-1 (never Tier-2 or Tier-2c) | Runs syntax check (`py_compile` / `node --check`) and optional network-less Docker sandbox (`sandbox=True`) | None (Go prefetch only if `sandbox=True` on a Go module) | Path jail + rejects symlinks on read/write/rollback, Tier-2/Tier-2c auto-apply block, optional `--allowed-roots` |
| `generate_cbom` | Reads source files under `workspace_path` | None | None | None | Optional `--allowed-roots` jail |
| `audit_crypto_dependencies` | Reads manifests & lockfiles under `workspace_path` | None | None | None | Optional `--allowed-roots` jail |
| `probe_tls_endpoint` | None | None | None | Outbound TCP/TLS to `<domain>:<port>` | Domain regex + blocks private/loopback/link-local/multicast IPs; treat as an outbound network probe in multi-tenant HTTP deployments |

## Local mode (`stdio`, default)

Run `quantumpatch-mcp` with no flags (or `--transport stdio`).

```json
{
  "mcpServers": {
    "quantumpatch": {
      "command": "quantumpatch-mcp",
      "args": []
    }
  }
}
```

## Server mode (`streamable-http`)

Run one `quantumpatch-mcp` server for a team and connect editors over Streamable HTTP (`/mcp`).

### 1. Start the server

Streamable HTTP mode **requires** a QuantumPatch backend URL (`--backend-url` or `QP_BACKEND_URL`) to validate incoming `X-API-Key: qp_...` (or `Authorization: Bearer qp_...`) tokens against the backend's `GET /api/orgs/current` endpoint:

```bash
export QP_BACKEND_URL=https://quantumpatch.example.com
quantumpatch-mcp \
  --transport streamable-http \
  --host 0.0.0.0 \
  --port 8001 \
  --allowed-hosts "mcp.example.com:443,mcp.example.com"
```

#### Useful flags

| Flag | Default | Description |
|---|---|---|
| `--transport` | `stdio` | `stdio` or `streamable-http` |
| `--host` | `127.0.0.1` | Bind host in HTTP mode |
| `--port` | `8001` | Bind port in HTTP mode |
| `--path` | `/mcp` | Streamable HTTP endpoint path |
| `--backend-url` | `$QP_BACKEND_URL` | QuantumPatch backend base URL for API-key verification |
| `--stateless` | off | Run without server-side MCP session state (for horizontal scaling) |
| `--json-response` | off | Return `application/json` instead of SSE streams |
| `--allowed-hosts` | *(auto)* | Comma-separated `Host` headers permitted by DNS-rebinding protection behind a reverse proxy |
| `--allowed-origins` | *(loopback only)* | Comma-separated HTTP `Origin` headers permitted (`$QP_MCP_ALLOWED_ORIGINS`); foreign origins receive `403` |
| `--max-body-bytes` | `1048576` (1 MiB) | Maximum HTTP request body size (`$QP_MCP_MAX_BODY_BYTES`); enforced on `Content-Length` and chunked bodies (`413`) |
| `--rate-limit-rpm` | `120` | Authenticated requests per minute per API key (`$QP_MCP_RATE_LIMIT_RPM`, `0` disables); excess receives `429` + `Retry-After` |
| `--allowed-roots` | *(unrestricted)* | Comma-separated workspace root directories (`$QP_MCP_ALLOWED_ROOTS`) that filesystem tools are allowed to access |
| `--allow-unauthenticated-local` | off | **Dev only:** disable API-key auth (refused unless `--host` is loopback: `127.0.0.1`, `localhost`, or `::1`) |

A lightweight `GET /healthz` endpoint is available without authentication for container/load-balancer readiness checks.

### 2. Connect a client

Create an API key (`qp_...`) in QuantumPatch (**Settings → API Keys**) and point your editor's Streamable HTTP MCP config at the server:

#### Claude Code / Codex / Cursor (`.mcp.json`)

```json
{
  "mcpServers": {
    "quantumpatch": {
      "type": "http",
      "url": "https://mcp.example.com/mcp",
      "headers": {
        "X-API-Key": "qp_your_api_key_here"
      }
    }
  }
}
```

#### Google Antigravity (`mcp_config.json`)

```json
{
  "mcpServers": {
    "quantumpatch": {
      "url": "https://mcp.example.com/mcp",
      "headers": {
        "X-API-Key": "${QP_API_KEY}"
      },
      "variables": [
        {
          "name": "QP_API_KEY",
          "title": "QuantumPatch API Key",
          "description": "Organization API key (qp_...) created in QuantumPatch Settings."
        }
      ]
    }
  }
}
```

### Security behavior

- **Mandatory API-key auth:** Every request to `/mcp` must present `X-API-Key: qp_...` or `Authorization: Bearer qp_...`. Verification fails closed: missing/invalid/revoked/expired keys return `401`, and backend outages return `503`.
- **Immediate revocation (0 s cache TTL):** Keys are verified live against `GET {QP_BACKEND_URL}/api/orgs/current` on every HTTP request with **no in-memory key cache**, so revoking or expiring a key in QuantumPatch takes effect immediately on the next request.
- **No API-key logging:** Raw `qp_...` keys are never logged, stored in rate-limiter buckets, returned in JSON error responses, or attached to exception chains (the backend HTTP client error is not chained). Redirects are disabled (`follow_redirects=False`) so keys are never forwarded to third-party hosts, and backend responses must confirm `actor.auth_method == "api_key"`.
- **Origin validation (DNS-rebinding protection):** Requests carrying an `Origin` header are checked against `--allowed-origins` (defaulting to loopback origins only: `http(s)://localhost[:*]`, `127.0.0.1[:*]`, `[::1][:*]`), even in `--allow-unauthenticated-local` mode. Requests with a disallowed or `null` origin receive `403 ORIGIN_NOT_ALLOWED`.
- **Request body size cap:** Bodies larger than `--max-body-bytes` (default `1 MiB`) are rejected with `413 PAYLOAD_TOO_LARGE` on both `Content-Length` headers and chunked/streaming bodies.
- **Per-API-key rate limiting:** Authenticated principals are limited to `--rate-limit-rpm` requests per minute (default `120`) using a bounded sliding window; excess requests receive `429 RATE_LIMITED` with a `Retry-After` header.
- **Workspace path jailing:** Set `--allowed-roots` (or `QP_MCP_ALLOWED_ROOTS`) in shared HTTP deployments to restrict `workspace_path` to approved directories. Single-file tools reject `..`, absolute paths, and symlinks escaping the workspace (and `suggest_and_verify_fix` refuses all symlinks on read, write, and rollback).
- **TLS termination:** Always terminate TLS in front of `quantumpatch-mcp` (for example with Caddy or nginx) when exposing it beyond `localhost`.
