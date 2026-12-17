# free signals: https://194-242-56-10.sslip.io/m/gh
r"""Lightweight MCP stdio JSON-RPC 2.0 server exposing QuantumPatch tools.

Run directly (zero extra dependencies):
    cd backend
    .\.venv\Scripts\python.exe -m app.mcp_server
"""

from __future__ import annotations

import asyncio
import json
import sys
import uuid
from typing import Any

from app.db import create_scan, get_scan, init_db
from app.graphs import run_fix_pipeline, run_scan_pipeline
from app.schemas import ComplianceProfile
from app.tls_probe import probe_tls
from quantumpatch_engine.scanner import audit_repo_dependencies

TOOLS: list[dict[str, Any]] = [
    {
        "name": "quantumpatch_scan_repo",
        "description": "Scan a GitHub repository for quantum-vulnerable cryptography (Shor/Grover) with LangGraph AI triage and CycloneDX 1.6 CBOM.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_url": {"type": "string", "description": "Public GitHub URL or local path"},
                "compliance_profile": {"type": "string", "enum": ["NIST_PQC", "CNSA_2_0", "EU_PQC"], "default": "NIST_PQC"},
                "data_shelf_life_years": {"type": "integer", "default": 10},
            },
            "required": ["repo_url"],
        },
    },
    {
        "name": "quantumpatch_auto_fix",
        "description": "Run self-verifying Tier-1 automated remediation (py_compile / node --check + re-scan) on an existing scan_id.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "scan_id": {"type": "string", "description": "Existing scan ID"},
            },
            "required": ["scan_id"],
        },
    },
    {
        "name": "quantumpatch_probe_tls",
        "description": "Probe a live TLS endpoint for TLS 1.3 and hybrid post-quantum key exchange (X25519MLKEM768).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "Hostname (e.g. cloudflare.com)"},
                "port": {"type": "integer", "default": 443},
            },
            "required": ["domain"],
        },
    },
    {
        "name": "quantumpatch_audit_dependencies",
        "description": "Audit cryptographic manifests and lockfiles inside a scanned repository for PQC readiness.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "scan_id": {"type": "string", "description": "Existing scan ID"},
            },
            "required": ["scan_id"],
        },
    },
]


async def _call_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    await init_db()
    if name == "quantumpatch_scan_repo":
        scan_id = uuid.uuid4().hex[:12]
        repo_url = str(args["repo_url"])
        profile = str(args.get("compliance_profile") or ComplianceProfile.NIST_PQC.value)
        shelf = int(args.get("data_shelf_life_years") or 10)
        await create_scan(repo_url=repo_url, compliance_profile=profile, data_shelf_life_years=shelf, scan_id=scan_id)
        await run_scan_pipeline(scan_id, repo_url, profile, shelf)
        detail = await get_scan(scan_id, include_findings=True)
        return detail.model_dump(mode="json") if detail else {"scan_id": scan_id}

    if name == "quantumpatch_auto_fix":
        scan_id = str(args["scan_id"])
        res = await run_fix_pipeline(scan_id)
        return {
            "scan_id": scan_id,
            "syntax_ok": res.get("syntax_ok"),
            "rescan_clean": res.get("rescan_clean"),
            "before_score": res.get("before_score"),
            "after_score": res.get("after_score"),
            "fixed_count": res.get("fixed_count"),
        }

    if name == "quantumpatch_probe_tls":
        return await probe_tls(domain=str(args["domain"]), port=int(args.get("port", 443)))

    if name == "quantumpatch_audit_dependencies":
        scan_id = str(args["scan_id"])
        scan = await get_scan(scan_id, include_findings=True)
        if not scan:
            raise ValueError(f"Scan '{scan_id}' not found")
        return audit_repo_dependencies(scan_id, scan.repo_local_path)

    raise ValueError(f"Unknown tool: {name}")


async def _handle_request(req: dict[str, Any]) -> dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "quantumpatch-mcp", "version": "1.0.0"},
            },
        }
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        try:
            out = await _call_tool(str(params.get("name", "")), dict(params.get("arguments") or {}))
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(out, indent=2)}]},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"isError": True, "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}]},
            }
    if req_id is not None:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
    return None


async def serve_stdio() -> None:
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError:
            continue
        resp = await _handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    asyncio.run(serve_stdio())
