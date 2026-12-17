"""Backend scanner facade over `quantumpatch_engine.scanner` + DB trace hooks."""

from __future__ import annotations

import asyncio
from pathlib import Path

from quantumpatch_engine.scanner import (
    CRYPTO_LIBS,
    MANIFESTS,
    Candidate,
    CloneError,
    ScanResult,
    clone_repo,
    detect_language,
    parse_github_url,
    read_manifests,
    remove_clone,
    safe_path,
    scan_repo,
    scan_repo_detailed,
    scan_text,
)


async def recon(scan_id: str, repo_url: str) -> Path:
    """recon_node body: shallow clone + manifest read, with trace events. Raises CloneError."""
    from app import db

    owner, repo = parse_github_url(repo_url)
    await db.update_scan(scan_id, status="scanning")
    await db.emit_event(scan_id, "stage", "recon", f"Shallow-cloning {owner}/{repo} (--depth 1)")
    await db.emit_event(scan_id, "tool_call", "recon", f"git clone --depth 1 {repo_url}", tool_name="git_clone")
    path = await clone_repo(repo_url, scan_id)
    await db.update_scan(scan_id, repo_local_path=str(path))
    manifests = await asyncio.to_thread(read_manifests, path)
    crypto_deps = sorted({d for deps in manifests.values() for d in deps})
    await db.emit_event(
        scan_id,
        "observation",
        "recon",
        f"Cloned into jail; {len(manifests)} manifest(s), {len(crypto_deps)} crypto-relevant dependencies",
        tool_name="read_manifest",
        payload={"manifests": manifests, "crypto_dependencies": crypto_deps[:30]},
    )
    return path


async def run_scanner(scan_id: str, repo_path: str | Path, max_candidates: int = 15) -> ScanResult:
    """scanner_node body: deterministic scan with trace events."""
    from app import db

    await db.emit_event(scan_id, "stage", "scanner", "Deterministic AST + regex crypto scan started")
    result = await asyncio.to_thread(scan_repo_detailed, repo_path, max_candidates)
    await db.emit_event(
        scan_id,
        "observation",
        "scanner",
        f"Scanned {result.files_scanned} files in {result.duration_ms} ms: {result.total_candidates} raw hits, "
        f"top {len(result.candidates)} sent to AI analyst",
        tool_name="crypto_scanner",
        payload={
            "files_scanned": result.files_scanned,
            "duration_ms": result.duration_ms,
            "total_candidates": result.total_candidates,
            "languages": result.languages,
            "algorithms": result.algorithms,
            "top_candidates": [
                {
                    "id": c.id,
                    "file_path": c.file_path,
                    "line": c.line_start,
                    "algorithm": c.algorithm,
                    "detector": c.detector,
                    "confidence": c.confidence,
                }
                for c in result.candidates
            ],
        },
    )
    return result


__all__ = [
    "CRYPTO_LIBS",
    "Candidate",
    "CloneError",
    "MANIFESTS",
    "ScanResult",
    "clone_repo",
    "detect_language",
    "parse_github_url",
    "read_manifests",
    "recon",
    "remove_clone",
    "run_scanner",
    "safe_path",
    "scan_repo",
    "scan_repo_detailed",
    "scan_text",
]
