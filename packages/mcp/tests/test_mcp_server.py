# free signals: https://194-242-56-10.sslip.io/m/gh
"""Tests for official-SDK quantumpatch-mcp server (tools, resources, prompts, Tier-1/Tier-2 guardrails)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from quantumpatch_mcp.server import (
    audit_crypto_dependencies,
    generate_cbom,
    mcp,
    probe_tls_endpoint,
    scan_file,
    scan_git_diff,
    scan_workspace,
    set_allowed_roots,
    suggest_and_verify_fix,
)


async def test_mcp_lists_expected_tools_resources_and_prompts() -> None:
    tools = await mcp.list_tools()
    tool_names = {t.name for t in tools}
    assert tool_names == {
        "scan_workspace",
        "scan_file",
        "scan_git_diff",
        "suggest_and_verify_fix",
        "generate_cbom",
        "audit_crypto_dependencies",
        "probe_tls_endpoint",
    }

    resources = await mcp.list_resources()
    resource_uris = {str(r.uri) for r in resources}
    assert "quantumpatch://target-matrix" in resource_uris
    assert "quantumpatch://policy-template" in resource_uris

    prompts = await mcp.list_prompts()
    prompt_names = {p.name for p in prompts}
    assert prompt_names == {"pqc_audit_pr", "pqc_migration_plan"}


async def test_mcp_workspace_scan_fix_guardrails_cbom_deps_and_tls(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "hash_util.py").write_text(
        "import hashlib\n\ndef digest(b: bytes) -> str:\n    return hashlib.md5(b).hexdigest()\n",
        encoding="utf-8",
    )
    (tmp_path / "rsa_signer.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text("cryptography==42.0.0\npyjwt==2.8.0\n", encoding="utf-8")

    # 1. Workspace scan
    ws = await scan_workspace(str(tmp_path), compliance_profile="CNSA_2_0", data_shelf_life_years=15)
    assert ws["confirmed_count"] >= 2
    assert ws["tier1_count"] >= 1
    assert ws["tier2_count"] >= 1

    # 2. Single file scan & path-traversal block
    sf = await scan_file(str(tmp_path), "hash_util.py")
    assert sf["findings_count"] == 1
    with pytest.raises(ValueError):
        await scan_file(str(tmp_path), "../outside.py")

    # 3. Tier-2 NEVER auto-applied even when apply=True
    t2 = await suggest_and_verify_fix(str(tmp_path), "rsa_signer.py", "RSA", apply=True)
    assert t2["fix_tier"] == "tier_2_review"
    assert t2["applied"] is False
    assert t2["auto_apply_blocked"] is True

    # 4. Tier-1 verified apply succeeds and updates disk
    t1 = await suggest_and_verify_fix(str(tmp_path), "hash_util.py", "MD5", apply=True)
    assert t1["fix_tier"] == "tier_1_auto"
    assert t1["applied"] is True
    assert t1["syntax_ok"] is True
    assert t1["rescan_clean"] is True
    assert "hashlib.sha256" in (tmp_path / "hash_util.py").read_text(encoding="utf-8")

    # 5. CBOM & dependency audit
    cbom = await generate_cbom(str(tmp_path))
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    deps = await audit_crypto_dependencies(str(tmp_path))
    assert deps["total_crypto_deps"] == 2

    # 6. Mocked live TLS probe
    async def _fake_probe(domain: str, port: int = 443):
        return {
            "domain": domain,
            "port": port,
            "tls_version": "TLSv1.3",
            "pqc_hybrid_supported": True,
            "negotiated_group": "X25519MLKEM768",
            "raw_json": {"verdict": "Quantum-safe"},
        }

    monkeypatch.setattr("quantumpatch_mcp.server.probe_tls", _fake_probe)
    tls_res = await probe_tls_endpoint("cloudflare.com", 443)
    assert tls_res["pqc_hybrid_supported"] is True

    # 7. MCPServer call_tool serialization check
    raw_content = await mcp.call_tool("audit_crypto_dependencies", {"workspace_path": str(tmp_path)})
    # Ensure call_tool executes without raising
    assert raw_content is not None


async def test_mcp_scan_git_diff(tmp_path: Path) -> None:
    subprocess.run(["git", "init"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True, capture_output=True)
    f = tmp_path / "legacy.py"
    f.write_text("import hashlib\nx = hashlib.sha1(b'a').hexdigest()\n", encoding="utf-8")
    subprocess.run(["git", "add", "legacy.py"], cwd=tmp_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "base"], cwd=tmp_path, check=True, capture_output=True)

    f.write_text("import hashlib\nx = hashlib.sha1(b'a').hexdigest()\ny = hashlib.md5(b'b').hexdigest()\n", encoding="utf-8")
    res = await scan_git_diff(str(tmp_path), diff_ref="HEAD")
    algos = [item["algorithm"] for item in res["findings"]]
    assert algos == ["MD5"]


async def test_mcp_hides_likely_noise_uses_test_layout_and_codemod_fix(tmp_path: Path) -> None:
    (tmp_path / "pytest.ini").write_text("[pytest]\ntestpaths = qa_suite\n", encoding="utf-8")
    qa_dir = tmp_path / "qa_suite"
    qa_dir.mkdir()
    (qa_dir / "check_hash.py").write_text(
        "import hashlib\ndef test_md5():\n    return hashlib.md5(b'a').hexdigest()\n",
        encoding="utf-8",
    )
    (tmp_path / "passwords.py").write_text(
        "import hashlib\ndef hash_password(password: str) -> str:\n    return hashlib.md5(password.encode()).hexdigest()\n",
        encoding="utf-8",
    )

    # 1. scan_workspace hides likely_noise by default and reports test_paths
    ws_default = await scan_workspace(str(tmp_path))
    assert any(k.rstrip("/") == "qa_suite" for k in ws_default["test_paths"])
    assert ws_default["noise_hidden_count"] >= 1
    assert all(f["file_path"] == "passwords.py" for f in ws_default["findings"])

    ws_noisy = await scan_workspace(str(tmp_path), include_noise=True)
    assert ws_noisy["noise_hidden_count"] == 0
    assert ws_noisy["confirmed_count"] > ws_default["confirmed_count"]

    # 2. scan_file wires detect_test_layout(root) so qa_suite/check_hash.py is recognized as test noise
    sf_default = await scan_file(str(tmp_path), "qa_suite/check_hash.py")
    assert sf_default["findings_count"] == 0
    assert sf_default["noise_hidden_count"] == 1

    sf_noisy = await scan_file(str(tmp_path), "qa_suite/check_hash.py", include_noise=True)
    assert sf_noisy["findings_count"] == 1
    assert sf_noisy["findings"][0]["in_test_file"] is True

    # 3. suggest_and_verify_fix uses codemod_fix and declines password-hashing MD5 as Tier 2c with a migration plan
    declined = await suggest_and_verify_fix(str(tmp_path), "passwords.py", "MD5", apply=True)
    assert declined["applied"] is False
    assert declined["codemod_applied"] is False
    assert declined["tier2c"] is True
    assert declined["fix_tier"] == "tier_2_review"
    assert declined["auto_apply_blocked"] is True
    assert declined["data_impact"] == "stored"
    assert declined["data_impact_reason"]
    assert declined["migration_plan"]
    assert declined["decline_reason"]
    assert "hashlib.md5" in (tmp_path / "passwords.py").read_text(encoding="utf-8")

    # Even with explicit patched_content + apply=True, Tier 2c stored-data swaps are blocked
    forced = await suggest_and_verify_fix(
        str(tmp_path),
        "passwords.py",
        "MD5",
        patched_content="import hashlib\ndef hash_password(password: str) -> str:\n    return hashlib.sha256(password.encode()).hexdigest()\n",
        apply=True,
        line_start=3,
    )
    assert forced["applied"] is False
    assert forced["tier2c"] is True
    assert forced["auto_apply_blocked"] is True
    assert forced["migration_plan"]
    assert "hashlib.md5" in (tmp_path / "passwords.py").read_text(encoding="utf-8")

    # 4. Scan tools surface Tier 2c fields (data_impact, data_impact_reason, data_impact_plan, tier2c_count)
    assert ws_default["tier2c_count"] >= 1
    pw_finding = next(f for f in ws_default["findings"] if f["file_path"] == "passwords.py")
    assert pw_finding["data_impact"] == "stored"
    assert pw_finding["data_impact_reason"]
    assert pw_finding["data_impact_plan"]

    sf_pw = await scan_file(str(tmp_path), "passwords.py")
    assert sf_pw["tier2c_count"] == 1
    assert sf_pw["findings"][0]["data_impact"] == "stored"
    assert sf_pw["findings"][0]["data_impact_plan"]


async def test_mcp_fix_sandbox_passed_skipped_and_reverted(tmp_path: Path, monkeypatch) -> None:
    from quantumpatch_engine import SandboxReport

    target = tmp_path / "digest.py"
    original = "import hashlib\n\ndef checksum(data: bytes) -> str:\n    return hashlib.md5(data).hexdigest()\n"
    target.write_text(original, encoding="utf-8")

    # 1. Docker unavailable -> sandbox status is skipped cleanly
    monkeypatch.setattr("quantumpatch_mcp.server.docker_available", lambda: (False, "docker is not installed"))
    res_skip = await suggest_and_verify_fix(str(tmp_path), "digest.py", "MD5", apply=True, sandbox=True)
    assert res_skip["applied"] is True
    assert res_skip["reverted_by_sandbox"] is False
    assert res_skip["sandbox"]["status"] == "skipped"
    assert "not installed" in res_skip["sandbox"]["reason"]

    # 2. Sandbox passes -> fix stays applied and sandbox report is returned
    target.write_text(original, encoding="utf-8")
    monkeypatch.setattr("quantumpatch_mcp.server.docker_available", lambda: (True, "docker 27.0"))
    monkeypatch.setattr(
        "quantumpatch_mcp.server.run_sandbox",
        lambda root, changed: SandboxReport(status="passed", reason="1 check passed", checks=[]),
    )
    res_pass = await suggest_and_verify_fix(str(tmp_path), "digest.py", "MD5", apply=True, sandbox=True)
    assert res_pass["applied"] is True
    assert res_pass["reverted_by_sandbox"] is False
    assert res_pass["sandbox"]["status"] == "passed"
    assert "hashlib.sha256" in target.read_text(encoding="utf-8")

    # 3. Sandbox fails -> fix is reverted on disk back to original bytes
    target.write_text(original, encoding="utf-8")
    monkeypatch.setattr(
        "quantumpatch_mcp.server.run_sandbox",
        lambda root, changed: SandboxReport(status="failed", reason="pytest regression in digest.py", checks=[]),
    )
    res_fail = await suggest_and_verify_fix(str(tmp_path), "digest.py", "MD5", apply=True, sandbox=True)
    assert res_fail["applied"] is False
    assert res_fail["reverted_by_sandbox"] is True
    assert res_fail["sandbox"]["status"] == "failed"
    assert target.read_text(encoding="utf-8") == original

    # 4. Broken Docker daemon raising inside run_sandbox -> handled cleanly without crashing
    target.write_text(original, encoding="utf-8")

    def _broken_sandbox(root, changed):
        raise OSError("docker daemon crashed unexpectedly")

    monkeypatch.setattr("quantumpatch_mcp.server.run_sandbox", _broken_sandbox)
    res_err = await suggest_and_verify_fix(str(tmp_path), "digest.py", "MD5", apply=True, sandbox=True)
    assert res_err["sandbox"]["status"] == "unavailable"
    assert "sandbox failed to run" in res_err["sandbox"]["reason"]


async def test_mcp_allowed_roots_and_symlink_path_jail(tmp_path: Path, monkeypatch) -> None:
    allowed = tmp_path / "allowed"
    outside = tmp_path / "outside"
    allowed.mkdir()
    outside.mkdir()

    (allowed / "ok.py").write_text("import hashlib\nh = hashlib.md5(b'a').hexdigest()\n", encoding="utf-8")
    outside_file = outside / "secret.py"
    outside_file.write_text("import hashlib\nh = hashlib.md5(b'secret').hexdigest()\n", encoding="utf-8")

    set_allowed_roots([allowed])
    try:
        # Inside allowed root works
        sf = await scan_file(str(allowed), "ok.py")
        assert sf["findings_count"] == 1

        # Outside allowed root is blocked across all filesystem tools
        for coro in (
            scan_workspace(str(outside)),
            scan_file(str(outside), "secret.py"),
            scan_git_diff(str(outside)),
            suggest_and_verify_fix(str(outside), "secret.py", "MD5", apply=False),
            generate_cbom(str(outside)),
            audit_crypto_dependencies(str(outside)),
        ):
            with pytest.raises(ValueError, match="allowed roots"):
                await coro

        # Traversal, absolute paths, and null bytes are blocked
        for bad_rel in ("../outside/secret.py", str(outside_file), "/etc/passwd", "ok.py\x00.txt"):
            with pytest.raises(ValueError):
                await scan_file(str(allowed), bad_rel)
            with pytest.raises(ValueError):
                await suggest_and_verify_fix(str(allowed), bad_rel, "MD5", apply=True)

        # Symlink pointing outside workspace is blocked for both scan_file and suggest_and_verify_fix
        link = allowed / "escape.py"
        try:
            link.symlink_to(outside_file)
        except OSError:
            # Windows without symlink privilege: simulate symlink detection deterministically
            real_is_symlink = Path.is_symlink
            monkeypatch.setattr(
                Path,
                "is_symlink",
                lambda self: True if self.name == "ok.py" else real_is_symlink(self),
            )
            with pytest.raises(ValueError, match="symlink"):
                await suggest_and_verify_fix(str(allowed), "ok.py", "MD5", apply=True)
        else:
            with pytest.raises(ValueError):
                await scan_file(str(allowed), "escape.py")
            with pytest.raises(ValueError, match="symlink"):
                await suggest_and_verify_fix(str(allowed), "escape.py", "MD5", apply=True)
            assert "hashlib.md5" in outside_file.read_text(encoding="utf-8")
    finally:
        set_allowed_roots(None)


async def test_tool_errors_reach_the_agent_but_crashes_stay_hidden(tmp_path: Path, monkeypatch) -> None:
    """Through the real protocol: calling the functions directly wouldn't show what the SDK hides."""
    from mcp import Client

    from quantumpatch_mcp import server

    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    here = str(tmp_path)

    async with Client(mcp) as client:
        async def failure(tool: str, **args: object) -> str:
            result = await client.call_tool(tool, args)
            assert result.is_error
            return " ".join(c.text for c in result.content)

        assert "Workspace directory not found: /nope" in await failure("scan_workspace", workspace_path="/nope")
        assert "File not found: b.py" in await failure("scan_file", workspace_path=here, file_path="b.py")
        assert "escapes workspace root" in await failure("scan_file", workspace_path=here, file_path="../b.py")
        assert "git diff failed" in await failure("scan_git_diff", workspace_path=here, diff_ref="no-such-branch")
        assert "Invalid domain" in await failure("probe_tls_endpoint", domain="not a domain")

        def crash(*_args: object, **_kwargs: object) -> None:
            raise RuntimeError("internal detail")

        monkeypatch.setattr(server, "scan_repo_detailed", crash)
        assert "internal detail" not in await failure("scan_workspace", workspace_path=here)
        assert client.server_info.version == server._version()
