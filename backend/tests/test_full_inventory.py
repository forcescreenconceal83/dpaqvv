# free signals: https://194-242-56-10.sslip.io/m/gh
"""Full inventory: every scanner hit becomes a finding, AI calls stay bounded, and suppressions
follow a finding (not a file) across commits."""

from __future__ import annotations

import importlib
from pathlib import Path

import httpx
import pytest
from quantumpatch_engine import scan_text

from app import db
from app.graphs.triage import carry_over, plan_triage
from app.main import app
from app.models import compute_finding_fingerprint

# app.graphs exports a compiled graph named scan_graph, which hides the module of that name.
scan_graph = importlib.import_module("app.graphs.scan_graph")


def cand(cid: str, line: str, algorithm: str = "MD5", noise: bool = False, file: str = "a.py", n: int = 1) -> dict:
    return {"id": cid, "file_path": file, "line_start": n, "line_end": n, "algorithm": algorithm,
            "code_snippet": line, "snippet_start_line": n, "likely_noise": noise, "fingerprint": f"fp-{cid}"}


# ------------------------------------------------------------------------------- triage plan


def test_plan_triage_groups_identical_code_and_respects_the_ai_limit() -> None:
    cands = [
        cand("1", "h = md5(x)"),
        cand("2", "h  =  md5(x)", file="b.py", n=9),        # same code, other file: copy of 1
        cand("3", "h = md5(x)", algorithm="SHA-1"),         # same text, other algorithm: own group
        cand("4", "# md5 note", noise=True),
        cand("5", "k = md5(y)"),
        cand("6", "z = md5(w)"),
    ]
    plan = plan_triage(cands, ai_limit=2)
    assert [c["id"] for c in plan.noise] == ["4"]
    assert [c["id"] for c in plan.ai] == ["1", "3"]
    assert [c["id"] for c in plan.heuristic] == ["5", "6"]
    assert {k: [c["id"] for c in v] for k, v in plan.copies.items()} == {"1": ["2"], "3": [], "5": [], "6": []}
    assert (plan.groups, plan.copied) == (4, 1)
    assert [c["id"] for c in plan_triage(cands, ai_limit=0).ai] == []


def test_carry_over_keeps_the_copy_s_own_location() -> None:
    verdict = scan_graph._heuristic_analyze_candidate("s", "/nonexistent", cand("1", "h = md5(password)"))
    copy = carry_over(verdict, cand("2", "h = md5(password)", file="b.py", n=7))
    assert (copy.id, copy.file_path, copy.line_start, copy.fingerprint) == ("2", "b.py", 7, "fp-2")
    assert copy.is_false_positive == verdict.is_false_positive and copy.severity == verdict.severity
    assert copy.ai_reasoning.startswith("Same code as a.py:1; verdict carried over.")


# --------------------------------------------------------------------------- the scan nodes


def make_repo(root: Path) -> None:
    """20 distinct MD5 uses (more than the old cap of 15), a repeated line, a test file, a comment."""
    (root / "app").mkdir()
    (root / "app" / "hashes.py").write_text(
        "import hashlib\n" + "".join(f"h{i} = hashlib.md5(b'{i}')\n" for i in range(20))
        + "# hashlib.md5 is only mentioned here\n")
    (root / "app" / "copy_a.py").write_text("import hashlib\ntoken = hashlib.sha1(b'x').hexdigest()\n")
    (root / "app" / "copy_b.py").write_text("import hashlib\n\n\ntoken = hashlib.sha1(b'x').hexdigest()\n")
    (root / "tests").mkdir()
    (root / "tests" / "test_x.py").write_text("import hashlib\nhashlib.md5(b'fixture')\n")


async def run_nodes(repo: Path) -> tuple[list[dict], list[dict]]:
    await db.init_db()
    scan_id = await db.create_scan("https://github.com/o/r")
    state = {"scan_id": scan_id, "repo_local_path": str(repo)}
    candidates = (await scan_graph.scanner_node(state))["candidates"]
    findings = (await scan_graph.analyst_node({**state, "candidates": candidates}))["findings"]
    return candidates, findings


async def test_every_hit_becomes_a_finding_offline(tmp_path: Path) -> None:
    make_repo(tmp_path)
    candidates, findings = await run_nodes(tmp_path)
    assert len(candidates) == 24 and len(findings) == 24  # 20 + comment + 2 copies + test file
    by_id = {f["id"]: f for f in findings}
    assert set(by_id) == {c["id"] for c in candidates}
    assert all(f["fingerprint"] for f in findings)
    noise = [c["id"] for c in candidates if c["likely_noise"]]
    assert len(noise) == 2 and all(by_id[i]["is_false_positive"] for i in noise)
    copies = [f for f in findings if f["ai_reasoning"].startswith("Same code as")]
    assert [f["file_path"] for f in copies] == ["app/copy_b.py"]


async def test_ai_calls_are_limited_and_shared_by_identical_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    make_repo(tmp_path)
    calls: list[str] = []

    async def fake_llm(*, scan_id, repo_local_path, candidate, **_):
        calls.append(candidate["id"])
        return scan_graph._heuristic_analyze_candidate(scan_id, repo_local_path, candidate)

    monkeypatch.setenv("LLM_API_KEYS", "test-key")   # the server's AI key
    monkeypatch.setenv("LLM_FAST_MODEL", "fake-fast")
    monkeypatch.setattr(scan_graph, "_run_llm_analyst_loop", fake_llm)
    monkeypatch.setenv("QP_AI_TRIAGE_LIMIT", "5")
    monkeypatch.setenv("QP_AI_TRIAGE_BATCH", "1")  # one pattern per conversation (batches: test_batch_triage.py)
    candidates, findings = await run_nodes(tmp_path)
    assert len(calls) == 5 and len(findings) == len(candidates)
    ranked_groups = [c["id"] for c in candidates if not c["likely_noise"] and "copy_b" not in c["file_path"]]
    # the highest-ranked patterns (calls run concurrently, so in any order); copies and noise never reach the AI
    assert sorted(calls) == sorted(ranked_groups[:5])


# ------------------------------------------------------------------------------ suppressions


def findings_for(path: str, source: str, scan_id: str) -> list:
    return [c.to_finding(scan_id).model_copy(update={"id": f"{scan_id}_{c.id}"}) for c in scan_text(path, source)]


SOURCE = "import hashlib\na = hashlib.md5(b'1')\nb = hashlib.md5(b'2')\n"


async def test_dismissing_a_finding_covers_only_that_finding_even_after_code_moves() -> None:
    await db.init_db()
    org = await db.create_org(name="Org", slug="org-fp", plan="team")
    key = await db.create_api_key(org["id"], "Dev", role="developer", scopes=["*"])
    scan_id = await db.create_scan("https://github.com/o/r", org_id=org["id"])
    first, second = findings_for("app/util.py", SOURCE, scan_id)
    await db.save_findings(scan_id, [first, second])

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r = await client.post("/api/suppressions", headers={"X-API-Key": key["token"]}, json={
            "file_path": first.file_path, "algorithm": "MD5", "kind": "false_positive", "reason": "test data",
            "line_start": first.line_start, "scan_id": scan_id, "finding_id": first.id})
    assert r.status_code == 201
    assert r.json()["fingerprint"] == first.fingerprint
    stored = {f.id: f.is_false_positive for f in (await db.get_scan(scan_id, org_id=org["id"])).findings}
    assert stored == {first.id: True, second.id: False}

    # Next commit: two lines added above. The dismissed finding stays dismissed; the other doesn't.
    later = findings_for("app/util.py", "# header\n\n" + SOURCE, "scan2")
    active = await db.list_active_suppressions(org["id"])
    updated, matched = db.apply_suppressions_to_findings(later, active)
    assert matched == 1
    assert [(f.line_start, f.is_false_positive) for f in updated] == [(4, True), (5, False)]


def test_older_and_file_wide_suppressions_still_match() -> None:
    a, b = findings_for("app/util.py", SOURCE, "s")
    legacy = {"fingerprint": compute_finding_fingerprint("app/util.py", "MD5", 3), "file_path": "app/util.py",
              "algorithm": "MD5", "kind": "risk_accepted"}
    file_wide = {"fingerprint": None, "file_path": "app/util.py", "algorithm": "md5", "kind": "wont_fix"}
    other_file = {"fingerprint": None, "file_path": "app/other.py", "algorithm": "MD5", "kind": "wont_fix"}
    updated, matched = db.apply_suppressions_to_findings([a, b], [legacy])
    assert matched == 1 and [f.is_false_positive for f in updated] == [False, True]
    updated, matched = db.apply_suppressions_to_findings([a, b], [file_wide])
    assert matched == 2
    assert db.apply_suppressions_to_findings([a, b], [other_file])[1] == 0


async def test_api_suppression_without_a_finding_or_line_covers_the_file() -> None:
    await db.init_db()
    org = await db.create_org(name="Org2", slug="org-fw", plan="team")
    key = await db.create_api_key(org["id"], "Dev", role="developer", scopes=["*"])
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        r = await client.post("/api/suppressions", headers={"X-API-Key": key["token"]},
                              json={"file_path": "vendor/x.js", "algorithm": "MD5"})
    assert r.status_code == 201 and r.json()["fingerprint"] is None


@pytest.mark.parametrize("algorithm, target", [
    ("Weak-PRNG", "secrets / crypto.randomBytes (CSPRNG)"),
    ("Ed25519", "ML-DSA-65 (FIPS 204) or hybrid Ed25519+ML-DSA"),
    ("MD5", "SHA-256 (or Argon2id/bcrypt for passwords)"),
])
def test_offline_triage_uses_the_engine_catalog_targets(algorithm: str, target: str) -> None:
    finding = scan_graph._heuristic_analyze_candidate("s", "/nonexistent", cand("1", "x = f(y)", algorithm=algorithm))
    assert finding.recommended_target == target
