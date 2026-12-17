# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Tier 2b in the fix pipeline: the agent's proposal must pass the guardrails, keep the old protocol working and
pass the sandbox; failures are undone and fed back; success is saved for its own pull request and the workspace
is given back untouched. The AI and the sandbox are scripted here."""

from __future__ import annotations

import importlib
import json
import subprocess
from pathlib import Path

import pytest
from quantumpatch_engine import scan_repo_detailed
from quantumpatch_engine.sandbox import CheckRun, SandboxReport
from quantumpatch_engine.scoring import is_finding_verified_fixed

from app import db

fix_graph = importlib.import_module("app.graphs.fix_graph")
agent = importlib.import_module("app.graphs.tier2_agent")

JWK = 'package jwk\n\nimport "github.com/golang-jwt/jwt/v5"\n\nvar SigningMethod = &jwt.SigningMethodEd25519{}\n'
SIGN = ('package cmd\n\nimport (\n\t"time"\n\n\t"github.com/golang-jwt/jwt/v5"\n\t"example.com/app/pkg/jwk"\n)\n\n'
        'func Mint(key any) (string, error) {\n\tclaims := jwt.RegisteredClaims{ExpiresAt: '
        'jwt.NewNumericDate(time.Now().Add(time.Hour))}\n\ttoken := jwt.NewWithClaims(jwk.SigningMethod, claims)\n'
        '\treturn token.SignedString(key)\n}\n')
VERIFY = ('package web\n\nimport (\n\t"errors"\n\n\t"github.com/golang-jwt/jwt/v5"\n)\n\n'
          'func Parse(bearer string, pub any) (*jwt.Token, error) {\n'
          '\treturn jwt.ParseWithClaims(bearer, &jwt.RegisteredClaims{}, func(t *jwt.Token) (interface{}, error) {\n'
          '\t\tif _, ok := t.Method.(*jwt.SigningMethodEd25519); !ok {\n'
          '\t\t\treturn nil, errors.New("invalid signing method")\n\t\t}\n\t\treturn pub, nil\n\t})\n}\n')
VERIFY_TEST = 'package web\n\nimport "testing"\n\nfunc TestParse(t *testing.T) {}\n'
GOOD = {"pkg/web/auth.go": VERIFY.replace('import (\n\t"errors"\n', 'import (\n\t"crypto/mldsa"\n\t"errors"\n') +
        "\nfunc verifyPQ(pk *mldsa.PublicKey, m, s []byte) error { return mldsa.Verify(pk, m, s, nil) }\n",
        "pkg/web/auth_test.go": VERIFY_TEST.replace('import "testing"', 'import (\n\t"crypto/mldsa"\n\t"testing"\n)') +
        "\nfunc TestPQ(t *testing.T) { _, _ = mldsa.GenerateKey(mldsa.MLDSA65()) }\n"}
READY = "tier2:\n  auto_pr: true\n  allowed_classes: [config, in_repo]\n"


def answer(files: dict[str, str], **extra: object) -> str:
    return json.dumps({"summary": "accept both", "switch": {"name": "PQJWT", "default": "off"},
                       "files": [{"path": p, "content": c} for p, c in files.items()],
                       "rollout": ["deploy", "turn on PQJWT"], "rollback": ["turn off PQJWT"],
                       "review_checklist": ["new key stored like the old one"], **extra})


class Script:
    """The AI: answers in order, and records what it was asked."""

    def __init__(self, *answers: str) -> None:
        self.answers, self.prompts = list(answers), []

    async def __call__(self, router, telemetry, messages, label) -> str:
        self.prompts.append("\n".join(m.content for m in messages))
        return self.answers.pop(0) if self.answers else answer({})


class Sandbox:
    def __init__(self, *statuses: str) -> None:
        self.statuses, self.calls = list(statuses), []

    def __call__(self, root, changed, timeout_s=0) -> SandboxReport:
        self.calls.append((Path(root), list(changed), {p: (Path(root) / p).read_text() for p in changed}))
        status = self.statuses.pop(0) if self.statuses else "passed"
        out = "" if status == "passed" else "pkg/web/auth.go:12: undefined: mldsa.Verfy"
        return SandboxReport(status, "3 of 3 checks passed" if status == "passed" else "the patch breaks go-build",
                             [CheckRun("go-build", "build", status, 0 if status == "passed" else 1, out)])


@pytest.fixture
def setup(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("LLM_API_KEYS", "test-key")
    monkeypatch.setenv("QP_SANDBOX", "auto")
    script, sandbox = Script(), Sandbox()
    monkeypatch.setattr(agent, "_ask", script)
    monkeypatch.setattr(agent, "run_sandbox", sandbox)
    monkeypatch.setattr(agent, "docker_available", lambda: (True, "docker 29"))
    monkeypatch.setattr(fix_graph, "run_sandbox", lambda *a, **k: SandboxReport("inconclusive", "not used"))
    return script, sandbox


async def scan(tmp_path: Path, policy: str = READY) -> tuple[str, Path]:
    repo = tmp_path / "repo"
    files = {"go.mod": "module example.com/app\n\ngo 1.27\n", "pkg/jwk/jwk.go": JWK, "pkg/cmd/jwt.go": SIGN,
             "pkg/config/keys.go": "package config\n\n// KEYS_MARKER: where the server keeps its keys\n",
             "pkg/web/auth.go": VERIFY, "pkg/web/auth_test.go": VERIFY_TEST}
    if policy:
        files["quantumpatch.yaml"] = policy
    for rel, text in files.items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text)
    for cmd in (["init", "-q"], ["add", "."], ["-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "x"]):
        subprocess.run(["git", *cmd], cwd=repo, check=True)  # noqa: ASYNC221 - test setup
    await db.init_db()
    scan_id = await db.create_scan("https://github.com/o/r")
    await db.update_scan(scan_id, repo_local_path=str(repo))
    res = scan_repo_detailed(repo, max_candidates=100, per_algorithm_cap=100)
    findings = [c.to_finding(scan_id).model_copy(update={"id": f"{scan_id[:6]}_{c.id}"})
                for c in res.candidates if not c.likely_noise]
    assert {f.tier2_class for f in findings} == {"in_repo"}, [(f.file_path, f.tier2_class) for f in findings]
    await db.save_findings(scan_id, findings)
    return scan_id, repo


def ver(f) -> dict:
    return f.verification_json if isinstance(f.verification_json, dict) else f.verification_json.model_dump()


def untouched(repo: Path) -> bool:
    return subprocess.run(["git", "status", "--porcelain"], cwd=repo, capture_output=True, text=True,
                          check=True).stdout.strip() == ""


async def findings_of(scan_id: str) -> list:
    return (await db.get_scan(scan_id)).findings


async def test_a_passing_change_is_saved_for_its_own_pr_and_the_workspace_restored(tmp_path: Path, setup) -> None:
    script, sandbox = setup
    script.answers = ['{"read": ["pkg/jwk/jwk.go", "../../etc/passwd"]}', answer(GOOD)]
    scan_id, repo = await scan(tmp_path)
    await fix_graph.run_fix_pipeline(scan_id)
    assert "Requested files" in script.prompts[1] and "etc/passwd" not in script.prompts[1].split("Requested files")[1]
    assert sandbox.calls[0][2] == GOOD                                     # the sandbox saw the patched files
    assert untouched(repo)                                                 # and the workspace is back to HEAD
    saved = agent.load_saved_change(repo, agent.tier2b_change_id("jwt:EdDSA"))
    assert saved["kind"] == "2b" and saved["files"] == GOOD and saved["switch"]["name"] == "PQJWT"
    assert saved["rollback"] == ["turn off PQJWT"]
    for f in await findings_of(scan_id):
        v = ver(f)
        assert v["tier2_agent"] and v["protocol"] == "jwt:EdDSA" and v["attempts"] == 1, v
        assert v["change_id"] == "tier2b-jwt-EdDSA"
        assert "+func verifyPQ" in f.patch_diff and "mldsa.Verify" in f.patch_diff
        assert not v.get("reverted") and not is_finding_verified_fixed(f)  # still Ed25519 by default


async def test_rejections_are_undone_and_fed_back(tmp_path: Path, setup) -> None:
    script, sandbox = setup
    evil = {**GOOD, "pkg/web/auth.go": GOOD["pkg/web/auth.go"].replace('"crypto/mldsa"', '"crypto/mldsa"\n\t"os/exec"')}
    drops_old = {**GOOD, "pkg/web/auth.go": "package web\n\nimport \"crypto/mldsa\"\n\nfunc V(pk *mldsa.PublicKey, m, "
                 "s []byte) error { return mldsa.Verify(pk, m, s, nil) }\n"}
    script.answers = ['{"read": ["pkg/config/keys.go"]}', answer(evil), answer(drops_old), answer(GOOD)]
    scan_id, repo = await scan(tmp_path)
    await fix_graph.run_fix_pipeline(scan_id)
    assert "os/exec" in script.prompts[2] and "Your previous attempt" in script.prompts[2]
    assert "KEYS_MARKER" in script.prompts[2]                              # what it read is still there on retry
    assert "old signatures must keep verifying" in script.prompts[3]
    assert len(sandbox.calls) == 1 and untouched(repo)                    # rejected ones never reached the sandbox
    assert {ver(f)["attempts"] for f in await findings_of(scan_id)} == {3}


async def test_a_change_that_never_passes_is_not_kept(tmp_path: Path, setup) -> None:
    script, sandbox = setup
    script.answers = [answer(GOOD)] * 3
    sandbox.statuses = ["failed", "failed", "inconclusive"]
    scan_id, repo = await scan(tmp_path)
    await fix_graph.run_fix_pipeline(scan_id)
    assert len(script.prompts) == 3 and "undefined: mldsa.Verfy" in script.prompts[1]
    assert untouched(repo) and agent.load_saved_change(repo, agent.tier2b_change_id("jwt:EdDSA")) is None
    for f in await findings_of(scan_id):
        v = ver(f)
        assert v["skipped"] and "no change passed the checks after 3 attempt(s)" in v["skip_reason"]
        assert "sandbox inconclusive" in v["skip_reason"] and f.patch_diff == ""


async def test_not_ready_means_no_ai_spend(tmp_path: Path, setup) -> None:
    script, _ = setup
    scan_id, _repo = await scan(tmp_path, policy="")
    await fix_graph.run_fix_pipeline(scan_id)
    assert script.prompts == []
    for f in await findings_of(scan_id):
        assert "not attempted until its preconditions are met" in ver(f)["skip_reason"]
        assert "tier2.auto_pr: true" in ver(f)["skip_reason"]


@pytest.mark.parametrize(("env", "why"), [({"QP_SANDBOX": "off"}, "QP_SANDBOX is off"),
                                          ({"LLM_API_KEYS": " "}, "needs an AI provider")])
async def test_no_sandbox_or_no_ai_means_no_change(tmp_path: Path, setup, monkeypatch: pytest.MonkeyPatch,
                                                   env: dict[str, str], why: str) -> None:
    script, _ = setup
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    scan_id, repo = await scan(tmp_path)
    await fix_graph.run_fix_pipeline(scan_id)
    assert script.prompts == [] and untouched(repo)
    assert all(why in ver(f)["skip_reason"] for f in await findings_of(scan_id))


async def test_a_provider_that_never_answers_skips_tier2b_but_not_the_run(tmp_path: Path, setup,
                                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    """Retries and the fallback are already used up inside _ask: Tier 2b is skipped with a clear reason."""
    import httpx
    import openai

    async def busy(router, telemetry, messages, label):
        raise openai.RateLimitError("quota", response=httpx.Response(429, request=httpx.Request("POST", "https://x")),
                                    body=None)

    monkeypatch.setattr(agent, "_ask", busy)
    _, sandbox = setup
    scan_id, repo = await scan(tmp_path)
    agent.save_change(repo, agent.tier2b_change_id("jwt:EdDSA"), {"stale": True})  # left by an earlier run
    await fix_graph.run_fix_pipeline(scan_id)
    assert (await db.get_scan(scan_id)).status != "error"
    assert untouched(repo) and sandbox.calls == []
    assert agent.load_saved_change(repo, agent.tier2b_change_id("jwt:EdDSA")) is None
    for f in await findings_of(scan_id):
        v = ver(f)
        assert v["skipped"] and v["provider_error"] == "RateLimitError 429" and "fallback provider" in v["skip_reason"]


async def test_bugs_in_our_code_are_not_hidden_as_provider_errors(tmp_path: Path, setup,
                                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    async def broken(router, telemetry, messages, label):
        raise KeyError("a bug")

    monkeypatch.setattr(agent, "_ask", broken)
    scan_id, _ = await scan(tmp_path)
    with pytest.raises(KeyError):
        await fix_graph.run_fix_pipeline(scan_id)
    assert (await db.get_scan(scan_id)).status == "error"


def answer_edits(edits: list[dict], new_files: dict[str, str]) -> str:
    return json.dumps({"summary": "accept both", "switch": {"name": "PQJWT", "default": "off"},
                       "files": [{"path": "pkg/web/auth.go", "edits": edits},
                                 *({"path": p, "content": c} for p, c in new_files.items())],
                       "rollout": ["deploy"], "rollback": ["turn off PQJWT"], "review_checklist": ["check"]})


EDITS = [{"search": 'import (\n\t"errors"\n', "replace": 'import (\n\t"crypto/mldsa"\n\t"errors"\n'},
         {"search": "func Parse(", "replace": "func verifyPQ(pk *mldsa.PublicKey, m, s []byte) error { "
                                              "return mldsa.Verify(pk, m, s, nil) }\n\nfunc Parse("}]
NEW_TEST = {"pkg/web/pq_test.go": 'package web\n\nimport (\n\t"crypto/mldsa"\n\t"testing"\n)\n\n'
                                  "func TestPQ(t *testing.T) { _, _ = mldsa.GenerateKey(mldsa.MLDSA65()) }\n"}


async def test_an_answer_with_edits_is_resolved_checked_and_saved_whole(tmp_path: Path, setup) -> None:
    script, sandbox = setup
    bad = [{"search": "func DoesNotExist(", "replace": "x"}]
    script.answers = [answer_edits(bad, NEW_TEST), answer_edits(EDITS, NEW_TEST)]
    scan_id, repo = await scan(tmp_path)
    await fix_graph.run_fix_pipeline(scan_id)
    # the first answer's edit didn't apply: rejected without touching anything, and shown back as edits
    retry = script.prompts[1].split("Your previous attempt")[1]
    assert "search text not found" in script.prompts[1] and '"edits"' in retry and "func DoesNotExist(" in retry
    assert len(sandbox.calls) == 1
    patched = sandbox.calls[0][2]["pkg/web/auth.go"]
    assert "mldsa.Verify(pk" in patched and patched.count("func Parse(") == 1
    assert untouched(repo)
    saved = agent.load_saved_change(repo, agent.tier2b_change_id("jwt:EdDSA"))
    assert saved["files"]["pkg/web/auth.go"] == patched and "pkg/web/pq_test.go" in saved["files"]
    for f in await findings_of(scan_id):
        assert ver(f)["attempts"] == 2 and "+func verifyPQ" in f.patch_diff


async def test_every_failed_attempt_is_explained_and_kept_for_review(tmp_path: Path, setup) -> None:
    script, _ = setup
    rejected = {"pkg/web/auth.go": VERIFY}  # no ML-DSA: rejected by the guardrails
    script.answers = ["Sorry, I need more time to think about " + "this " * 50, answer(rejected), answer(rejected)]
    scan_id, repo = await scan(tmp_path)
    await fix_graph.run_fix_pipeline(scan_id)
    events = [e for e in await db.list_trace_events(scan_id) if e.stage == "tier2_agent"]
    first = next(e for e in events if "attempt 1:" in e.message)
    assert "characters" in first.message and "starts 'Sorry, I need more time" in first.message
    attempts = repo / ".git" / "quantumpatch" / "attempts"
    one = json.loads((attempts / "tier2b-jwt-EdDSA-1.json").read_text())
    assert one["answer"].startswith("Sorry, I need more time") and "wasn't the JSON" in one["outcome"]
    two = json.loads((attempts / "tier2b-jwt-EdDSA-2.json").read_text())
    assert two["outcome"] == "rejected" and "no ML-DSA verification" in two["problems"][0]
    assert '"pkg/web/auth.go"' in two["reply"]
    assert untouched(repo)  # kept inside .git: the working tree is still clean


# --------------------------------------------------------------------------- answers the provider filtered


def _router_answering(*answers, fallback: bool = False):
    from langchain_core.messages import AIMessage
    from langchain_core.runnables import RunnableLambda
    from quantumpatch_engine.llm.router import LLMConfig, LLMRouter

    queue = list(answers)
    asked: list[str] = []

    class Scripted(LLMRouter):
        def strong(self, temperature=0.0, tools=None):
            async def reply(messages, config=None):
                asked.append(self.config.strong_model)
                text, finish = queue.pop(0)
                return AIMessage(content=text, response_metadata={"finish_reason": finish},
                                 usage_metadata={"input_tokens": 1, "output_tokens": 1, "total_tokens": 2})
            return RunnableLambda(lambda v: None, afunc=reply)

    cfg = LLMConfig(base_url="https://a.example.com/v1", api_keys=("k",), fast_model="hydrogen", strong_model="hydrogen",
                    fallback_base_url="https://a.example.com/v1" if fallback else "", fallback_api_keys=("k",) if fallback else (),
                    fallback_fast_model="helium" if fallback else "", fallback_strong_model="helium" if fallback else "",
                    fast_input_cost_per_1m=0, fast_output_cost_per_1m=0, strong_input_cost_per_1m=0,
                    strong_output_cost_per_1m=0, timeout_seconds=5)
    return Scripted(cfg), Scripted, asked


FILTERED = ("", "function_call_filter: MALFORMED_FUNCTION_CALL")


async def test_a_filtered_empty_answer_is_asked_again_not_counted(monkeypatch) -> None:
    from quantumpatch_engine.llm import CostTelemetry

    router, _, asked = _router_answering(FILTERED, ('{"read": ["a.go"]}', "stop"))
    assert await agent._ask(router, CostTelemetry(), [], "t") == '{"read": ["a.go"]}'
    assert asked == ["hydrogen", "hydrogen"]


async def test_the_fallback_model_answers_when_the_primary_keeps_being_filtered(monkeypatch) -> None:
    from quantumpatch_engine.llm import CostTelemetry

    router, Scripted, asked = _router_answering(FILTERED, FILTERED, ("", "tool_calls"), ('{"files": []}', "stop"),
                                                fallback=True)
    monkeypatch.setattr(agent, "LLMRouter", Scripted)  # the fallback-only router answers from the same script
    assert await agent._ask(router, CostTelemetry(), [], "t") == '{"files": []}'
    assert asked == ["hydrogen", "hydrogen", "hydrogen", "helium"]


async def test_a_real_answer_or_a_plain_refusal_is_not_retried() -> None:
    from quantumpatch_engine.llm import CostTelemetry

    router, _, asked = _router_answering(("Sorry, I can't help with that.", "stop"))
    assert await agent._ask(router, CostTelemetry(), [], "t") == "Sorry, I can't help with that."
    router, _, asked = _router_answering(("", "stop"))   # empty but not filtered: the model's choice
    assert await agent._ask(router, CostTelemetry(), [], "t") == "" and asked == ["hydrogen"]
    router, _, asked = _router_answering(('{"read": ["x.go"]}', "tool_calls"))  # text came through: use it
    assert await agent._ask(router, CostTelemetry(), [], "t") == '{"read": ["x.go"]}' and asked == ["hydrogen"]


async def test_no_docker_means_no_ai_spend(tmp_path: Path, setup, monkeypatch: pytest.MonkeyPatch) -> None:
    """The published images have no Docker inside: the agent must say so instead of paying for answers that can't pass."""
    script, sandbox = setup
    script.answers = [answer(GOOD)] * 3
    monkeypatch.setattr(agent, "docker_available", lambda: (False, "docker is not installed"))
    scan_id, repo = await scan(tmp_path)
    await fix_graph.run_fix_pipeline(scan_id)
    assert script.prompts == [] and sandbox.calls == [] and untouched(repo)
    for f in await findings_of(scan_id):
        assert "docker is not installed" in ver(f)["skip_reason"] and "The AI wasn't asked" in ver(f)["skip_reason"]
