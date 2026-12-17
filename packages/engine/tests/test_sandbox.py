# free signals: https://194-242-56-10.sslip.io/m/gh
"""Sandbox runner: locked-down Docker command, check planning, and the original-vs-patched comparison that
decides whether a failure is the patch's fault."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from quantumpatch_engine import sandbox
from quantumpatch_engine.sandbox import (
    SandboxCheck,
    docker_command,
    plan_checks,
    run_sandbox,
)

GO = shutil.which("go") or ("/usr/local/go/bin/go" if Path("/usr/local/go/bin/go").exists() else None)


def local_runner(check: SandboxCheck, root: Path, timeout_s: int) -> tuple[int | None, str]:
    """Run the check's command on this machine instead of in Docker (same logic, no container)."""
    cmd = list(check.command)
    if cmd[0] == "python":
        cmd[0] = sys.executable
    elif cmd[0] == "go":
        if GO is None:
            pytest.skip("go is not installed")
        cmd[0] = GO
    env = {**os.environ, **dict(check.env), "GOCACHE": str(root.parent / "gocache"),
           "GOPATH": str(root.parent / "gopath"), "PYTHONPYCACHEPREFIX": str(root.parent / "pycache")}
    proc = subprocess.run(cmd, cwd=root / check.workdir, capture_output=True, text=True, timeout=timeout_s, env=env, check=False)
    return proc.returncode, proc.stdout + proc.stderr


def git_repo(path: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        (path / rel).parent.mkdir(parents=True, exist_ok=True)
        (path / rel).write_text(text)
    for cmd in (["init", "-q"], ["add", "."], ["-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "x"]):
        subprocess.run(["git", *cmd], cwd=path, check=True)
    return path


def test_the_container_has_no_network_and_no_privileges(tmp_path: Path) -> None:
    check = SandboxCheck("go-build (svc)", "build", "golang:1.23", ("go", "build", "./..."), "svc", (("GOPROXY", "off"),))
    cmd = docker_command(check, tmp_path, "qp-sandbox-x")
    joined = " ".join(cmd)
    for flag in ("--network none", "--cap-drop ALL", "--security-opt no-new-privileges", "--read-only",
                 "--user 65534:65534", "--pids-limit 256", "--memory 1g", f"{tmp_path}:/src:ro", "--workdir /src/svc",
                 "--env GOPROXY=off"):
        assert flag in joined, flag
    assert "--privileged" not in cmd and "/var/run/docker.sock" not in joined
    assert cmd[-3:] == ["go", "build", "./..."]


def test_checks_follow_the_changed_files(tmp_path: Path) -> None:
    git_repo(tmp_path, {"go.mod": "module a\n", "a.go": "package a\n", "tools/go.mod": "module t\n",
                        "tools/t.go": "package t\n", "app.py": "", "web/x.js": "", "web/y.ts": ""})
    names = [c.name for c in plan_checks(tmp_path, ["a.go", "tools/t.go", "app.py", "web/x.js", "web/y.ts"])]
    assert names == ["python-compile", "go-build", "go-vet", "go-test .", "go-build (tools)", "go-vet (tools)",
                     "go-test . (tools)", "node-check"]
    node = plan_checks(tmp_path, ["web/x.js"])[0]
    assert node.command[-1] == "web/x.js"
    assert plan_checks(tmp_path, ["README.md", "A.java"]) == []


def test_unavailable_without_docker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sandbox.shutil, "which", lambda _name: None)
    report = run_sandbox(tmp_path, ["a.py"])
    assert report.status == "unavailable" and "not installed" in report.reason


def test_a_patch_that_breaks_the_build_fails_and_a_good_one_passes(tmp_path: Path) -> None:
    repo = git_repo(tmp_path / "r", {"app.py": "import hashlib\nh = hashlib.md5(b'x')\n"})
    (repo / "app.py").write_text("import hashlib\nh = hashlib.sha256(b'x'\n")       # broken
    report = run_sandbox(repo, ["app.py"], runner=local_runner)
    assert report.status == "failed" and [r.check for r in report.regressions] == ["python-compile"]
    assert report.checks[0].baseline_exit_code == 0
    (repo / "app.py").write_text("import hashlib\nh = hashlib.sha256(b'x')\n")      # fixed
    report = run_sandbox(repo, ["app.py"], runner=local_runner)
    assert report.status == "passed" and report.checks[0].status == "passed"


def test_failures_the_original_shares_are_inconclusive(tmp_path: Path) -> None:
    # Already broken before the patch (think: a dependency the sandbox can't download): not the patch's fault.
    repo = git_repo(tmp_path / "r", {"app.py": "x = (\n", "ok.py": "import hashlib\nh = hashlib.md5(b'x')\n"})
    (repo / "ok.py").write_text("import hashlib\nh = hashlib.sha256(b'x')\n")
    report = run_sandbox(repo, ["ok.py"], runner=local_runner)
    assert report.status == "inconclusive" and report.checks[0].baseline_exit_code != 0


def test_without_git_history_only_errors_naming_a_patched_file_fail(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = (\n")
    assert run_sandbox(tmp_path, ["app.py"], runner=local_runner).status == "failed"
    assert run_sandbox(tmp_path, ["other.py"], runner=local_runner).status == "inconclusive"


def test_the_real_tree_is_never_touched(tmp_path: Path) -> None:
    repo = git_repo(tmp_path / "r", {"app.py": "h = 1\n"})
    seen: list[Path] = []

    def spy(check, root, timeout_s):
        seen.append(root)
        return local_runner(check, root, timeout_s)

    run_sandbox(repo, ["app.py"], runner=spy)
    assert seen and all(repo not in p.parents and p != repo for p in seen)
    assert not any(repo.rglob("__pycache__")) and not seen[0].exists()   # copies are removed afterwards


@pytest.mark.skipif(GO is None, reason="go is not installed")
def test_go_build_vet_and_test_catch_a_broken_patch(tmp_path: Path) -> None:
    repo = git_repo(tmp_path / "r", {
        "go.mod": "module example.com/a\n\ngo 1.21\n",
        "a.go": 'package a\n\nimport "crypto/md5"\n\nfunc Sum(b []byte) [16]byte { return md5.Sum(b) }\n',
        "a_test.go": 'package a\n\nimport "testing"\n\nfunc TestSum(t *testing.T) { _ = Sum(nil) }\n',
    })
    # Compiles per file (Tree-sitter can't see it), but [32]byte isn't [16]byte: only a build catches this.
    (repo / "a.go").write_text('package a\n\nimport "crypto/sha256"\n\nfunc Sum(b []byte) [16]byte { return sha256.Sum256(b) }\n')
    report = run_sandbox(repo, ["a.go"], runner=local_runner)
    assert report.status == "failed"
    assert {r.check for r in report.regressions} == {"go-build", "go-vet", "go-test ."}
    assert "cannot use" in report.checks[0].output


@pytest.mark.skipif(not sandbox.docker_available()[0], reason="needs a running Docker daemon")
def test_real_docker_sandbox_blocks_the_network_and_catches_a_regression(tmp_path: Path) -> None:
    repo = git_repo(tmp_path / "r", {"app.py": "import socket\nh = 1\n"})
    net = SandboxCheck("net", "test", sandbox.PYTHON_IMAGE,
                       ("python", "-c", "import socket; socket.create_connection(('1.1.1.1', 53), timeout=3)"))
    code, out = sandbox.docker_runner(net, repo, 120)
    assert code != 0, out                                          # no network inside
    write = SandboxCheck("write", "test", sandbox.PYTHON_IMAGE, ("python", "-c", "open('/src/x', 'w')"))
    assert sandbox.docker_runner(write, repo, 120)[0] != 0        # the code is read-only
    (repo / "app.py").write_text("import socket\nh = (\n")
    assert run_sandbox(repo, ["app.py"]).status == "failed"


GO_MOD = "module example.com/svc\n\ngo 1.26.6\n\ntoolchain go1.27.3\n\nrequire github.com/x/y v1.0.0\n"


def test_go_dependencies_are_fetched_once_and_checks_stay_offline(tmp_path: Path) -> None:
    git_repo(tmp_path, {"svc/go.mod": GO_MOD, "svc/go.sum": "github.com/x/y v1.0.0 h1:abc=\n",
                        "svc/pkg/web/auth.go": "package web\n", "svc/pkg/jwk/jwk.go": "package jwk\n"})
    checks = plan_checks(tmp_path, ["svc/pkg/web/auth.go", "svc/pkg/jwk/jwk.go"])
    assert [c.name for c in checks] == ["go-mod-download (svc)", "go-build (svc)", "go-vet (svc)",
                                        "go-test ./pkg/jwk (svc)", "go-test ./pkg/web (svc)"]
    assert {c.image for c in checks} == {"golang:1.27"}               # toolchain go1.27.3 beats go 1.26.6
    fetch, *offline = checks
    assert fetch.kind == "prefetch" and fetch.network and dict(fetch.env)["GOVCS"] == "*:off"
    assert dict(fetch.env)["GOPROXY"].startswith("https://")
    assert all(not c.network and dict(c.env)["GOPROXY"] == "off" for c in offline)
    assert offline[2].command == ("go", "test", "-count=1", "./pkg/jwk")
    assert offline[3].command == ("go", "test", "-count=1", "./pkg/web")
    assert "--network" in docker_command(fetch, tmp_path, "n")
    fetch_cmd, build_cmd = docker_command(fetch, tmp_path, "n"), docker_command(offline[0], tmp_path, "n")
    assert fetch_cmd[fetch_cmd.index("--network") + 1] == "bridge"
    assert build_cmd[build_cmd.index("--network") + 1] == "none"
    sneaky = sandbox.replace(offline[0], network=True)                # a check never gets network
    assert docker_command(sneaky, tmp_path, "n")[docker_command(sneaky, tmp_path, "n").index("--network") + 1] == "none"
    for cmd in (fetch_cmd, build_cmd):
        assert "ALL" in cmd and "65534:65534" in cmd and "--read-only" in cmd


def test_no_download_without_dependencies_or_with_vendor(tmp_path: Path) -> None:
    git_repo(tmp_path, {"go.mod": "module m\n\ngo 1.24\n", "main.go": "package main\n"})
    checks = plan_checks(tmp_path, ["main.go"])
    assert [c.kind for c in checks] == ["build", "typecheck", "test"] and checks[0].image == "golang:1.24"
    (tmp_path / "go.sum").write_text("x v1 h1:a=\n")
    (tmp_path / "vendor").mkdir()
    assert "prefetch" not in [c.kind for c in plan_checks(tmp_path, ["main.go"])]


def test_a_pinned_go_image_wins(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "go.mod").write_text("module m\n\ngo 1.27\n")
    monkeypatch.setattr(sandbox, "GO_IMAGE_PINNED", True)
    monkeypatch.setattr(sandbox, "GO_IMAGE", "registry.local/golang:1.27-fips")
    assert sandbox.go_image(tmp_path) == "registry.local/golang:1.27-fips"


def test_module_cache_is_read_only_for_checks_and_a_failed_download_is_not_a_verdict(tmp_path: Path) -> None:
    git_repo(tmp_path, {"go.mod": GO_MOD, "go.sum": "github.com/x/y v1.0.0 h1:abc=\n", "main.go": "package main\n"})
    seen: list[SandboxCheck] = []

    def runner(check: SandboxCheck, root: Path, timeout_s: int) -> tuple[int | None, str]:
        seen.append(check)
        return (1, "proxy unreachable") if check.kind == "prefetch" else (0, "ok")

    report = run_sandbox(tmp_path, ["main.go"], runner=runner)
    assert report.status == "passed" and report.reason == "3 of 3 checks passed"
    fetch = next(c for c in seen if c.kind == "prefetch")
    mods = fetch.volumes[0][0]
    assert fetch.volumes == ((mods, "/gomod", False),)
    assert all((mods, "/gomod", True) in c.volumes for c in seen if c.kind != "prefetch")
    assert report.checks[0].status == "inconclusive"


def test_the_download_step_is_never_counted_as_a_check(tmp_path: Path) -> None:
    git_repo(tmp_path, {"go.mod": GO_MOD, "go.sum": "github.com/x/y v1.0.0 h1:abc=\n", "main.go": "package main\n"})
    ok = run_sandbox(tmp_path, ["main.go"], runner=lambda check, root, t: (0, "ok"))
    assert ok.status == "passed" and ok.reason == "3 of 3 checks passed"

    def flaky(check: SandboxCheck, root: Path, timeout_s: int) -> tuple[int | None, str]:
        # the proxy fails only while the patched copy is fetched; offline checks pass
        return (1, "timeout") if check.kind == "prefetch" and root.name == "patched" else (0, "ok")

    report = run_sandbox(tmp_path, ["main.go"], runner=flaky)
    assert report.status == "passed" and report.checks[0].status == "inconclusive"
    assert report.checks[0].baseline_exit_code is None          # no original-vs-patched verdict for it


def test_each_packages_tests_are_judged_on_their_own(tmp_path: Path) -> None:
    """Found on soft-serve: one package whose tests need the network made the whole test step inconclusive, hiding
    that the changed package's own tests passed. Now each package gets its own before/after verdict."""
    repo = git_repo(tmp_path / "r", {"go.mod": "module m\n", "jwk/a.go": "package jwk\n", "web/b.go": "package web\n",
                                     "git/c.go": "package git\n"})
    for rel in ("jwk/a.go", "web/b.go", "git/c.go"):
        (repo / rel).write_text((repo / rel).read_text() + "// changed\n")

    def runner(check, root, timeout):
        pkg = check.command[-1] if check.kind == "test" else ""
        baseline = "baseline" in str(root)
        if pkg == "./web":                 # needs the network: fails before and after the patch
            return 1, "dial tcp: lookup example.com: no such host"
        if pkg == "./git":                 # passes before the patch, fails after it: a regression
            return (0, "ok") if baseline else (1, "--- FAIL: TestGit")
        return 0, "ok"

    report = run_sandbox(repo, ["jwk/a.go", "web/b.go", "git/c.go"], runner=runner)
    by = {r.check: r.status for r in report.checks}
    assert by["go-test ./jwk"] == "passed" and by["go-test ./web"] == "inconclusive" and by["go-test ./git"] == "failed"
    assert report.status == "failed" and "go-test ./git" in report.reason


def test_many_packages_share_one_test_run_past_the_cap(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(sandbox, "MAX_TEST_PACKAGES", 2)
    files = {"go.mod": "module m\n", **{f"p{i}/x.go": f"package p{i}\n" for i in range(4)}}
    git_repo(tmp_path, files)
    tests = [c for c in plan_checks(tmp_path, [f"p{i}/x.go" for i in range(4)]) if c.kind == "test"]
    assert [c.name for c in tests] == ["go-test ./p0", "go-test ./p1", "go-test (other packages)"]
    assert tests[-1].command[-2:] == ("./p2", "./p3")
