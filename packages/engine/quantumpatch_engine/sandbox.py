# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Sandbox runner: build, typecheck and test a patched repository in a locked-down container.

The verifier's own checks (syntax, re-scan) look at one file. This runs the project's toolchain over the
whole patched tree, in Docker, with no network, ever: no capabilities, no privilege escalation, a
read-only root filesystem, the code mounted read-only, an unprivileged user, memory / CPU / process
limits, a time limit and capped output. It runs on copies, never on the clone itself.

Without network many projects can't fetch their dependencies, so a check often fails for reasons that
have nothing to do with the patch. Each failing check is therefore run again on the original code
(`git archive HEAD`): failing there too makes it *inconclusive*; passing there means the patch broke
it (*failed*). Only a regression fails a patch.

Checks (offline-capable toolchains): Python `compileall`, Go `build` / `vet` / `test` (tests of each changed
package, one by one, so a package that can't test offline doesn't hide the others' results) and `node --check` on changed JavaScript files. Maven, Gradle, .NET and npm need the network for
dependencies and are not run.

Go modules: before the offline checks, one `go mod download` step fetches the module's dependencies into a
volume made for this run. It is the only step with network, and it runs only the Go toolchain (no project code):
same lock-down otherwise, the code read-only, `GOPROXY` pinned to the public module proxy (QP_SANDBOX_GOPROXY to
change it) and `GOVCS=*:off`, so a hostile go.mod can't make it fetch from arbitrary hosts. The checks then mount
that volume read-only with `GOPROXY=off`; a second per-run volume shares the build cache between them. Both
volumes are removed afterwards. The Go image follows go.mod (`go` / `toolchain`), unless QP_SANDBOX_GO_IMAGE is set.
"""

from __future__ import annotations

import io
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path

PYTHON_IMAGE = os.environ.get("QP_SANDBOX_PYTHON_IMAGE", "python:3.12-slim")
MAX_TEST_PACKAGES = 12  # Go packages tested one by one (each with its own before/after comparison)
GO_IMAGE = os.environ.get("QP_SANDBOX_GO_IMAGE", "golang:1.23")    # when go.mod names no version
GO_IMAGE_PINNED = bool(os.environ.get("QP_SANDBOX_GO_IMAGE"))
GOPROXY = os.environ.get("QP_SANDBOX_GOPROXY", "https://proxy.golang.org")
GOMODCACHE = "/gomod"
GOCACHE = "/gocache"
NODE_IMAGE = os.environ.get("QP_SANDBOX_NODE_IMAGE", "node:22-slim")
DEFAULT_TIMEOUT_S = 300
OUTPUT_CAP = 20_000          # characters of output kept per run (the tail, where errors are)
_COPY_IGNORE = shutil.ignore_patterns(".git", "node_modules", "__pycache__", ".venv", "venv", ".tox")


@dataclass(frozen=True)
class SandboxCheck:
    name: str                       # "go-build"
    kind: str                       # "build" | "typecheck" | "test"
    image: str
    command: tuple[str, ...]
    workdir: str = "."              # relative to the repository root (a Go module may live in a subfolder)
    env: tuple[tuple[str, str], ...] = ()
    network: bool = False           # only the dependency download step ("prefetch") has network
    volumes: tuple[tuple[str, str, bool], ...] = ()   # (docker volume, mount point, read-only), set per run
    memory: str = "1g"
    tmpfs: str = "1g"
    cpus: str = "1"


@dataclass
class CheckRun:
    check: str
    kind: str
    status: str                     # "passed" | "failed" (the patch broke it) | "inconclusive"
    exit_code: int | None
    output: str = ""                # tail of the patched run's output
    baseline_exit_code: int | None = None
    duration_s: float = 0.0


@dataclass
class SandboxReport:
    status: str                     # "passed" | "failed" | "inconclusive" | "unavailable"
    reason: str = ""
    checks: list[CheckRun] = field(default_factory=list)

    @property
    def regressions(self) -> list[CheckRun]:
        return [c for c in self.checks if c.status == "failed"]

    def to_dict(self) -> dict:
        return asdict(self)


# A runner executes one check in a directory and returns (exit code or None on timeout, output).
Runner = Callable[[SandboxCheck, Path, int], tuple[int | None, str]]


# ----------------------------------------------------------------------------- docker

def docker_available() -> tuple[bool, str]:
    """Whether a Docker daemon answers (the CLI alone isn't enough)."""
    if shutil.which("docker") is None:
        return False, "docker is not installed"
    try:
        proc = subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"], capture_output=True,
                              text=True, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"docker did not answer ({type(exc).__name__})"
    if proc.returncode != 0:
        return False, "the Docker daemon is not running or not reachable"
    return True, f"docker {proc.stdout.strip()}"


def docker_command(check: SandboxCheck, root: Path, name: str) -> list[str]:
    """The locked-down `docker run` for one check (exposed for review and tests)."""
    env = [("HOME", "/tmp"), *check.env]
    return [
        "docker", "run", "--rm", "--name", name,
        "--network", "bridge" if check.network and check.kind == "prefetch" else "none",   # checks: never
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--read-only", "--tmpfs", f"/tmp:rw,exec,nosuid,nodev,size={check.tmpfs}",
        "--user", "65534:65534",                          # nobody
        "--memory", check.memory, "--memory-swap", check.memory, "--cpus", check.cpus,
        "--pids-limit", "256", "--ulimit", "nofile=1024:1024",
        "--volume", f"{root}:/src:ro",                    # the copy, read-only
        *[a for vol, path, ro in check.volumes for a in ("--volume", f"{vol}:{path}{':ro' if ro else ''}")],
        "--workdir", "/src" if check.workdir in {"", "."} else f"/src/{check.workdir}",
        *[a for k, v in env for a in ("--env", f"{k}={v}")],
        "--pull", "missing",
        check.image, *check.command,
    ]


def docker_runner(check: SandboxCheck, root: Path, timeout_s: int) -> tuple[int | None, str]:
    name = f"qp-sandbox-{uuid.uuid4().hex[:12]}"
    try:
        proc = subprocess.run(docker_command(check, root, name), capture_output=True, text=True,
                              timeout=timeout_s, errors="replace", check=False)
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "kill", name], capture_output=True, timeout=30, check=False)
        return None, f"timed out after {timeout_s}s"
    return proc.returncode, (proc.stdout + proc.stderr)[-OUTPUT_CAP:]


# ----------------------------------------------------------------------------- planning

def plan_checks(root: Path, changed: list[str]) -> list[SandboxCheck]:
    """The checks for the languages of the changed files."""
    exts = {Path(f).suffix.lower() for f in changed}
    checks: list[SandboxCheck] = []
    if ".py" in exts:
        checks.append(SandboxCheck(
            "python-compile", "build", PYTHON_IMAGE,
            ("python", "-m", "compileall", "-q", "-x", r"(^|/)\.[^/.]", "."),  # skip .git, .venv, not ./
            env=(("PYTHONPYCACHEPREFIX", "/tmp/pycache"),)))
    if ".go" in exts:
        go_env = (("GOFLAGS", "-buildvcs=false -mod=mod"), ("GOPROXY", "off"), ("GOTOOLCHAIN", "local"),
                  ("GOMODCACHE", GOMODCACHE), ("GOCACHE", GOCACHE), ("GOPATH", "/tmp/go"), ("CGO_ENABLED", "0"))
        fetch_env = (("GOFLAGS", "-mod=mod"), ("GOPROXY", GOPROXY), ("GOVCS", "*:off"), ("GOTOOLCHAIN", "local"),
                     ("GOMODCACHE", GOMODCACHE), ("GOCACHE", "/tmp/go-cache"), ("GOPATH", "/tmp/go"),
                     ("CGO_ENABLED", "0"), ("GONOSUMDB", ""), ("GOPRIVATE", ""), ("GOINSECURE", ""))
        go_files = [f for f in changed if f.endswith(".go")]
        modules = sorted({_go_module(root, f) for f in go_files} - {None})
        for mod in modules:
            suffix = "" if mod == "." else f" ({mod})"
            image = go_image(root / mod)
            pkgs = sorted({_go_package(mod, f) for f in go_files if _go_module(root, f) == mod})
            big = {"memory": "3g", "tmpfs": "2g", "cpus": "2"}
            if _needs_download(root / mod):
                checks.append(SandboxCheck(f"go-mod-download{suffix}", "prefetch", image, ("go", "mod", "download"),
                                           mod, fetch_env, network=True, **big))
            checks += [
                SandboxCheck(f"go-build{suffix}", "build", image, ("go", "build", "./..."), mod, go_env, **big),
                SandboxCheck(f"go-vet{suffix}", "typecheck", image, ("go", "vet", *pkgs), mod, go_env, **big),
            ]
            # One test run per package: a package whose tests need the network (and so fail offline, before and
            # after the patch alike) then can't hide the result of the others. Past the cap, the rest run together.
            each, rest = pkgs[:MAX_TEST_PACKAGES], pkgs[MAX_TEST_PACKAGES:]
            checks += [SandboxCheck(f"go-test {pkg}{suffix}", "test", image, ("go", "test", "-count=1", pkg), mod,
                                    go_env, **big) for pkg in each]
            if rest:
                checks.append(SandboxCheck(f"go-test (other packages){suffix}", "test", image,
                                           ("go", "test", "-count=1", *rest), mod, go_env, **big))
    js = [f for f in changed if Path(f).suffix.lower() in {".js", ".cjs", ".mjs"}]
    if js:
        script = 'for f in "$@"; do node --check "$f" || exit 1; done'
        checks.append(SandboxCheck("node-check", "build", NODE_IMAGE, ("sh", "-c", script, "node-check", *js)))
    return checks


def go_image(module_dir: Path) -> str:
    """golang:<major.minor> for the module's go.mod (`go` / `toolchain`, the higher), else GO_IMAGE."""
    if GO_IMAGE_PINNED:
        return GO_IMAGE
    try:
        text = (module_dir / "go.mod").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return GO_IMAGE
    found = [tuple(int(x) for x in m.groups()) for m in
             re.finditer(r"(?m)^\s*(?:go|toolchain\s+go)\s*(\d+)\.(\d+)", text)]
    return f"golang:{max(found)[0]}.{max(found)[1]}" if found else GO_IMAGE


def _needs_download(module_dir: Path) -> bool:
    """Dependencies to fetch: a go.sum with entries and no vendor/ folder."""
    try:
        has_sums = (module_dir / "go.sum").stat().st_size > 0
    except OSError:
        return False
    return has_sums and not (module_dir / "vendor").is_dir()


def _go_package(mod: str, rel: str) -> str:
    """`./pkg/web` for pkg/web/auth.go in module ".", relative to the module folder."""
    parent = Path(rel).parent.as_posix()
    inner = parent if mod == "." else (parent[len(mod) + 1:] if parent.startswith(mod + "/") else "")
    return "./" + inner if inner and inner != "." else "."


def _go_module(root: Path, rel: str) -> str | None:
    """The folder (relative to root) of the go.mod that owns `rel`."""
    cur = (root / rel).parent
    while True:
        if (cur / "go.mod").is_file():
            return cur.relative_to(root).as_posix() or "."
        if cur == root or root not in cur.parents:
            return None
        cur = cur.parent


# ----------------------------------------------------------------------------- copies

def _patched_copy(repo_root: Path, dest: Path) -> None:
    shutil.copytree(repo_root, dest, ignore=_COPY_IGNORE, symlinks=True)


def _baseline_copy(repo_root: Path, dest: Path, ref: str) -> bool:
    """The repository at `ref` (default HEAD), from `git archive`: False when it isn't a git repository."""
    if not hasattr(tarfile, "data_filter"):
        return False  # Python < 3.11.4 can't extract safely: no baseline rather than an unsafe one
    try:
        proc = subprocess.run(["git", "-C", str(repo_root), "archive", "--format=tar", ref], capture_output=True,
                              timeout=120, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False
    if proc.returncode != 0:
        return False
    dest.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(proc.stdout)) as tar:
        tar.extractall(dest, filter="data")  # no links outside, no device files, no absolute paths
    return True


def _world_readable(root: Path) -> None:
    """The container runs as nobody: let it read (never write) the copy."""
    for dirpath, dirnames, filenames in os.walk(root):
        os.chmod(dirpath, 0o755)
        for name in filenames:
            p = os.path.join(dirpath, name)
            if not os.path.islink(p):
                os.chmod(p, os.stat(p).st_mode | 0o444)


# ----------------------------------------------------------------------------- run

def run_sandbox(repo_root: str | Path, changed: list[str] | None = None, *, runner: Runner | None = None,
                timeout_s: int = DEFAULT_TIMEOUT_S, baseline_ref: str = "HEAD") -> SandboxReport:
    """Build / typecheck / test the patched repository in the sandbox, comparing failures with the original.

    `changed` lists the patched files (default: what `git status` shows as modified). Returns status
    "unavailable" (no Docker), "inconclusive" (no check could tell), "failed" (a check that passes on the
    original fails on the patch) or "passed".
    """
    from quantumpatch_engine.verifier import (
        changed_files,  # the verifier imports the scanner; keep this light
    )

    root = Path(repo_root).resolve()
    if runner is None:
        ok, why = docker_available()
        if not ok:
            return SandboxReport("unavailable", why)
        runner = docker_runner
    changed = changed if changed is not None else changed_files(root)
    checks = plan_checks(root, changed)
    if not checks:
        return SandboxReport("inconclusive", "no sandbox checks for the changed files' languages")

    volumes: list[str] = []
    if any(c.name.startswith("go-") for c in checks):
        checks, volumes = _with_go_volumes(checks, managed=runner is docker_runner)
    try:
        return _run_checks(root, checks, changed, runner, timeout_s, baseline_ref)
    finally:
        for vol in volumes:
            subprocess.run(["docker", "volume", "rm", "-f", vol], capture_output=True, timeout=60, check=False)


def _with_go_volumes(checks: list[SandboxCheck], managed: bool) -> tuple[list[SandboxCheck], list[str]]:
    """Per-run volumes: the module cache (written by the download step, read-only for the checks) and the build
    cache (shared by the checks). With a test runner, names only."""
    run_id = uuid.uuid4().hex[:12]
    mods, cache = f"qp-gomod-{run_id}", f"qp-gocache-{run_id}"
    if managed:
        image = next(c.image for c in checks if c.name.startswith("go-"))
        for vol in (mods, cache):
            subprocess.run(["docker", "volume", "create", vol], capture_output=True, timeout=60, check=False)
            subprocess.run(["docker", "run", "--rm", "--network", "none", "--cap-drop", "ALL", "--cap-add", "CHOWN",
                            "--volume", f"{vol}:/v", "--pull", "missing", image, "chown", "65534:65534", "/v"],
                           capture_output=True, timeout=600, check=False)
    out = []
    for c in checks:
        if not c.name.startswith("go-"):
            out.append(c)
        elif c.kind == "prefetch":
            out.append(replace(c, volumes=((mods, GOMODCACHE, False),)))
        else:
            out.append(replace(c, volumes=((mods, GOMODCACHE, True), (cache, GOCACHE, False))))
    return out, ([mods, cache] if managed else [])


def _run_checks(root: Path, checks: list[SandboxCheck], changed: list[str], runner: Runner, timeout_s: int,
                baseline_ref: str) -> SandboxReport:
    with tempfile.TemporaryDirectory(prefix="qp-sandbox-") as tmp:
        patched, baseline = Path(tmp) / "patched", Path(tmp) / "baseline"
        _patched_copy(root, patched)
        has_baseline = _baseline_copy(root, baseline, baseline_ref)
        _world_readable(Path(tmp))
        os.chmod(tmp, 0o755)
        runs: list[CheckRun] = []
        for check in checks:
            start = time.monotonic()
            code, out = runner(check, patched, timeout_s)
            if check.kind == "prefetch":     # not a verdict on the patch: offline checks may still decide
                runs.append(CheckRun(check.name, check.kind, "passed" if code == 0 else "inconclusive", code,
                                     out[-OUTPUT_CAP:], duration_s=round(time.monotonic() - start, 2)))
                continue
            run = CheckRun(check.name, check.kind, "passed" if code == 0 else "inconclusive", code, out[-OUTPUT_CAP:])
            if code != 0:
                if has_baseline:
                    base_code, _ = runner(check, baseline, timeout_s)
                    run.baseline_exit_code = base_code
                    if base_code == 0:
                        run.status = "failed"  # passed before the patch, fails after it
                elif any(f in out for f in changed):
                    run.status = "failed"  # no original to compare with, but the errors name a patched file
            run.duration_s = round(time.monotonic() - start, 2)
            runs.append(run)

    failed = [r for r in runs if r.status == "failed"]
    passed = [r for r in runs if r.status == "passed" and r.kind != "prefetch"]
    runs_checked = [r for r in runs if r.kind != "prefetch"]
    if failed:
        names = ", ".join(r.check for r in failed)
        return SandboxReport("failed", f"the patch breaks {names}", runs)
    if passed:
        unsure = [r.check for r in runs_checked if r.status != "passed"]
        note = f" ({', '.join(unsure)} inconclusive: they fail on the original code too)" if unsure else ""
        return SandboxReport("passed", f"{len(passed)} of {len(runs_checked)} checks passed{note}", runs)
    return SandboxReport("inconclusive", "every check also fails on the original code (dependencies "
                                          "unavailable offline?)", runs)


__all__ = ["CheckRun", "SandboxCheck", "SandboxReport", "docker_available", "docker_command", "go_image",
           "plan_checks", "run_sandbox"]
