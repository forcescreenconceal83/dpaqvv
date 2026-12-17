# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""deploy/compose.yml (published images) must stay in step with docker-compose.yml (built from source)."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
SOURCE = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
PUBLISHED = yaml.safe_load((ROOT / "deploy/compose.yml").read_text(encoding="utf-8"))
WORKFLOW = yaml.safe_load((ROOT / ".github/workflows/images.yml").read_text(encoding="utf-8"))
OURS = {"app", "worker", "frontend"}


def _same_part(name: str, service: dict) -> dict:
    """A service without what is meant to differ: where our images come from, the settings file, restarts, Caddy's file."""
    out = {k: v for k, v in service.items() if k not in {"build", "env_file", "restart", "configs"}}
    if name in OURS:
        out.pop("image")
    if name == "caddy":
        out["volumes"] = [v for v in out["volumes"] if "Caddyfile" not in v]
    return yaml.safe_load(yaml.safe_dump(out).replace("next to docker-compose.yml", "next to compose.yml"))


def test_both_compose_files_run_the_same_services() -> None:
    assert SOURCE["services"].keys() == PUBLISHED["services"].keys()
    assert SOURCE["volumes"] == PUBLISHED["volumes"]
    for name in SOURCE["services"]:
        assert _same_part(name, SOURCE["services"][name]) == _same_part(name, PUBLISHED["services"][name]), name


def test_the_published_file_stands_alone() -> None:
    for name, service in PUBLISHED["services"].items():
        assert "build" not in service and service["restart"] == "unless-stopped", name
        assert not [v for v in service.get("volumes", []) if v.startswith((".", "/"))], f"{name} needs a local file"
        if name in OURS:
            assert re.fullmatch(r"\$\{QP_IMAGE_PREFIX:-ghcr\.io/abbas-coding/quantumpatch\}-(backend|frontend):"
                                r"\$\{QP_VERSION:-latest\}", service["image"]), service["image"]
        else:
            assert "@sha256:" in service["image"], f"{name} is not pinned"


def test_caddy_config_is_the_repository_one() -> None:
    def lines(text: str) -> list[str]:
        return [ln.rstrip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]

    inline = PUBLISHED["configs"]["caddyfile"]["content"]
    assert "$" not in inline.replace("$$", ""), "a single $ would be filled in by Compose"
    assert lines(inline.replace("$$", "$")) == lines((ROOT / "deploy/Caddyfile").read_text(encoding="utf-8"))
    assert PUBLISHED["services"]["caddy"]["configs"] == [{"source": "caddyfile", "target": "/etc/caddy/Caddyfile"}]


def test_images_are_tested_before_they_are_pushed_and_never_from_a_pull_request() -> None:
    steps = WORKFLOW["jobs"]["build"]["steps"]
    runs = [s.get("run", "") for s in steps]
    test = next(i for i, r in enumerate(runs) if "smoke_test.py" in r)
    push = next(i for i, r in enumerate(runs) if "docker push" in r)
    assert test < push and "if" not in steps[test]
    only_when_publishing = "needs.plan.outputs.publish == 'true'"
    assert only_when_publishing in steps[push]["if"] and only_when_publishing in WORKFLOW["jobs"]["publish"]["if"]
    assert WORKFLOW["permissions"] == {"contents": "read"}
    for job in WORKFLOW["jobs"].values():
        for step in job["steps"]:
            assert "uses" not in step or re.fullmatch(r"[^@]+@[0-9a-f]{40}", step["uses"]), step["uses"]


@pytest.mark.parametrize(("failures", "code"), [(0, 0), (2, 0), (4, 1)])
def test_a_dropped_upload_is_retried_but_not_forever(tmp_path: Path, failures: int, code: int) -> None:
    """Runs the workflow's own push step with a fake docker whose first `failures` pushes break."""
    step = next(s for s in WORKFLOW["jobs"]["build"]["steps"] if "docker push" in s.get("run", ""))
    fakes = {"docker": 'echo "$@" >> "$LOG"; [ "$1" != push ] || [ "$(grep -c ^push "$LOG")" -gt "$FAILURES" ]', "sleep": ":"}
    for name, body in fakes.items():
        (tmp_path / name).write_text(f"#!/bin/bash\n{body}\n")
        (tmp_path / name).chmod(0o755)
    env = {"PATH": f"{tmp_path}:/usr/bin:/bin", "LOG": str(tmp_path / "log"), "FAILURES": str(failures), "TOKEN": "t",
           "ACTOR": "a", "PREFIX": "ghcr.io/o/quantumpatch", "VERSION": "1.2.3", "ARCH": "arm64"}
    # GitHub runs `shell: bash`-less steps with -e
    assert subprocess.run(["bash", "-e", "-c", step["run"]], env=env, check=False, capture_output=True).returncode == code
    pushes = [ln.split()[1] for ln in (tmp_path / "log").read_text().splitlines() if ln.startswith("push")]
    wanted = ["ghcr.io/o/quantumpatch-backend:1.2.3-arm64", "ghcr.io/o/quantumpatch-frontend:1.2.3-arm64"]
    assert pushes == ([wanted[0]] * 4 if code else [wanted[0]] * (failures + 1) + [wanted[1]])


def test_one_failing_architecture_does_not_cancel_the_other() -> None:
    assert all(WORKFLOW["jobs"][j]["strategy"]["fail-fast"] is False for j in ("build", "publish"))
    assert set(WORKFLOW["jobs"]["publish"]["needs"]) == {"plan", "build"}      # and nothing is published unless both pass


INDEX, OTHER = '{"manifests": ["a", "b"]}', '{"manifests": ["c", "d"]}'


@pytest.mark.parametrize(("version", "published", "slow", "code", "created"), [
    ("edge", OTHER, 0, 0, True),          # the test version moves freely
    ("1.2.3", "", 0, 0, True),            # a new release
    ("1.2.3", INDEX, 0, 0, True),         # finishing a run that stopped halfway: same contents
    ("1.2.3", OTHER, 0, 1, False),        # a release never changes
    ("1.2.3", "", 3, 0, True),            # the registry shows the new image only after a while
    ("1.2.3", "", 99, 1, True),           # and if it never does, say so instead of passing on nothing
])
def test_publishing_an_image(tmp_path: Path, version: str, published: str, slow: int, code: int, created: bool) -> None:
    """Runs the workflow's own publish step with a fake docker."""
    step = next(s for s in WORKFLOW["jobs"]["publish"]["steps"] if s.get("id") == "push")
    (tmp_path / "docker").write_text(f"""#!/bin/bash
case "$*" in
  *--dry-run*) echo '{INDEX}' ;;
  *"imagetools create"*) echo "$*" >> "$LOG" ;;
  *--raw*) [ -n "$PUBLISHED" ] && echo "$PUBLISHED" ;;
  *--format*) echo x >> "$LOG.asked"; [ "$(wc -l < "$LOG.asked")" -gt {slow} ] && echo sha256:abc ;;
esac
""")
    (tmp_path / "sleep").write_text("#!/bin/bash\n")
    for name in ("docker", "sleep"):
        (tmp_path / name).chmod(0o755)
    env = {"PATH": f"{tmp_path}:/usr/local/bin:/usr/bin:/bin", "LOG": str(tmp_path / "log"), "PUBLISHED": published, "TOKEN": "t",
           "ACTOR": "a", "SOURCE": "s", "NAME": "ghcr.io/o/quantumpatch-backend", "VERSION": version, "LATEST": "true",
           "GITHUB_OUTPUT": str(tmp_path / "out")}
    ran = subprocess.run(["bash", "-e", "-c", step["run"]], env=env, check=False, capture_output=True, text=True)
    assert ran.returncode == code, ran.stdout + ran.stderr
    assert (tmp_path / "log").exists() == created
    assert (tmp_path / "out").exists() == (code == 0)
    if code == 0:
        assert (tmp_path / "out").read_text() == "digest=sha256:abc\n"
