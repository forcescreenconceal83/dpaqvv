# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Uploading to PyPI: each package goes up on its own, under its own environment, with exactly its own files."""

from __future__ import annotations

import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
JOBS = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8"))["jobs"]
NAMES = {tomllib.loads((ROOT / f"packages/{d}/pyproject.toml").read_text(encoding="utf-8"))["project"]["name"]
         for d in ("engine", "cli", "mcp")}
UPLOADS = {"publish-testpypi": "testpypi", "publish-pypi": "pypi"}


@pytest.mark.parametrize(("job", "index"), UPLOADS.items())
def test_every_package_has_its_own_environment(job: str, index: str) -> None:
    """PyPI refuses a second not-yet-existing project with the same repository, workflow and environment."""
    assert {m["package"] for m in JOBS[job]["strategy"]["matrix"]["include"]} == NAMES == {
        "quantumpatch", "quantumpatch-engine", "quantumpatch-mcp"}
    assert JOBS[job]["environment"]["name"] == index + "-${{ matrix.package }}"
    assert JOBS[job]["permissions"] == {"id-token": "write"}
    upload = JOBS[job]["steps"][-1]["with"]
    assert upload["packages-dir"] == "upload/"
    # no address means the real PyPI
    assert upload.get("repository-url") == ("https://test.pypi.org/legacy/" if index == "testpypi" else None)
    assert "skip-existing" not in upload or index == "testpypi"      # a real release must not skip anything quietly


@pytest.mark.parametrize("job", UPLOADS)
def test_each_upload_takes_exactly_its_own_files(job: str, tmp_path: Path) -> None:
    built = [f"{n}-1.2.3{end}" for n in ("quantumpatch", "quantumpatch_engine", "quantumpatch_mcp")
             for end in ("-py3-none-any.whl", ".tar.gz")]
    pick = next(s for s in JOBS[job]["steps"] if "FILES" in s.get("env", {}))["run"]
    uploaded = []
    for entry in JOBS[job]["strategy"]["matrix"]["include"]:
        here = tmp_path / entry["package"]
        (here / "dist").mkdir(parents=True)
        for name in built:
            (here / "dist" / name).touch()
        subprocess.run(["bash", "-e", "-c", pick], cwd=here, check=True, env={"PATH": "/usr/bin:/bin", "FILES": entry["files"]})
        files = sorted(f.name for f in (here / "upload").iterdir())
        assert files == [f"{entry['package'].replace('-', '_')}-1.2.3-py3-none-any.whl", f"{entry['package'].replace('-', '_')}-1.2.3.tar.gz"]
        uploaded += files
    assert sorted(uploaded) == sorted(built)
