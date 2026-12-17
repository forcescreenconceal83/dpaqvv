# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Validation tests for GitHub Action and GitLab CI integration templates."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
INTEGRATIONS_ROOT = Path(__file__).resolve().parents[1]
ACTION_YML = INTEGRATIONS_ROOT / "github-action" / "action.yml"
ACTION_README = INTEGRATIONS_ROOT / "github-action" / "README.md"
GITLAB_YML = INTEGRATIONS_ROOT / "gitlab-ci" / "quantumpatch.gitlab-ci.yml"
GITLAB_README = INTEGRATIONS_ROOT / "gitlab-ci" / "README.md"
SHA_PIN_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")
DOCKER_DIGEST_RE = re.compile(r"^FROM\s+\S+@sha256:[0-9a-f]{64}(\s+AS\s+\S+)?$", re.IGNORECASE)


def test_github_action_manifest_and_policy_inputs() -> None:
    data = yaml.safe_load(ACTION_YML.read_text(encoding="utf-8"))
    assert data["runs"]["using"] == "composite"
    inputs = data["inputs"]
    outputs = data["outputs"]

    # Required policy-gate and security inputs must exist
    for expected in (
        "path",
        "diff",
        "config",
        "policy-from-base",
        "compliance-profile",
        "shelf-life",
        "min-readiness-score",
        "fail-on-tier1",
        "fail-on-severity",
        "fail-on-wave",
        "include-noise",
        "max-sarif-results",
        "sarif-file",
        "cbom-file",
        "upload-sarif",
        "comment-pr",
        "python-version",
    ):
        assert expected in inputs, f"Missing action input: {expected}"

    # policy-from-base must default to true so PRs cannot weaken their own gates/suppressions/tier2
    assert inputs["policy-from-base"]["default"] == "true"
    assert inputs["max-sarif-results"]["default"] == "5000"

    # Profile and shelf-life must default to empty so quantumpatch.yaml isn't silently overridden
    assert inputs["compliance-profile"]["default"] == ""
    assert inputs["shelf-life"]["default"] == ""

    for expected_out in (
        "readiness-score",
        "findings-count",
        "tier1-count",
        "tier2-count",
        "noise-hidden-count",
        "policy-file-changed",
        "sarif-file",
        "cbom-file",
        "gate-passed",
    ):
        assert expected_out in outputs, f"Missing action output: {expected_out}"

    # Scan step must pass inputs via env (no raw ${{ inputs.* }} shell interpolation), use -- before path,
    # reject dash-prefixed diff refs, and run a single scan
    scan_step = next(s for s in data["runs"]["steps"] if s.get("id") == "scan")
    run_script = scan_step["run"]
    assert "${{ inputs." not in run_script, "Use env: variables instead of raw ${{ inputs.* }} in bash run scripts"
    assert "--cbom-file-noop" not in run_script
    assert run_script.count("quantumpatch scan ") == 1
    assert '-- "$INPUT_PATH"' in run_script
    assert "--metrics-out" in run_script
    assert "--fail-on-severity" in run_script
    assert "--fail-on-wave" in run_script
    assert "--max-sarif-results" in run_script
    assert "tier2" in run_script

    # Fork PRs: SARIF upload skips forks gracefully, and PR comment catches HTTP 403
    upload_step = next(s for s in data["runs"]["steps"] if "upload-sarif@" in str(s.get("uses", "")))
    assert "head.repo.fork != true" in upload_step["if"]

    comment_step = next(s for s in data["runs"]["steps"] if "github-script@" in str(s.get("uses", "")))
    comment_js = comment_step["with"]["script"]
    assert "status === 403" in comment_js
    assert "Resource not accessible by integration" in comment_js


def test_github_action_readme_documents_every_input_and_output() -> None:
    data = yaml.safe_load(ACTION_YML.read_text(encoding="utf-8"))
    readme = ACTION_README.read_text(encoding="utf-8")
    for name in data["inputs"]:
        assert f"`{name}`" in readme, f"Input '{name}' not documented in github-action/README.md"
    for name in data["outputs"]:
        assert f"`{name}`" in readme, f"Output '{name}' not documented in github-action/README.md"
    assert "v1" in readme
    assert "## Security model" in readme
    assert "tier2" in readme
    assert "never `pull_request_target`" in readme


def test_gitlab_ci_template_and_readme() -> None:
    data = yaml.safe_load(GITLAB_YML.read_text(encoding="utf-8"))
    job = data["quantumpatch_pqc_scan"]
    variables = job["variables"]

    for expected_var in (
        "QP_REF",
        "QP_PATH",
        "QP_DIFF",
        "QP_CONFIG",
        "QP_POLICY_FROM_BASE",
        "QP_PROFILE",
        "QP_SHELF_LIFE",
        "QP_SHELF_LIFE",
        "QP_MIN_SCORE",
        "QP_FAIL_ON_TIER1",
        "QP_FAIL_ON_SEVERITY",
        "QP_FAIL_ON_WAVE",
        "QP_INCLUDE_NOISE",
        "QP_MAX_SARIF_RESULTS",
        "QP_SARIF_FILE",
        "QP_CBOM_FILE",
        "QP_METRICS_FILE",
    ):
        assert expected_var in variables, f"Missing GitLab CI variable: {expected_var}"

    assert variables["QP_POLICY_FROM_BASE"] == "true"
    script_text = "\n".join(job["script"])
    assert "--fail-on-severity" in script_text
    assert "--fail-on-wave" in script_text
    assert "--metrics-out" in script_text
    assert "--max-sarif-results" in script_text
    assert '-- "$QP_PATH"' in script_text
    assert "CI_MERGE_REQUEST_TARGET_BRANCH_NAME" in script_text
    assert job["artifacts"]["when"] == "always"

    readme = GITLAB_README.read_text(encoding="utf-8")
    for var_name in variables:
        if var_name.startswith("QP_"):
            assert f"`{var_name}`" in readme, f"Variable '{var_name}' not documented in gitlab-ci/README.md"
    assert "## Security model" in readme


def _iter_action_uses(data: dict) -> list[str]:
    found: list[str] = []
    if "jobs" in data and isinstance(data["jobs"], dict):
        for job in data["jobs"].values():
            for step in job.get("steps") or []:
                if isinstance(step, dict) and "uses" in step:
                    found.append(str(step["uses"]))
    runs = data.get("runs")
    if isinstance(runs, dict):
        for step in runs.get("steps") or []:
            if isinstance(step, dict) and "uses" in step:
                found.append(str(step["uses"]))
    return found


def test_workflows_and_action_pin_all_actions_by_sha_and_set_permissions() -> None:
    workflows_dir = REPO_ROOT / ".github" / "workflows"
    workflow_files = sorted(workflows_dir.glob("*.yml"))
    assert workflow_files, "Expected at least one GitHub Actions workflow"

    for wf in workflow_files:
        data = yaml.safe_load(wf.read_text(encoding="utf-8"))
        perms = data.get("permissions")
        assert isinstance(perms, dict) and perms.get("contents") == "read", (
            f"{wf.name} must declare least-privilege top-level permissions: contents: read"
        )
        for ref in _iter_action_uses(data):
            if ref.startswith("./"):
                continue
            assert SHA_PIN_RE.match(ref), f"{wf.name} uses unpinned action reference: {ref}"

    action_data = yaml.safe_load(ACTION_YML.read_text(encoding="utf-8"))
    for ref in _iter_action_uses(action_data):
        if ref.startswith("./"):
            continue
        assert SHA_PIN_RE.match(ref), f"action.yml uses unpinned action reference: {ref}"


def test_action_has_no_unpublished_pypi_fallback() -> None:
    action_text = ACTION_YML.read_text(encoding="utf-8")
    # never by bare name: before a release anyone could own that name on PyPI
    assert not re.search(r'pip install [^\n]*(?<![/\w-])quantumpatch(-cli)?["\s]*$', action_text, re.MULTILINE)


def test_security_workflow_and_supporting_configs_present() -> None:
    sec_yml = REPO_ROOT / ".github" / "workflows" / "security.yml"
    data = yaml.safe_load(sec_yml.read_text(encoding="utf-8"))
    jobs = data["jobs"]
    for required_job in ("codeql", "dependency-audit", "secret-scan", "container-scan"):
        assert required_job in jobs

    # Secret scan must scan full history and verify binary checksum
    secret_steps = jobs["secret-scan"]["steps"]
    checkout = next(s for s in secret_steps if str(s.get("uses", "")).startswith("actions/checkout@"))
    assert checkout["with"]["fetch-depth"] == 0
    scan_run = "\n".join(s.get("run", "") for s in secret_steps)
    assert "sha256sum -c" in scan_run
    assert "gitleaks git" in scan_run

    # Container scan starts report-only (exit-code: "0")
    trivy_steps = [s for s in jobs["container-scan"]["steps"] if "trivy-action@" in str(s.get("uses", ""))]
    assert len(trivy_steps) == 2
    assert all(str(s["with"]["exit-code"]) == "0" for s in trivy_steps)

    assert (REPO_ROOT / ".gitleaks.toml").is_file()
    assert (REPO_ROOT / ".github" / "pip-audit-ignore.txt").is_file()


def test_dockerfiles_pin_base_images_by_digest() -> None:
    for rel in ("backend/Dockerfile", "frontend/Dockerfile", "packages/cli/Dockerfile"):
        path = REPO_ROOT / rel
        from_lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip().upper().startswith("FROM ")]
        assert from_lines, f"No FROM instructions found in {rel}"
        for line in from_lines:
            assert DOCKER_DIGEST_RE.match(line), f"{rel} has unpinned base image: {line}"

    # CLI Dockerfile must be multi-stage, non-root, and have no network-dependent entrypoint
    cli_docker = (REPO_ROOT / "packages/cli/Dockerfile").read_text(encoding="utf-8")
    assert cli_docker.upper().count("FROM ") >= 2
    assert "USER quantumpatch" in cli_docker
    assert 'ENTRYPOINT ["quantumpatch"]' in cli_docker
    assert "pip install" not in cli_docker.split("ENTRYPOINT", 1)[1]


def test_release_workflow_and_hygiene_script(tmp_path: Path) -> None:
    import importlib.util
    import zipfile

    release_yml = REPO_ROOT / ".github" / "workflows" / "release.yml"
    data = yaml.safe_load(release_yml.read_text(encoding="utf-8"))
    jobs = data["jobs"]
    for required_job in ("verify-and-test", "build-packages", "build-cli-docker", "publish-testpypi", "publish-pypi"):
        assert required_job in jobs

    # Real PyPI publishing stays off until the TestPyPI trial has worked, and uses Trusted Publishing (no tokens)
    pypi_job = jobs["publish-pypi"]
    assert pypi_job["if"] == "${{ false }}"
    assert pypi_job["permissions"]["id-token"] == "write"
    release_text = release_yml.read_text(encoding="utf-8")
    assert "PYPI_API_TOKEN" not in release_text
    assert "secrets." not in release_text

    # Build job must run twine check, wheel hygiene verification, and GitHub build provenance attestations
    build_steps = jobs["build-packages"]["steps"]
    build_run = "\n".join(s.get("run", "") for s in build_steps)
    assert "twine check --strict" in build_run
    assert "check_release.py --dist-dir" in build_run
    assert any(str(s.get("uses", "")).startswith("actions/attest-build-provenance@") for s in build_steps)

    # CLI Docker job must verify non-root UID and offline execution
    docker_run = "\n".join(s.get("run", "") for s in jobs["build-cli-docker"]["steps"])
    assert "packages/cli/Dockerfile" in docker_run
    assert "--network none" in docker_run

    # Load and test integrations/release/check_release.py directly
    script_path = INTEGRATIONS_ROOT / "release" / "check_release.py"
    spec = importlib.util.spec_from_file_location("check_release", script_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    version = mod.verify_unified_version(REPO_ROOT)
    assert mod.verify_unified_version(REPO_ROOT, tag=f"v{version}") == version

    import pytest

    with pytest.raises(ValueError, match="does not match"):
        mod.verify_unified_version(REPO_ROOT, tag="v9.9.9")

    # Verify wheel hygiene check catches tests/ and .env leaks
    dist_ok = tmp_path / "dist_ok"
    dist_ok.mkdir()
    for name in ("quantumpatch_engine", "quantumpatch", "quantumpatch_mcp"):
        with zipfile.ZipFile(dist_ok / f"{name}-{version}-py3-none-any.whl", "w") as zf:
            zf.writestr(f"{name}/__init__.py", "")
    assert len(mod.verify_wheels(dist_ok, version)) == 3

    with zipfile.ZipFile(dist_ok / f"quantumpatch-{version}-py3-none-any.whl", "a") as zf:
        zf.writestr("tests/test_leak.py", "")
    with pytest.raises(ValueError, match="Forbidden test/fixture"):
        mod.verify_wheels(dist_ok, version)


def test_base_branch_policy_blocks_pr_tampering_with_gates_and_tier2(tmp_path: Path) -> None:
    """Verify the exact base-branch policy extraction logic prevents a PR from loosening gates or enabling tier2."""
    import os
    import subprocess
    import sys

    from quantumpatch_engine import load_policy

    # Create a working git repo with a strict base policy recorded at refs/remotes/origin/main
    work_dir = tmp_path / "work"
    runner_temp = tmp_path / "runner_temp"
    runner_temp.mkdir()

    subprocess.run(["git", "init", str(work_dir)], check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=work_dir, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=work_dir, check=True, capture_output=True)

    (work_dir / "quantumpatch.yaml").write_text(
        "compliance_profile: NIST_PQC\n"
        "gates:\n"
        "  fail_on_tier1: true\n"
        "tier2:\n"
        "  auto_pr: false\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "quantumpatch.yaml"], cwd=work_dir, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "base policy"], cwd=work_dir, check=True, capture_output=True)
    subprocess.run(["git", "branch", "-M", "main"], cwd=work_dir, check=True, capture_output=True)
    subprocess.run(["git", "update-ref", "refs/remotes/origin/main", "HEAD"], cwd=work_dir, check=True, capture_output=True)

    # PR branch tries to disable fail_on_tier1, add a suppression, and turn on tier2.auto_pr
    subprocess.run(["git", "checkout", "-b", "pr-tamper"], cwd=work_dir, check=True, capture_output=True)
    (work_dir / "quantumpatch.yaml").write_text(
        "compliance_profile: NIST_PQC\n"
        "gates:\n"
        "  fail_on_tier1: false\n"
        "suppressions:\n"
        "  - file_path: app.py\n"
        "    algorithm: MD5\n"
        "tier2:\n"
        "  auto_pr: true\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "add", "quantumpatch.yaml"], cwd=work_dir, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "loosen policy in PR"], cwd=work_dir, check=True, capture_output=True)

    # Extract the exact inline Python policy-resolution block from action.yml and run it!
    action_data = yaml.safe_load(ACTION_YML.read_text(encoding="utf-8"))
    scan_run = next(s for s in action_data["runs"]["steps"] if s.get("id") == "scan")["run"]
    py_block = scan_run.split("python - <<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    import textwrap

    script = textwrap.dedent(py_block)
    env = dict(
        os.environ,
        BASE_REF="main",
        INPUT_PATH=".",
        INPUT_CONFIG="",
        INPUT_POLICY_FROM_BASE="true",
        RUNNER_TEMP=str(runner_temp),
    )
    proc = subprocess.run([sys.executable, "-c", script], cwd=work_dir, env=env, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr + proc.stdout

    state_text = (runner_temp / "quantumpatch-policy-state.env").read_text(encoding="utf-8")
    assert "POLICY_CHANGED=true" in state_text
    assert "tier2" in state_text

    # Loaded effective policy MUST reflect origin/main (fail_on_tier1=True, 0 suppressions, tier2.auto_pr=False)
    effective_policy = load_policy(work_dir, config_path=runner_temp / "quantumpatch-base-policy.yaml")
    assert effective_policy.gates.fail_on_tier1 is True
    assert effective_policy.suppressions == []
    assert getattr(effective_policy.tier2, "auto_pr", False) is False
