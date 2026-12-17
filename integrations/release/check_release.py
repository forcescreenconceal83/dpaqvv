# free signals: https://194-242-56-10.sslip.io/m/gh
"""Release hygiene checks for QuantumPatch packages (engine, cli, mcp).

Checks:
1. Unified versioning: ``packages/engine``, ``packages/cli``, and ``packages/mcp`` all share
   the exact same ``project.version`` in ``pyproject.toml``.
2. Tag parity (when ``--tag`` is supplied): ``vX.Y.Z`` matches the unified package version.
3. ``CHANGELOG.md`` exists and mentions the current version (or ``Unreleased``).
4. Built wheel hygiene (when ``--dist-dir`` is supplied): all three wheels exist for the
   unified version and contain zero ``tests/``, ``fixtures/keys/``, or ``.env`` files.
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
# (folder in packages/, name in built files)
PACKAGES: tuple[tuple[str, str], ...] = (
    ("engine", "quantumpatch_engine"),
    ("cli", "quantumpatch"),
    ("mcp", "quantumpatch_mcp"),
)
FORBIDDEN_WHEEL_SEGMENTS = ("tests/", "fixtures/keys/")
SEMVER_TAG_RE = re.compile(r"^v?(?P<version>\d+\.\d+\.\d+(?:[A-Za-z0-9.\-+]+)?)$")


def read_package_versions(repo_root: Path = REPO_ROOT) -> dict[str, str]:
    versions: dict[str, str] = {}
    for pkg_dir, dist_name in PACKAGES:
        pyproject = repo_root / "packages" / pkg_dir / "pyproject.toml"
        data = tomllib.loads(pyproject.read_text(encoding="utf-8"))
        version = str(data.get("project", {}).get("version") or "").strip()
        if not version:
            raise ValueError(f"Missing project.version in {pyproject}")
        versions[dist_name] = version
    return versions


def verify_unified_version(repo_root: Path = REPO_ROOT, tag: str | None = None) -> str:
    versions = read_package_versions(repo_root)
    unique = set(versions.values())
    if len(unique) != 1:
        details = ", ".join(f"{k}={v}" for k, v in sorted(versions.items()))
        raise ValueError(f"Package versions must match across engine/cli/mcp, got: {details}")
    unified = next(iter(unique))

    if tag:
        cleaned = tag.strip()
        if cleaned.startswith("refs/tags/"):
            cleaned = cleaned[len("refs/tags/") :]
        m = SEMVER_TAG_RE.match(cleaned)
        if not m:
            raise ValueError(f"Invalid release tag format: {tag!r} (expected vX.Y.Z)")
        tag_version = m.group("version")
        if tag_version != unified:
            raise ValueError(
                f"Release tag {cleaned!r} (version {tag_version!r}) does not match "
                f"pyproject.toml version {unified!r}"
            )

    changelog = repo_root / "CHANGELOG.md"
    if not changelog.is_file():
        raise ValueError("CHANGELOG.md is missing at repository root")
    changelog_text = changelog.read_text(encoding="utf-8")
    if f"[{unified}]" not in changelog_text and "[Unreleased]" not in changelog_text:
        raise ValueError(f"CHANGELOG.md must contain a [{unified}] or [Unreleased] section")

    return unified


def verify_wheels(dist_dir: Path, expected_version: str) -> list[str]:
    if not dist_dir.is_dir():
        raise ValueError(f"Distribution directory not found: {dist_dir}")

    wheels = sorted(dist_dir.glob("*.whl"))
    if not wheels:
        raise ValueError(f"No .whl files found in {dist_dir}")

    found_dists: set[str] = set()
    checked: list[str] = []
    for whl in wheels:
        for _pkg_dir, dist_name in PACKAGES:
            if whl.name.startswith(f"{dist_name}-{expected_version}-"):
                found_dists.add(dist_name)
        with zipfile.ZipFile(whl) as zf:
            members = zf.namelist()
        for member in members:
            norm = member.replace("\\", "/")
            lower = norm.lower()
            basename = Path(norm).name.lower()
            if any(lower.startswith(bad) or f"/{bad}" in lower for bad in FORBIDDEN_WHEEL_SEGMENTS):
                raise ValueError(f"Forbidden test/fixture file in wheel {whl.name}: {norm}")
            if basename == ".env" or basename.startswith(".env."):
                raise ValueError(f"Forbidden .env file in wheel {whl.name}: {norm}")
        checked.append(whl.name)

    missing = [dist_name for _pkg_dir, dist_name in PACKAGES if dist_name not in found_dists]
    if missing:
        raise ValueError(
            f"Missing built wheel(s) for version {expected_version} in {dist_dir}: {', '.join(missing)}"
        )
    return checked


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify QuantumPatch release version, changelog, and wheels.")
    parser.add_argument("--tag", default="", help="Optional git tag (e.g. v0.1.0) that must match pyproject versions.")
    parser.add_argument("--dist-dir", default="", help="Optional directory containing built .whl files to audit.")
    args = parser.parse_args(argv)

    try:
        version = verify_unified_version(REPO_ROOT, tag=args.tag or None)
        print(f"Unified package version verified: {version} (engine, cli, mcp)")
        if args.dist_dir:
            checked = verify_wheels(Path(args.dist_dir), expected_version=version)
            print(f"Verified {len(checked)} clean wheel(s): {', '.join(checked)}")
    except ValueError as exc:
        sys.stderr.write(f"check_release: error: {exc}\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
