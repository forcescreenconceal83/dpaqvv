"""CBOM and SARIF files are passed on to others: they must say truthfully who made them and what they describe."""

from __future__ import annotations

from importlib import metadata

from quantumpatch_engine import Finding, Severity, about, build_sarif, generate_cbom

FINDING = Finding(id="f", scan_id="s", file_path="a.py", line_start=1, line_end=1, language="python", algorithm="MD5",
                  severity=Severity.HIGH, recommended_target="SHA-256")


def test_sarif_links_to_this_project_whatever_was_scanned() -> None:
    for repo in ("", "https://github.com/acme/shop"):
        driver = build_sarif([FINDING], repo_url=repo)["runs"][0]["tool"]["driver"]
        assert driver["informationUri"] == "https://github.com/Abbas-coding/quantumpatch"
        assert driver["semanticVersion"] == about.engine_version()


def test_cbom_names_the_real_version_and_no_invented_address() -> None:
    local = generate_cbom("s", "shop", [FINDING])["metadata"]
    assert local["component"]["name"] == "shop" and "externalReferences" not in local["component"]
    assert local["tools"]["components"][0]["version"] == about.engine_version()
    hosted = generate_cbom("s", "https://github.com/acme/shop", [FINDING])["metadata"]["component"]
    assert hosted["name"] == "acme/shop"
    assert hosted["externalReferences"] == [{"type": "vcs", "url": "https://github.com/acme/shop"}]


def test_version_comes_from_the_installed_package(monkeypatch) -> None:
    monkeypatch.setattr(metadata, "version", lambda name: {"quantumpatch-engine": "7.8.9"}[name])
    assert about.engine_version() == "7.8.9"

    def missing(name: str) -> str:
        raise metadata.PackageNotFoundError(name)

    monkeypatch.setattr(metadata, "version", missing)
    assert about.engine_version() == "0.0.0"
