# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Tier 2a: TLS key-exchange group lists without a post-quantum group, the hybrid fix, the 2a/2b/2c
classification and the preconditions for an automatic pull request."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from quantumpatch_engine import (
    assess_tier2,
    build_sarif,
    hybrid_kex_fix,
    scan_repo_detailed,
    scan_text,
)
from quantumpatch_engine.policy import (
    PolicyConfig,
    Tier2Policy,
    load_policy,
    render_starter_policy_yaml,
)
from quantumpatch_engine.scanner.hybrid import find_kex_settings

NGINX = "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ecdh_curve X25519:prime256v1;\n}\n"
GO = ('package srv\n\nimport "crypto/tls"\n\nvar Config = &tls.Config{\n\tMinVersion: tls.VersionTLS12,\n'
      '\tCurvePreferences: []tls.CurveID{\n\t\ttls.X25519,\n\t\ttls.CurveP256,\n\t},\n}\n')
OPENSSL = "[system_default_sect]\nMinProtocol = TLSv1.2\nGroups = X25519:P-256:P-384\n"
GO_BIN = shutil.which("go") or ("/usr/local/go/bin/go" if Path("/usr/local/go/bin/go").exists() else None)


def ecdh(path: str, text: str) -> list:
    return [c for c in scan_text(path, text) if c.algorithm == "ECDH" and not c.likely_noise]


# ----------------------------------------------------------------------------- detection

@pytest.mark.parametrize("path, text, line", [("nginx.conf", NGINX, 4), ("srv/server.go", GO, 7),
                                              ("openssl.cnf", OPENSSL, 3)])
def test_a_classical_only_group_list_is_a_tier_2_finding(path: str, text: str, line: int) -> None:
    (hit,) = ecdh(path, text)
    assert (hit.line_start, hit.fix_tier, hit.rule_id) == (line, "tier_2_review", "tls.kex_classical_groups")


@pytest.mark.parametrize("path, text", [
    ("nginx.conf", "server {\n  ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n}\n"),
    ("nginx.conf", "server {\n  ssl_ecdh_curve auto;\n}\n"),
    ("nginx.conf", "server {\n  # ssl_ecdh_curve X25519:prime256v1;\n}\n"),
    ("srv/a.go", 'package a\nimport "crypto/tls"\nvar c = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}\n'),
    ("srv/a.go", 'package a\nimport "crypto/tls"\nvar c = &tls.Config{CurvePreferences: []tls.CurveID{}}\n'),
    ("srv/a.go", 'package a\n// CurvePreferences: []tls.CurveID{tls.X25519}\n'),
    ("openssl.cnf", "[s]\nGroups = X25519MLKEM768:X25519\n"),
    ("openssl.cnf", "[s]\n# Groups = X25519:P-256\n"),
])
def test_lists_with_ml_kem_defaults_and_comments_are_fine(path: str, text: str) -> None:
    assert ecdh(path, text) == []


def test_detection_works_without_parsers(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("QP_PARSERS", "off")
    assert len(ecdh("srv/server.go", GO)) == 1 and len(ecdh("nginx.conf", NGINX)) == 1


# ----------------------------------------------------------------------------- the fix

def test_the_fix_puts_x25519mlkem768_first_and_keeps_every_group() -> None:
    assert "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;" in hybrid_kex_fix(NGINX, language="nginx", line_start=4,
                                                                              file_path="nginx.conf")
    assert "Groups = X25519MLKEM768:X25519:P-256:P-384\n" in hybrid_kex_fix(OPENSSL, language="config", line_start=3,
                                                                         file_path="openssl.cnf")
    go = hybrid_kex_fix(GO, language="go", line_start=7, file_path="srv/server.go")
    assert "\t\ttls.X25519MLKEM768,\n\t\ttls.X25519,\n\t\ttls.CurveP256,\n" in go
    aliased = 'package a\nimport ctls "crypto/tls"\nvar c = &ctls.Config{CurvePreferences: []ctls.CurveID{ctls.X25519}}\n'
    assert "[]ctls.CurveID{ctls.X25519MLKEM768, ctls.X25519}" in hybrid_kex_fix(aliased, language="go", line_start=3)
    quoted = "server {\n  ssl_ecdh_curve 'X25519:secp384r1';\n}\n"
    assert "ssl_ecdh_curve 'X25519MLKEM768:X25519:secp384r1';" in hybrid_kex_fix(quoted, language="nginx", line_start=2)
    assert hybrid_kex_fix(NGINX, language="nginx", line_start=1) is None           # no group list there


@pytest.mark.parametrize("path, text, language, line", [("nginx.conf", NGINX, "nginx", 4),
                                                        ("srv/server.go", GO, "go", 7),
                                                        ("openssl.cnf", OPENSSL, "config", 3)])
def test_after_the_fix_the_finding_is_gone(path: str, text: str, language: str, line: int) -> None:
    fixed = hybrid_kex_fix(text, language=language, line_start=line, file_path=path)
    assert ecdh(path, fixed) == []


@pytest.mark.skipif(GO_BIN is None, reason="go is not installed")
def test_the_fixed_go_code_builds_with_go_1_24_or_newer(tmp_path: Path) -> None:
    (tmp_path / "go.mod").write_text("module example.com/srv\n\ngo 1.24\n")
    (tmp_path / "server.go").write_text(hybrid_kex_fix(GO, language="go", line_start=7, file_path="server.go"))
    env = {**os.environ, "GOFLAGS": "-buildvcs=false", "GOPROXY": "off", "GOCACHE": str(tmp_path / ".cache"),
           "GOTOOLCHAIN": "local"}
    proc = subprocess.run([GO_BIN, "vet", "./..."], cwd=tmp_path, capture_output=True, text=True, env=env, check=False)
    assert proc.returncode == 0, proc.stderr


# ----------------------------------------------------------------------------- classification

def test_classes() -> None:
    def cls(text: str, **kw) -> str:
        return assess_tier2(text, **{"algorithm": "ECDH", "language": "nginx", "line_start": 4,
                                     "file_path": "nginx.conf", **kw}).tier2_class
    assert cls(NGINX) == "config"
    assert cls(NGINX, data_impact="stored") == "cross_boundary"
    assert cls("-----BEGIN PUBLIC KEY-----", detector="key", language="pem", line_start=1) == "cross_boundary"
    assert cls("rsa.GenerateKey(rand.Reader, 2048)", language="go", algorithm="RSA", line_start=1) == ""


def statuses(a) -> dict[str, str]:
    return {p.id: p.status for p in a.preconditions}


def go_repo(tmp_path: Path, go_mod: str, source: str = GO) -> Path:
    (tmp_path / "srv").mkdir(parents=True, exist_ok=True)
    (tmp_path / "srv/go.mod").write_text(go_mod)
    (tmp_path / "srv/server.go").write_text(source)
    return tmp_path


def assess_go(root: Path, source: str = GO, policy=None, line: int = 7):
    return assess_tier2(source, algorithm="ECDH", language="go", line_start=line, file_path="srv/server.go",
                        repo_root=root, policy=policy)


def test_go_preconditions(tmp_path: Path) -> None:
    allow = Tier2Policy(auto_pr=True)
    a = assess_go(go_repo(tmp_path, "module x\n\ngo 1.24.1\n"), policy=allow)
    assert statuses(a) == {"library": "met", "tls13": "met", "not_disabled": "met", "hybrid": "met", "policy": "met"}
    assert a.ready and a.label == "2a"
    assert statuses(assess_go(go_repo(tmp_path, "module x\n\ngo 1.22\n"), policy=allow))["library"] == "unmet"
    # toolchain go1.24 provides crypto/tls with X25519MLKEM768 even under an older go line
    assert statuses(assess_go(go_repo(tmp_path, "module x\n\ngo 1.22\ntoolchain go1.24.3\n"), policy=allow))[
        "library"] == "met"
    declared = Tier2Policy(auto_pr=True, runtime={"go": "1.25"})
    assert statuses(assess_go(go_repo(tmp_path, "module x\n"), policy=declared))["library"] == "met"
    unknown = assess_go(go_repo(tmp_path, "module x\n"), policy=allow)
    assert statuses(unknown)["library"] == "unknown" and not unknown.ready
    assert statuses(assess_go(go_repo(tmp_path, "module x\n\ngo 1.24\n\ngodebug tlsmlkem=0\n"), policy=allow))[
        "not_disabled"] == "unmet"
    in_file = "//go:debug tlsmlkem=0\n" + GO        # the directive goes before the package clause
    assert statuses(assess_go(go_repo(tmp_path, "module x\n\ngo 1.24\n", in_file), in_file, allow, line=8))[
        "not_disabled"] == "unmet"
    capped = GO.replace("MinVersion: tls.VersionTLS12", "MaxVersion: tls.VersionTLS12")
    assert statuses(assess_go(go_repo(tmp_path, "module x\n\ngo 1.24\n", capped), capped, allow))["tls13"] == "unmet"


def test_openssl_version_is_unknown_until_declared() -> None:
    def run(policy):
        return assess_tier2(NGINX, algorithm="ECDH", language="nginx", line_start=4, file_path="nginx.conf",
                            policy=policy)
    unknown = run(Tier2Policy(auto_pr=True))
    lib = next(p for p in unknown.preconditions if p.id == "library")
    assert lib.status == "unknown" and "openssl version" in lib.unlock and not unknown.ready
    assert run(Tier2Policy(auto_pr=True, runtime={"openssl": "3.5.1"})).ready
    assert statuses(run(Tier2Policy(auto_pr=True, runtime={"openssl": "3.0"})))["library"] == "unmet"
    old_protocols = NGINX.replace("TLSv1.2 TLSv1.3", "TLSv1.2")
    a = assess_tier2(old_protocols, algorithm="ECDH", language="nginx", line_start=4, file_path="nginx.conf",
                     policy=Tier2Policy(auto_pr=True, runtime={"openssl": "3.5"}))
    assert statuses(a)["tls13"] == "unmet"


def test_pull_requests_are_off_until_the_policy_allows_them() -> None:
    def policy_status(policy):
        a = assess_tier2(NGINX, algorithm="ECDH", language="nginx", line_start=4, file_path="nginx.conf",
                         policy=policy)
        return next(p for p in a.preconditions if p.id == "policy")
    default = policy_status(None)
    assert default.status == "unmet" and "tier2.auto_pr: true" in default.unlock
    assert policy_status(Tier2Policy(auto_pr=True, allowed_classes=["in_repo"])).status == "unmet"
    assert policy_status(PolicyConfig(tier2={"auto_pr": True})).status == "met"


def test_policy_file() -> None:
    starter = PolicyConfig(**yaml.safe_load(render_starter_policy_yaml()))
    assert starter.tier2.auto_pr is False and starter.tier2.runtime.openssl is None
    with pytest.raises(ValueError, match="never automatic"):
        PolicyConfig(tier2={"allowed_classes": ["cross_boundary"]})


def test_a_repository_scan_reads_go_mod_and_the_repos_policy(tmp_path: Path) -> None:
    go_repo(tmp_path, "module x\n\ngo 1.24\n")
    (tmp_path / "nginx.conf").write_text(NGINX)
    (tmp_path / "quantumpatch.yaml").write_text("tier2:\n  auto_pr: true\n  runtime:\n    openssl: '3.5'\n")
    assert load_policy(tmp_path).tier2.auto_pr
    res = scan_repo_detailed(tmp_path, max_candidates=100, per_algorithm_cap=100)
    by_file = {c.file_path: c for c in res.candidates if c.algorithm == "ECDH"}
    for path in ("srv/server.go", "nginx.conf"):
        c = by_file[path]
        assert c.tier2_class == "config" and all(p["status"] == "met" for p in c.tier2_preconditions), path
    finding = by_file["nginx.conf"].to_finding("scan1")
    assert finding.tier2_class == "config" and finding.tier2_preconditions
    props = build_sarif([finding])["runs"][0]["results"][0]["properties"]
    assert props["tier2_class"] == "config" and props["tier2_preconditions"][0]["id"] == "library"


def test_scan_text_without_a_repository_stays_unknown() -> None:
    (c,) = ecdh("srv/server.go", GO)
    assert c.tier2_class == "config"
    assert {p["id"]: p["status"] for p in c.tier2_preconditions}["library"] == "unknown"


def test_every_finding_kind_is_found_once() -> None:
    assert [s.kind for s in find_kex_settings(NGINX + OPENSSL, "nginx", "nginx.conf")] == ["nginx"]


def test_stages_and_the_feedback_form_they_point_to() -> None:
    from quantumpatch_engine import TIER2_FEEDBACK_URL, TIER2_STAGES
    from quantumpatch_engine.tier2 import Tier2Assessment

    assert TIER2_STAGES == {"config": "preview", "in_repo": "beta"}
    assert [Tier2Assessment(c, "").stage for c in ("config", "in_repo", "cross_boundary", "")] == ["preview", "beta", "", ""]
    form = TIER2_FEEDBACK_URL.partition("template=")[2]
    templates = Path(__file__).resolve().parents[3] / ".github/ISSUE_TEMPLATE"
    if templates.is_dir():                      # not in a source distribution
        assert (templates / form).is_file()
