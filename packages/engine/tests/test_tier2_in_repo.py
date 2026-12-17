# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Tier 2b: signature protocols signed and verified inside one repository (Go), and what keeps them out of 2b."""

from __future__ import annotations

from pathlib import Path

import pytest

from quantumpatch_engine import analyze_protocols, assess_tier2, scan_repo_detailed
from quantumpatch_engine.policy import load_policy
from quantumpatch_engine.scanner.parsers import available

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
READY = "tier2:\n  auto_pr: true\n  allowed_classes: [config, in_repo]\n"


def repo(tmp_path: Path, files: dict[str, str], go: str = "1.27") -> Path:
    root = tmp_path / "r"
    for rel, text in {"go.mod": f"module example.com/app\n\ngo {go}\n", **files}.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    return root


def soft_serve_like(tmp_path: Path, **extra: str) -> Path:
    return repo(tmp_path, {"pkg/jwk/jwk.go": JWK, "pkg/cmd/jwt.go": SIGN, "pkg/web/auth.go": VERIFY,
                           "pkg/web/auth_test.go": VERIFY_TEST, **extra})


def assess(root: Path, rel: str, line: int, algorithm: str = "Ed25519"):
    return assess_tier2((root / rel).read_text(), algorithm=algorithm, language="go", line_start=line, file_path=rel,
                        repo_root=root, policy=load_policy(root), protocols=analyze_protocols(root))


def statuses(a) -> dict[str, str]:
    return {p.id: p.status for p in a.preconditions}


def test_alias_signer_and_asserting_verifier_make_one_in_repo_protocol(tmp_path: Path) -> None:
    pm = analyze_protocols(soft_serve_like(tmp_path))
    p = pm.protocols["jwt:EdDSA"]
    assert [(s.file, s.line) for s in p.signs] == [("pkg/cmd/jwt.go", 12)]
    assert [(s.file, s.line) for s in p.verifies] == [("pkg/web/auth.go", 10)]
    assert [(s.file, s.line) for s in p.methods] == [("pkg/jwk/jwk.go", 5)]
    assert p.in_repo and p.short_lived and not pm.published and pm.untested(p) == []


def test_ready_needs_go_1_27_and_the_policy(tmp_path: Path) -> None:
    root = soft_serve_like(tmp_path, **{"quantumpatch.yaml": READY})
    a = assess(root, "pkg/jwk/jwk.go", 5)
    assert a.tier2_class == "in_repo" and a.protocol == "jwt:EdDSA" and a.ready, statuses(a)
    old = soft_serve_like(tmp_path / "old", **{"quantumpatch.yaml": READY})
    (old / "go.mod").write_text("module example.com/app\n\ngo 1.26.6\n")
    b = assess(old, "pkg/web/auth.go", 11)
    assert statuses(b)["library"] == "unmet" and "1.27" in b.blockers[0].unlock and not b.ready
    default = assess(soft_serve_like(tmp_path / "default"), "pkg/jwk/jwk.go", 5)
    assert statuses(default)["policy"] == "unmet"     # off by default
    config_only = soft_serve_like(tmp_path / "cfg", **{"quantumpatch.yaml": "tier2:\n  auto_pr: true\n"
                                                                            "  allowed_classes: [config]\n"})
    assert statuses(assess(config_only, "pkg/jwk/jwk.go", 5))["policy"] == "unmet"   # in_repo not allowed


def test_published_keys_make_it_cross_boundary(tmp_path: Path) -> None:
    for i, route in enumerate(['\tmux.HandleFunc("/.well-known/jwks.json", serveKeys)\n',
                               '\trg.GET("publickey", TokenServiceGetPublicKey)\n',
                               '\tcfg := map[string]string{"jwks_uri": url}\n']):
        root = soft_serve_like(tmp_path / str(i), **{"pkg/web/routes.go": f"package web\n\nfunc routes() {{\n{route}}}\n"})
        a = assess(root, "pkg/jwk/jwk.go", 5)
        assert a.tier2_class == "cross_boundary" and "publishes verification keys" in a.reason, route


def test_a_public_key_field_is_not_publishing(tmp_path: Path) -> None:
    root = soft_serve_like(tmp_path, **{"pkg/web/form.go": 'package web\n\ntype K struct {\n\tPub string `json:"public_key"`'
                                                         '\n}\n\nfunc f(c C) string { return c.Get("public_key").String() }\n'})
    assert analyze_protocols(root).published == []
    assert assess(root, "pkg/jwk/jwk.go", 5).tier2_class == "in_repo"


def test_a_key_set_verifier_is_not_our_other_end(tmp_path: Path) -> None:
    apple = ('package auth\n\nimport "github.com/lestrrat-go/jwx/v2/jwt"\n\nfunc Apple(b []byte, set any) {\n'
             '\tjwt.Parse(b, jwt.WithKeySet(set))\n}\n')
    root = repo(tmp_path, {"pkg/jwk/jwk.go": JWK, "pkg/cmd/jwt.go": SIGN, "pkg/auth/apple.go": apple})
    p = analyze_protocols(root).protocols["jwt:EdDSA"]
    assert p.verifies and not p.in_repo
    assert assess(root, "pkg/jwk/jwk.go", 5).tier2_class == ""


def test_raw_signatures_without_an_expiry_are_not_ready(tmp_path: Path) -> None:
    v = ('package verification\n\nimport "crypto/ed25519"\n\nfunc Sign(k ed25519.PrivateKey, m []byte) []byte {\n'
         '\treturn ed25519.Sign(k, m)\n}\n\nfunc Verify(p ed25519.PublicKey, m, s []byte) bool {\n'
         '\treturn ed25519.Verify(p, m, s)\n}\n')
    root = repo(tmp_path, {"internal/verification/ed25519.go": v, "quantumpatch.yaml": READY})
    a = assess(root, "internal/verification/ed25519.go", 6)
    assert a.tier2_class == "in_repo" and a.protocol == "raw:EdDSA"
    s = statuses(a)
    assert s["short_lived"] == "unknown" and s["tests"] == "unmet" and not a.ready
    relaxed = repo(tmp_path / "relaxed", {"internal/verification/ed25519.go": v,
                                          "quantumpatch.yaml": READY + "  require_tests: false\n"})
    assert "tests" not in statuses(assess(relaxed, "internal/verification/ed25519.go", 6))


def test_certificates_are_cross_boundary(tmp_path: Path) -> None:
    c = ('package cert\n\nimport (\n\t"crypto/ed25519"\n\t"crypto/x509"\n)\n\nfunc Sign(k ed25519.PrivateKey, m []byte)'
         ' []byte {\n\t_ = x509.Certificate{}\n\treturn ed25519.Sign(k, m)\n}\n\nfunc Check(p ed25519.PublicKey, m, s []byte) '
         'bool {\n\treturn ed25519.Verify(p, m, s)\n}\n')
    a = assess(repo(tmp_path, {"cert/cert.go": c}), "cert/cert.go", 10)
    assert a.tier2_class == "cross_boundary" and "certificates" in a.reason
    b = assess(repo(tmp_path / "other", {"internal/sig/sig.go": c}), "internal/sig/sig.go", 10)   # x509 code
    assert b.tier2_class == "cross_boundary" and "certificates" in b.reason
    plain = repo(tmp_path / "plain", {"internal/sig/sig.go": c.replace("\t\"crypto/x509\"\n", "")
                                      .replace("\t_ = x509.Certificate{}\n", "")})
    assert assess(plain, "internal/sig/sig.go", 9).tier2_class == "in_repo"


def test_comments_and_tests_are_not_ends(tmp_path: Path) -> None:
    commented = SIGN.replace("\ttoken := jwt.NewWithClaims", "\t// token := jwt.NewWithClaims")
    root = repo(tmp_path, {"pkg/jwk/jwk.go": JWK, "pkg/cmd/jwt.go": commented, "pkg/web/auth.go": VERIFY,
                           "pkg/web/mint_test.go": SIGN.replace("package cmd", "package web")})
    p = analyze_protocols(root).protocols["jwt:EdDSA"]
    assert p.signs == [] and not p.in_repo
    assert analyze_protocols(root).tested_dirs == {"pkg/web"}


def test_valid_methods_and_jwx(tmp_path: Path) -> None:
    vm = VERIFY.replace('\t\tif _, ok := t.Method.(*jwt.SigningMethodEd25519); !ok {\n'
                        '\t\t\treturn nil, errors.New("invalid signing method")\n\t\t}\n', "") \
        .replace("\t})\n}", '\t}, jwt.WithValidMethods([]string{"EdDSA"}))\n}')
    assert analyze_protocols(soft_serve_like(tmp_path, **{"pkg/web/auth.go": vm})).protocols["jwt:EdDSA"].in_repo
    jwx = ('package tok\n\nimport (\n\t"github.com/lestrrat-go/jwx/v2/jwa"\n\t"github.com/lestrrat-go/jwx/v2/jwt"\n)\n\n'
           'func Sign(t jwt.Token, k any) ([]byte, error) {\n\tt.Set(jwt.ExpirationKey, 1)\n'
           '\treturn jwt.Sign(t, jwt.WithKey(jwa.RS256, k))\n}\n\nfunc Check(b []byte, k any) (jwt.Token, error) {\n'
           '\treturn jwt.Parse(b, jwt.WithKey(jwa.RS256, k))\n}\n')
    p = analyze_protocols(repo(tmp_path / "jwx", {"tok/tok.go": jwx})).protocols["jwt:RSA"]
    assert p.in_repo and p.short_lived


# Without Tree-sitter the regex rules don't see golang-jwt signing methods at all (a known regex-only gap), so there
# is no finding to classify; the protocol analysis above works either way.
@pytest.mark.skipif(not available("go"), reason="Go findings for golang-jwt need the parsers extra")
def test_repo_scan_classifies_and_a_single_file_cannot(tmp_path: Path) -> None:
    root = soft_serve_like(tmp_path, **{"quantumpatch.yaml": READY})
    found = {(c.file_path, c.line_start): c for c in scan_repo_detailed(root, max_candidates=50).candidates}
    jwk = found[("pkg/jwk/jwk.go", 5)]
    assert jwk.tier2_class == "in_repo" and all(p["status"] == "met" for p in jwk.tier2_preconditions)
    alone = assess_tier2(JWK, algorithm="Ed25519", language="go", line_start=5, file_path="pkg/jwk/jwk.go")
    assert alone.tier2_class == ""
