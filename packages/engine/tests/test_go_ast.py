# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""The Go syntax-tree analyzer (scanner/go_ast.py). Needs the parsers extra; skipped without it."""

from __future__ import annotations

import pytest

pytest.importorskip("tree_sitter_go")

from quantumpatch_engine.scanner import go_ast, parsers
from quantumpatch_engine.scanner.engine import scan_text


@pytest.fixture(autouse=True)
def _parsers_on(monkeypatch):
    monkeypatch.delenv("QP_PARSERS", raising=False)


def hits(src: str, path: str = "pkg/app.go"):
    """{(line, algorithm): candidate} for everything that isn't likely noise."""
    return {(c.line_start, c.algorithm): c for c in scan_text(path, src) if not c.likely_noise}


def found(src: str, path: str = "pkg/app.go") -> set[tuple[int, str]]:
    return set(hits(src, path))


def ast_found(src: str, path: str = "pkg/app.go") -> set[tuple[int, str]]:
    return {k for k, c in hits(src, path).items() if c.detector == "ast"}


def noise(src: str, path: str = "pkg/app.go") -> set[tuple[int, str, str]]:
    return {(c.line_start, c.algorithm, c.detector) for c in scan_text(path, src) if c.likely_noise}


# ----------------------------------------------------------------------- imports, aliases, versions

def test_imports_aliases_dot_imports_and_blank_imports():
    src = """package p
import (
    mymd5 "crypto/md5"
    . "crypto/sha1"
    _ "crypto/sha256"
    "crypto/hmac"
)
func run(data []byte) {
    _ = mymd5.Sum(data)
    _ = New()
    _ = hmac.New(New, data)
}
"""
    got = ast_found(src)
    assert {(9, "MD5"), (10, "SHA-1")} <= got


def test_versioned_imports_jwt_and_math_rand_v2():
    src = """package p
import (
    jwt "github.com/golang-jwt/jwt/v5"
    "math/rand/v2"
)
func generateToken() string {
    _ = jwt.SigningMethodRS256
    _ = jwt.GetSigningMethod(alg)
    sessionToken := rand.IntN(999999)
    _ = rand.IntN(10)
    _ = sessionToken
    return ""
}
const alg = "ES384"
"""
    got = ast_found(src)
    assert {(7, "JWT-RS256"), (8, "JWT-ES256"), (9, "Weak-PRNG")} <= got
    assert (10, "Weak-PRNG") not in got


def test_crypto_rand_is_never_flagged_and_local_shadow_is_ignored():
    src = """package p
import (
    "crypto/rand"
    "crypto/md5"
)
func gen(md5 string) []byte {
    token := make([]byte, 32)
    tokenLen, _ := rand.Read(token)
    _ = tokenLen
    _ = len(md5)
    return token
}
"""
    assert found(src) == set()


def test_tracked_math_rand_instance():
    src = """package p
import "math/rand"
func gen() int {
    r := rand.New(rand.NewSource(42))
    otp := r.Intn(100000)
    count := r.Intn(5)
    _ = count
    return otp
}
"""
    got = ast_found(src)
    assert (5, "Weak-PRNG") in got
    assert (6, "Weak-PRNG") not in got


# ----------------------------------------------------------------------- hashes, hmac, kdf

def test_hashes_hmac_sha1_and_fast_hash_over_password():
    src = """package p
import (
    "crypto/hmac"
    "crypto/md5"
    "crypto/sha1"
    "crypto/sha256"
    "golang.org/x/crypto/md4"
)
func f(password, passwordResetToken, key, data []byte) {
    _ = md5.New()
    _ = md4.New()
    _ = sha1.Sum(data)
    _ = sha256.Sum224(data)
    _ = hmac.New(sha1.New, key)
    _ = sha256.Sum256(password)
    _ = sha256.Sum256(passwordResetToken)
    h := sha256.New()
    h.Write(password)
}
func g(password []byte) {
    h := sha256.New()
    h.Write(password)
}
"""
    got = ast_found(src)
    assert {(10, "MD5"), (11, "MD5"), (12, "SHA-1"), (13, "SHA-224"),
            (15, "Weak-KDF"), (18, "Weak-KDF"), (22, "Weak-KDF")} <= got
    assert not {k for k in found(src) if k[0] == 14}  # hmac-sha1 is secure
    assert not {k for k in found(src) if k[0] == 16}  # reset token is fine


def test_pbkdf2_xcrypto_and_stdlib_go124():
    src = """package p
import (
    "crypto/pbkdf2"
    "crypto/sha1"
    "crypto/sha256"
    xpbkdf2 "golang.org/x/crypto/pbkdf2"
)
const lowIter = 4096
const highIter = 600_000
func f(pw, salt []byte) {
    _, _ = xpbkdf2.Key(pw, salt, lowIter, 32, sha1.New)
    _, _ = xpbkdf2.Key(pw, salt, highIter, 32, sha256.New)
    _, _ = pbkdf2.Key(sha1.New, string(pw), salt, lowIter, 32)
    _, _ = pbkdf2.Key(sha256.New, string(pw), salt, highIter, 32)
}
"""
    got = ast_found(src)
    assert {(11, "Weak-KDF"), (13, "Weak-KDF")} <= got
    assert not {k for k in found(src) if k[0] == 11 and k[1] == "SHA-1"}
    assert not {k for k in found(src) if k[0] == 12}
    assert not {k for k in found(src) if k[0] == 13 and k[1] == "SHA-1"}
    assert not {k for k in found(src) if k[0] == 14}


# ----------------------------------------------------------------------- ciphers, asymmetric, tls

def test_ciphers_and_tracked_aes128_key():
    src = """package p
import (
    "crypto/aes"
    "crypto/des"
    "crypto/rc4"
    "golang.org/x/crypto/blowfish"
)
func f() {
    key16 := make([]byte, 16)
    var keyArr [16]byte
    key32 := make([]byte, 32)
    _, _ = des.NewCipher(key16[:8])
    _, _ = des.NewTripleDESCipher(key32[:24])
    _, _ = rc4.NewCipher(key16)
    _, _ = blowfish.NewCipher(key16)
    _, _ = aes.NewCipher(key16)
    _, _ = aes.NewCipher(keyArr[:])
    _, _ = aes.NewCipher(key32)
}
"""
    got = ast_found(src)
    assert {(12, "DES"), (13, "3DES"), (14, "RC4"), (15, "Blowfish"), (16, "AES-128")} <= got
    assert not {k for k in found(src) if k[0] == 18}


def test_asymmetric_curves_x509_and_tls():
    src = """package p
import (
    "crypto/dsa"
    "crypto/ecdh"
    "crypto/ecdsa"
    "crypto/ed25519"
    "crypto/elliptic"
    "crypto/rsa"
    "crypto/tls"
    "crypto/x509"
    "golang.org/x/crypto/curve25519"
)
func f() {
    _, _ = rsa.GenerateKey(nil, 2048)
    _ = rsa.VerifyPKCS1v15(nil, 0, nil, nil)
    _, _ = ecdsa.GenerateKey(elliptic.P256(), nil)
    _ = ecdh.X25519()
    _, _ = curve25519.X25519(nil, nil)
    _, _, _ = ed25519.GenerateKey(nil)
    _ = dsa.Verify(nil, nil, nil, nil)
    _ = x509.SHA1WithRSA
    cfg := &tls.Config{
        MinVersion: tls.VersionSSL30,
        MaxVersion: tls.VersionTLS12,
        CipherSuites: []uint16{tls.TLS_RSA_WITH_RC4_128_SHA},
    }
    cfg2 := &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13}
    cfg2.MinVersion = tls.VersionTLS11
    _ = cfg
}
"""
    got = ast_found(src)
    assert {
        (14, "RSA"), (15, "RSA-Signature"), (16, "ECDSA"), (17, "ECDH"), (18, "ECDH"),
        (19, "Ed25519"), (20, "DSA"), (21, "SHA-1"), (21, "RSA-Signature"),
        (23, "TLS-Legacy"), (24, "TLS-1.2"), (25, "RC4"), (28, "TLS-Legacy"),
    } <= got
    assert not {k for k in found(src) if k[0] == 27}


def test_jose_and_goxmldsig_libraries():
    src = """package p
import (
    "github.com/go-jose/go-jose/v4"
    dsig "github.com/russellhaering/goxmldsig"
)
func f() {
    _ = jose.RS256
    _ = jose.RSA_OAEP_256
    _ = jose.ECDH_ES
    _ = dsig.RSASHA1SignatureMethod
    _ = dsig.ECDSASHA256SignatureMethod
}
"""
    got = ast_found(src)
    assert {
        (7, "JWT-RS256"), (8, "RSA"), (9, "ECDH"),
        (10, "RSA-Signature"), (10, "SHA-1"), (11, "ECDSA"),
    } <= got


# ----------------------------------------------------------------------- quieting

def test_comparisons_switch_logs_errors_quiet_but_keep_nested_calls():
    src = """package p
import (
    "crypto/md5"
    "errors"
    "fmt"
    "log"
    "strings"
)
func f(alg string, data []byte) error {
    if alg == "RS256" || alg != "ES256" {}
    switch alg {
    case "PS256":
    }
    _ = strings.EqualFold(alg, "RS256")
    log.Printf("legacy %s digest=%x", "RS256", md5.Sum(data))
    _ = errors.New("unsupported 'ES256'")
    return fmt.Errorf("bad alg %q", "RS256")
}
"""
    assert found(src) == {(15, "MD5")}
    n = noise(src)
    assert any(ln == 10 and a == "JWT-RS256" and d == "mention" for ln, a, d in n)
    assert any(ln == 12 and a == "JWT-RS256" and d == "mention" for ln, a, d in n)
    assert any(ln == 14 and a == "JWT-RS256" and d == "mention" for ln, a, d in n)
    assert any(ln == 16 and a == "JWT-ES256" and d == "mention" for ln, a, d in n)
    assert any(ln == 17 and a == "JWT-RS256" and d == "mention" for ln, a, d in n)


def test_import_paths_types_custom_errors_quieted_and_x509_key_parsing_detected():
    src = """package p
import (
    "crypto/ecdsa"
    "crypto/tls"
    "crypto/x509"
)
func parse(b []byte, k *ecdsa.PublicKey) (*ecdsa.PrivateKey, error) {
    _ = k
    if b == nil {
        return nil, newError("ECDSA key required")
    }
    _ = &tls.Config{MinVersion: tls.VersionTLS10}
    _, _ = x509.ParsePKCS1PrivateKey(b)
    return x509.ParseECPrivateKey(b)
}
"""
    got = ast_found(src)
    assert got == {(12, "TLS-Legacy"), (13, "RSA"), (14, "ECDSA")}
    n = noise(src)
    assert any(ln == 3 and a == "ECDSA" and d == "mention" for ln, a, d in n)
    assert any(ln == 7 and a == "ECDSA" and d == "mention" for ln, a, d in n)
    assert any(ln == 10 and a == "ECDSA" and d == "mention" for ln, a, d in n)


# ----------------------------------------------------------------------- robustness

def test_positions_right_after_non_ascii_and_crlf():
    src = (
        'package p\r\n'
        '// ✓ 🚀 première\r\n'
        'import "log"\r\n'
        'func f(x string) {\r\n'
        '  log.Println("✓ 🚀", "RS256")\r\n'
        '  if x == "🚀" { _ = "RS256" }\r\n'
        '}\r\n'
    )
    assert found(src) == {(6, "JWT-RS256")}
    assert (5, "JWT-RS256", "mention") in noise(src)


def test_syntax_errors_leave_rest_readable():
    src = """package p
import "crypto/md5"
func broken() { x := }
func ok(d []byte) { _ = md5.Sum(d) }
"""
    assert (4, "MD5") in ast_found(src)


def test_without_parsers_regex_fallback(monkeypatch):
    src = """package p
import mymd5 "crypto/md5"
func f(d []byte) {
    _ = mymd5.Sum(d)
    _ = md5.Sum(d)
}
"""
    assert {(4, "MD5"), (5, "MD5")} <= found(src)
    monkeypatch.setenv("QP_PARSERS", "off")
    assert not parsers.available("go")
    got = found(src)
    assert (4, "MD5") not in got and (5, "MD5") in got


def test_boring_files_are_not_parsed(monkeypatch):
    calls = []
    monkeypatch.setattr(parsers, "parse", lambda *a: calls.append(a))
    assert go_ast.analyze("package math\nfunc Add(a, b int) int { return a + b }\n", "add.go", "go") is None
    assert calls == []


def test_classifiers():
    assert go_ast.jws_algos("PS384") == ["JWT-RS256"]
    assert go_ast.jws_algos("ES256K") == ["JWT-ES256"]
    assert go_ast.jws_algos("EdDSA") == ["Ed25519"]
    assert go_ast.jose_const_algos("RSA_OAEP_256") == ["RSA"]
    assert go_ast.jose_const_algos("ECDH_ES_A128KW") == ["ECDH"]
    assert go_ast.tls_version_algos("MinVersion", "VersionSSL30") == ["TLS-Legacy"]
    assert go_ast.tls_version_algos("MaxVersion", "VersionTLS12") == ["TLS-1.2"]
    assert go_ast.tls_version_algos("MaxVersion", "VersionTLS13") == []
    assert go_ast.tls_cipher_suite_algos("TLS_RSA_WITH_3DES_EDE_CBC_SHA") == ["3DES"]
    assert go_ast.x509_sig_algos("SHA1WithRSA") == ["SHA-1", "RSA-Signature"]
    assert go_ast.x509_sig_algos("PureEd25519") == ["Ed25519"]


# --------------------------------------------------------------------------- review fixes

def test_versioned_jose_paths_jwt_method_types_and_pem_parsers() -> None:
    assert ast_found('package a\nimport (\n\t"github.com/lestrrat-go/jwx/v2/jwa"\n\t"github.com/lestrrat-go/jwx/v2/jwt"\n)\n'
                     'func f(k any) { jwt.Sign(t, jwt.WithKey(jwa.RS256, k)) }\n') == {(6, "JWT-RS256")}
    assert ast_found('package a\nimport "github.com/lestrrat-go/jwx/v3/jwa"\nfunc f() { _ = jwa.RS256() }\n') == {(3, "JWT-RS256")}
    assert ast_found('package a\nimport jose "gopkg.in/square/go-jose.v2"\nvar alg = jose.RS256\n') == {(3, "JWT-RS256")}
    src = ('package a\nimport "github.com/golang-jwt/jwt/v5"\nfunc kf(t *jwt.Token) (any, error) {\n'
           '\tif _, ok := t.Method.(*jwt.SigningMethodECDSA); !ok { return nil, nil }\n'
           '\treturn jwt.ParseRSAPublicKeyFromPEM(pubPEM)\n}\n')
    assert ast_found(src) == {(4, "JWT-ES256"), (5, "RSA")}
    assert ast_found('package a\nimport "github.com/golang-jwt/jwt/v5"\nfunc f(t *jwt.Token) {}\n') == set()


def test_prng_buffers_and_picked_characters() -> None:
    token = ('package a\nimport "math/rand"\nfunc GenerateToken() string {\n\tb := make([]byte, 16)\n'
             '\tfor i := range b {\n\t\tb[i] = letters[rand.Intn(len(letters))]\n\t}\n\treturn string(b)\n}\n')
    assert ast_found(token) == {(6, "Weak-PRNG")}
    assert ast_found(token.replace("GenerateToken", "Shuffle")) == set()
    assert ast_found('package a\nimport "math/rand"\nfunc f() {\n\tkey := make([]byte, 32)\n\trand.Read(key)\n}\n') == {
        (5, "Weak-PRNG")}
    assert ast_found('package a\nimport "math/rand"\nfunc f(m map[string]int) {\n\tkey := rand.Intn(9)\n}\n') == set()


def test_parameters_hide_constants_and_closures_see_their_function() -> None:
    const = 'package a\nimport "github.com/golang-jwt/jwt/v5"\nconst alg = "RS256"\n'
    assert ast_found(const + "func Pick(alg string) { jwt.GetSigningMethod(alg) }\n") == set()
    assert ast_found(const + "func Pick() { jwt.GetSigningMethod(alg) }\n") == {(4, "JWT-RS256")}
    closure = ('package a\nimport (\n\t"crypto/aes"\n\t"crypto/sha256"\n\t"net/http"\n)\n'
               'func handler(password string) http.HandlerFunc {\n\tkey := make([]byte, 16)\n\th := sha256.New()\n'
               '\treturn func(w http.ResponseWriter, r *http.Request) {\n\t\taes.NewCipher(key)\n'
               '\t\th.Write([]byte(password))\n\t}\n}\n')
    assert ast_found(closure) == {(11, "AES-128"), (12, "Weak-KDF")}
    shadowed = closure.replace("\t\taes.NewCipher(key)", "\t\tkey := make([]byte, 32)\n\t\taes.NewCipher(key)")
    assert (12, "AES-128") not in ast_found(shadowed)
