"""The C and C++ syntax-tree analyzer (scanner/c_ast.py). Needs the parsers extra; skipped without it."""

from __future__ import annotations

import pytest

pytest.importorskip("tree_sitter_c")
pytest.importorskip("tree_sitter_cpp")

from quantumpatch_engine.scanner import c_ast, parsers
from quantumpatch_engine.scanner.engine import scan_text


@pytest.fixture(autouse=True)
def _parsers_on(monkeypatch):
    monkeypatch.delenv("QP_PARSERS", raising=False)


def hits(src: str, path: str = "src/app.c"):
    """{(line, algorithm): candidate} for everything that isn't likely noise."""
    return {(c.line_start, c.algorithm): c for c in scan_text(path, src) if not c.likely_noise}


def found(src: str, path: str = "src/app.c") -> set[tuple[int, str]]:
    return set(hits(src, path))


def ast_found(src: str, path: str = "src/app.c") -> set[tuple[int, str]]:
    return {k for k, c in hits(src, path).items() if c.detector == "ast"}


def noise(src: str, path: str = "src/app.c") -> set[tuple[int, str, str]]:
    return {(c.line_start, c.algorithm, c.detector) for c in scan_text(path, src) if c.likely_noise}


# ----------------------------------------------------------------------- macros, constants, concat

def test_macros_constants_and_string_concatenation():
    src = """#include <openssl/evp.h>
#define ALG "MD" "5"
#define CIPHER "aes-128-cbc"
#define ITER 1000
static const char *kHash = "SHA1";
void run(const unsigned char *pw, const unsigned char *salt, unsigned char *out) {
    EVP_get_digestbyname(ALG);
    EVP_MD_fetch(NULL, kHash, NULL);
    EVP_get_cipherbyname(CIPHER);
    EVP_CIPHER_fetch(NULL, "des-ecb", NULL);
    PKCS5_PBKDF2_HMAC((const char*)pw, 8, salt, 8, ITER, EVP_sha1(), 32, out);
}
"""
    got = ast_found(src)
    assert {(7, "MD5"), (8, "SHA-1"), (9, "AES-128"), (10, "DES"), (11, "Weak-KDF")} <= got
    # #include quieted, and SHA-1 inside PKCS5_PBKDF2_HMAC is safe
    assert not {k for k in found(src) if k[0] == 1}
    assert (11, "SHA-1") not in found(src)


# ----------------------------------------------------------------------- OpenSSL & TLS

def test_openssl_hashes_ciphers_asymmetric_and_pbkdf2():
    src = """#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <openssl/aes.h>
void run(const unsigned char *password, const unsigned char *salt, unsigned char *out) {
    EVP_md5();
    EVP_sha1();
    HMAC(EVP_sha1(), password, 8, salt, 8, out, NULL);
    EVP_des_cbc();
    EVP_des_ede3_cbc();
    EVP_rc4();
    EVP_bf_cbc();
    EVP_aes_256_ecb();
    EVP_aes_128_gcm();
    AES_KEY k;
    AES_set_encrypt_key(password, 128, &k);
    RSA_generate_key_ex(NULL, 2048, NULL, NULL);
    EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    PKCS5_PBKDF2_HMAC((const char*)password, 8, salt, 8, 600000, EVP_sha1(), 32, out);
    SHA256(password, 8, out);
    EVP_Digest(password, 8, out, NULL, EVP_sha256(), NULL);
}
"""
    got = ast_found(src)
    assert {
        (7, "MD5"), (8, "SHA-1"), (10, "DES"), (11, "3DES"), (12, "RC4"),
        (13, "Blowfish"), (14, "AES-ECB"), (15, "AES-128"), (17, "AES-128"),
        (18, "RSA"), (19, "ECDSA"), (20, "Ed25519"), (21, "RSA"), (23, "Weak-KDF"), (24, "Weak-KDF"),
    } <= got
    # HMAC-SHA1 and 600k PBKDF2-SHA1 must NOT be flagged
    assert not {k for k in found(src) if k[0] == 9}
    assert not {k for k in found(src) if k[0] == 22}


def test_openssl_tls_min_max_op_no_and_cipher_list():
    src = """#include <openssl/ssl.h>
void cfg(SSL_CTX *ctx) {
    SSL_CTX_new(TLSv1_client_method());
    SSL_CTX_set_min_proto_version(ctx, TLS1_1_VERSION);
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);
    SSL_CTX_set_options(ctx, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TLSv1_3);
    SSL_CTX_set_cipher_list(ctx, "HIGH:!aNULL:!MD5:!RC4:!3DES");
    SSL_CTX_set_cipher_list(ctx, "RC4-SHA:DES-CBC3-SHA");
}
"""
    got = ast_found(src)
    assert {(3, "TLS-Legacy"), (4, "TLS-Legacy"), (6, "TLS-1.2"), (8, "TLS-1.2"), (10, "RC4"), (10, "3DES")} <= got
    # Safe min TLS 1.2, SSL_OP_NO_*, and negated !RC4/!MD5/!3DES are clean
    assert not {k for k in found(src) if k[0] == 5}
    assert not {k for k in found(src) if k[0] == 7}
    assert not {k for k in found(src) if k[0] == 9}


# ----------------------------------------------------------------------- other C/C++ libraries

def test_mbedtls_gnutls_commoncrypto_cryptopp_libjwt_and_jwtcpp():
    c_src = """#include <mbedtls/md5.h>
#include <gnutls/gnutls.h>
#include <jwt.h>
void run(unsigned char *d, unsigned char *out) {
    mbedtls_md5_ret(d, 4, out);
    mbedtls_aes_setkey_enc(NULL, d, 128);
    int g1 = GNUTLS_PK_RSA;
    int g2 = GNUTLS_SIGN_ECDSA_SHA256;
    CC_SHA1(d, 4, out);
    int j = JWT_ALG_RS256;
}
"""
    got_c = ast_found(c_src, "src/lib.c")
    assert {
        (5, "MD5"), (6, "AES-128"), (7, "RSA"), (8, "ECDSA"), (9, "SHA-1"), (10, "JWT-RS256"),
    } <= got_c

    cpp_src = """#include <jwt-cpp/jwt.h>
void run() {
    auto a = jwt::algorithm::rs256("pub", "priv");
    auto b = jwt::algorithm::es256("pub", "priv");
    auto c = jwt::algorithm::ed25519("pub", "priv");
    CryptoPP::Weak::MD5 h;
}
"""
    got_cpp = ast_found(cpp_src, "include/tok.h")
    assert {(3, "JWT-RS256"), (4, "JWT-ES256"), (5, "Ed25519"), (6, "MD5")} <= got_cpp


# ----------------------------------------------------------------------- PRNG

def test_weak_prng_secret_sinks_and_csprng_safe():
    src = """#include <stdlib.h>
#include <openssl/rand.h>
int generate_api_key() {
    int session_token = rand();
    int dice = rand() % 6;
    unsigned char secret_buf[32];
    RAND_bytes(secret_buf, 32);
    return rand();
}
"""
    got = hits(src)
    assert got[(4, "Weak-PRNG")].rule_id == "c.random_secret"
    assert (5, "Weak-PRNG") not in got
    assert not {k for k in got if k[0] == 7}
    assert got[(8, "Weak-PRNG")].rule_id == "c.random_secret"

    cpp_src = """#include <random>
int make_nonce() {
    std::mt19937 rng(42);
    int auth_token = rng();
    int delay = rng();
    std::random_device rd;
    int safe_secret = rd();
    return auth_token;
}
"""
    got_cpp = hits(cpp_src, "src/rand.cpp")
    assert got_cpp[(4, "Weak-PRNG")].rule_id == "c.random_secret"
    assert (5, "Weak-PRNG") not in got_cpp
    assert not {k for k in got_cpp if k[0] == 7}


# ----------------------------------------------------------------------- quieting

def test_types_comparisons_switch_logs_and_exceptions_quieted():
    src = """#include <openssl/ecdsa.h>
#include <stdexcept>
#include <iostream>
#include <cstring>
ECDSA_SIG* check(const ECDSA_SIG* in, const std::string& alg) {
    size_t n = sizeof(ECDSA_SIG);
    auto* p = static_cast<ECDSA_SIG*>(nullptr);
    if (strcmp(alg.c_str(), "RS256") == 0 || alg == "ES256" || alg.compare("PS256") == 0) {}
    printf("unsupported 'RS256'");
    std::cerr << "legacy " << "RS256" << std::endl;
    throw std::runtime_error("unsupported 'RS256'");
    return p;
}
"""
    assert found(src, "src/app.cpp") == set()
    n = noise(src, "src/app.cpp")
    assert any(ln == 8 and a == "JWT-RS256" and d == "mention" for ln, a, d in n)
    assert any(ln == 9 and a == "JWT-RS256" and d == "mention" for ln, a, d in n)
    assert any(ln == 10 and a == "JWT-RS256" and d == "mention" for ln, a, d in n)
    assert any(ln == 11 and a == "JWT-RS256" and d == "mention" for ln, a, d in n)


# ----------------------------------------------------------------------- robustness

def test_positions_right_after_non_ascii_and_crlf():
    src = (
        '// ✓ 🚀 première\r\n'
        'void f(const char *alg) {\r\n'
        '  printf("✓ 🚀 %s", "RS256");\r\n'
        '  const char *a = "RS256";\r\n'
        '}\r\n'
    )
    assert found(src) == {(4, "JWT-RS256")}
    assert (3, "JWT-RS256", "mention") in noise(src)


def test_syntax_errors_leave_rest_readable():
    src = """void broken() { int x = ; }
void ok() { EVP_md5(); }
"""
    assert (2, "MD5") in ast_found(src)


def test_without_parsers_regex_fallback(monkeypatch):
    src = """#define ALG "MD5"
void f() {
    EVP_get_digestbyname(ALG);
    EVP_md5();
}
"""
    assert {(3, "MD5"), (4, "MD5")} <= found(src)
    monkeypatch.setenv("QP_PARSERS", "off")
    assert not parsers.available("c")
    got = found(src)
    assert (3, "MD5") not in got and (4, "MD5") in got


def test_boring_files_are_not_parsed(monkeypatch):
    calls = []
    monkeypatch.setattr(parsers, "parse", lambda *a: calls.append(a))
    assert c_ast.analyze("int add(int a, int b) { return a + b; }\n", "add.c", "c") is None
    assert calls == []


def test_classifiers():
    assert c_ast.c_digest_algos("MD5") == ["MD5"]
    assert c_ast.c_digest_algos("SHA-1") == ["SHA-1"]
    assert c_ast.c_digest_algos("SHA256") == []
    assert c_ast.c_cipher_algos("des-ede3-cbc") == ["3DES"]
    assert c_ast.c_cipher_algos("aes-256-ecb") == ["AES-ECB"]
    assert c_ast.c_cipher_algos("aes-128-gcm") == ["AES-128"]
    assert c_ast.c_cipher_list_algos("HIGH:!RC4:!MD5:!3DES") == []
    assert c_ast.c_cipher_list_algos("RC4-SHA:DES-CBC3-SHA") == ["RC4", "3DES"]


# --------------------------------------------------------------------------- review fixes

def test_cpp_direct_initialisation_is_a_call_not_a_function_declaration() -> None:
    src = ('void f() {\n  bssl::UniquePtr<EC_KEY> k(EC_KEY_new_by_curve_name(NID_X9_62_prime256v1));\n'
           '  Digest d(EVP_md5());\n  const EVP_MD* m(EVP_sha1());\n'
           '  std::unique_ptr<RSA, decltype(&RSA_free)> r(RSA_new(), RSA_free);\n}\n')
    assert ast_found(src, "src/a.cpp") == {(2, "ECDSA"), (3, "MD5"), (4, "SHA-1"), (5, "RSA")}
    assert found("void f() {\n  int helper(RSA *r, MD5_CTX *c);\n}\n", "src/a.cpp") == set()  # a real prototype
    assert ast_found("static const EVP_MD* md(EVP_sha1());\n", "src/a.cpp") == {(1, "SHA-1")}  # a global


def test_cryptopp_nested_and_templated_types() -> None:
    src = ('void f() {\n  CryptoPP::Weak1::MD5 h;\n  CryptoPP::RSA::PrivateKey pk;\n  CryptoPP::RSAES_OAEP_SHA_Encryptor enc(pub);\n'
           '  CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::PrivateKey ek;\n  CryptoPP::DES_EDE3_Encryption de;\n'
           '  CryptoPP::SHA256 ok;\n}\n')
    assert ast_found(src, "src/a.cpp") == {(2, "MD5"), (3, "RSA"), (4, "RSA"), (5, "ECDSA"), (6, "3DES")}
