# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""The C# syntax-tree analyzer (scanner/csharp_ast.py). Needs the parsers extra; skipped without it."""

from __future__ import annotations

import pytest

pytest.importorskip("tree_sitter_c_sharp")

from quantumpatch_engine.scanner import csharp_ast, parsers
from quantumpatch_engine.scanner.engine import scan_text


@pytest.fixture(autouse=True)
def _parsers_on(monkeypatch):
    monkeypatch.delenv("QP_PARSERS", raising=False)


def hits(src: str, path: str = "src/App.cs"):
    """{(line, algorithm): candidate} for everything that isn't likely noise."""
    return {(c.line_start, c.algorithm): c for c in scan_text(path, src) if not c.likely_noise}


def found(src: str, path: str = "src/App.cs") -> set[tuple[int, str]]:
    return set(hits(src, path))


def ast_found(src: str, path: str = "src/App.cs") -> set[tuple[int, str]]:
    return {k for k, c in hits(src, path).items() if c.detector == "ast"}


def noise(src: str, path: str = "src/App.cs") -> set[tuple[int, str, str]]:
    return {(c.line_start, c.algorithm, c.detector) for c in scan_text(path, src) if c.likely_noise}


# ----------------------------------------------------------------------- usings, aliases, constants

def test_using_aliases_constants_and_shadowing():
    src = """using System.Security.Cryptography;
using H = System.Security.Cryptography.MD5;
class App {
    const string ALG = "MD" + "5";
    static readonly string OLD_HASH = null ?? "SHA1";
    void Run(byte[] data) {
        H.HashData(data);
        HashAlgorithm.Create(ALG);
        CryptoConfig.CreateFromName(OLD_HASH);
    }
}
"""
    got = ast_found(src)
    assert {(7, "MD5"), (8, "MD5"), (9, "SHA-1")} <= got
    # using directives are quieted
    assert not {k for k in found(src) if k[0] in {1, 2}}


def test_local_class_shadows_bcl_name():
    src = """class MD5 { public static void Create() {} }
class App { void Run() { MD5.Create(); } }
"""
    assert ast_found(src) == set()


# ----------------------------------------------------------------------- BCL crypto

def test_hashes_hmac_sha1_and_fast_hash_over_password():
    src = """using System.Security.Cryptography;
class App {
    void Run(byte[] password, byte[] passwordResetToken, byte[] data, byte[] key) {
        MD5.Create();
        SHA1.HashData(data);
        new HMACSHA1(key);
        new HMACMD5(key);
        SHA256.HashData(password);
        SHA256.HashData(passwordResetToken);
        using var sha = SHA256.Create();
        sha.ComputeHash(password);
        SHA512.Create().ComputeHash(password);
    }
    void Other(byte[] password) {
        using var sha = SHA256.Create();
        sha.ComputeHash(password);
    }
}
"""
    got = ast_found(src)
    assert {(4, "MD5"), (5, "SHA-1"), (7, "MD5"), (8, "Weak-KDF"), (11, "Weak-KDF"), (12, "Weak-KDF"), (16, "Weak-KDF")} <= got
    assert not {k for k in found(src) if k[0] == 6}  # HMACSHA1 is safe
    assert not {k for k in found(src) if k[0] == 9}  # reset token is safe


def test_symmetric_asymmetric_curves_and_pbkdf2():
    src = """using System.Security.Cryptography;
using Microsoft.AspNetCore.Cryptography.KeyDerivation;
class App {
    void Run(byte[] pw, byte[] salt) {
        DES.Create();
        new TripleDESCryptoServiceProvider();
        using var aes = Aes.Create();
        aes.Mode = CipherMode.ECB;
        aes.KeySize = 128;
        new AesManaged { KeySize = 128 };
        RSA.Create();
        ECDsa.Create(ECCurve.NamedCurves.nistP256);
        ECDiffieHellman.Create();
        DSA.Create();
        new Rfc2898DeriveBytes(pw, salt);
        new Rfc2898DeriveBytes(pw, salt, 600_000, HashAlgorithmName.SHA1);
        Rfc2898DeriveBytes.Pbkdf2(pw, salt, 1000, HashAlgorithmName.SHA1, 32);
        KeyDerivation.Pbkdf2("pw", salt, KeyDerivationPrf.HMACSHA1, iterationCount: 1000, numBytesRequested: 32);
        new PasswordDeriveBytes("pw", salt);
    }
}
"""
    got = ast_found(src)
    assert {
        (5, "DES"), (6, "3DES"), (8, "AES-ECB"), (9, "AES-128"), (10, "AES-128"),
        (11, "RSA"), (12, "ECDSA"), (13, "ECDH"), (14, "DSA"),
        (15, "Weak-KDF"), (17, "Weak-KDF"), (18, "Weak-KDF"), (19, "Weak-KDF"),
    } <= got
    assert (13, "DH") not in found(src)  # ECDiffieHellman must not double-report as DH
    assert not {k for k in found(src) if k[0] == 16}  # 600k + PBKDF2-SHA1 is fine
    assert (17, "SHA-1") not in found(src)  # SHA-1 in PBKDF2 is fine


def test_tls_protocols_and_tls12_with_tls13_quieted():
    src = """using System.Net;
using System.Security.Authentication;
class App {
    void Run() {
        var a = SslProtocols.Tls11;
        var b = SslProtocols.Tls12;
        var c = SslProtocols.Tls12 | SslProtocols.Tls13;
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls;
    }
}
"""
    got = ast_found(src)
    assert {(5, "TLS-Legacy"), (6, "TLS-1.2"), (8, "TLS-Legacy")} <= got
    assert not {k for k in found(src) if k[0] == 7}


# ----------------------------------------------------------------------- libraries

def test_security_algorithms_jwt_jose_and_bouncycastle():
    src = """using Microsoft.IdentityModel.Tokens;
using JWT.Algorithms;
using Jose;
using Org.BouncyCastle.Crypto.Engines;
class App {
    void Run() {
        var a = SecurityAlgorithms.RsaSha256;
        var b = SecurityAlgorithms.EcdsaSha256;
        var c = new RS256Algorithm(null);
        var d = JwsAlgorithm.PS384;
        var e = JweAlgorithm.RSA_OAEP_256;
        var f = JweAlgorithm.ECDH_ES;
        var g = new RC4Engine();
    }
}
"""
    got = ast_found(src)
    assert {
        (7, "JWT-RS256"), (8, "JWT-ES256"), (9, "JWT-RS256"),
        (10, "JWT-RS256"), (11, "RSA"), (12, "ECDH"), (13, "RC4"),
    } <= got


# ----------------------------------------------------------------------- PRNG

def test_random_secret_sinks_and_rng_csprng_safe():
    src = """using System;
using System.Security.Cryptography;
class App {
    string GenerateToken() {
        var rng = new Random();
        string sessionToken = rng.Next().ToString();
        int count = rng.Next(10);
        string apiKey = Random.Shared.NextInt64().ToString();
        byte[] safeSecret = new byte[32];
        RandomNumberGenerator.Fill(safeSecret);
        return sessionToken;
    }
}
"""
    got = hits(src)
    assert got[(6, "Weak-PRNG")].rule_id == "cs.random_secret"
    assert (7, "Weak-PRNG") not in got
    assert got[(8, "Weak-PRNG")].rule_id == "cs.random_secret"
    assert not {k for k in got if k[0] == 10}


# ----------------------------------------------------------------------- quieting

def test_types_comparisons_switch_logs_exceptions_attributes_and_interpolation():
    src = """using System;
using System.Security.Cryptography;
[Obsolete("Use SHA256 instead of 'RS256'")]
class App {
    ECDsa? GetKey(ECDsa input, string alg) {
        var t = typeof(ECDsa);
        if (alg == "RS256" || alg.Equals("ES256")) {}
        switch (alg) { case "PS256": break; }
        var x = alg switch { "ES384" => 1, _ => 2 };
        Console.WriteLine($"legacy 'RS256' {MD5.Create()}");
        throw new ArgumentException("unsupported 'RS256'");
    }
}
"""
    assert found(src) == {(10, "MD5")}
    n = noise(src)
    assert any(ln == 3 and a == "JWT-RS256" and d == "mention" for ln, a, d in n)
    assert any(ln == 5 and a == "ECDSA" and d == "mention" for ln, a, d in n)
    assert any(ln == 6 and a == "ECDSA" and d == "mention" for ln, a, d in n)
    assert any(ln == 7 and a == "JWT-RS256" and d == "mention" for ln, a, d in n)
    assert any(ln == 8 and a == "JWT-RS256" and d == "mention" for ln, a, d in n)
    assert any(ln == 9 and a == "JWT-ES256" and d == "mention" for ln, a, d in n)
    assert any(ln == 11 and a == "JWT-RS256" and d == "mention" for ln, a, d in n)


# ----------------------------------------------------------------------- robustness

def test_positions_right_after_non_ascii_and_crlf():
    src = (
        '// ✓ 🚀 première\r\n'
        'class A {\r\n'
        '  void F(string alg) {\r\n'
        '    Console.WriteLine("✓ 🚀", "RS256");\r\n'
        '    if (alg == "🚀") { var a = "RS256"; }\r\n'
        '  }\r\n'
        '}\r\n'
    )
    assert found(src) == {(5, "JWT-RS256")}
    assert (4, "JWT-RS256", "mention") in noise(src)


def test_syntax_errors_leave_rest_readable():
    src = """class A {
    void Broken() { int x = ; }
    void Ok() { MD5.Create(); }
}
"""
    assert (3, "MD5") in ast_found(src)


def test_without_parsers_regex_fallback(monkeypatch):
    src = """using H = System.Security.Cryptography.MD5;
class A {
    void F(byte[] d) {
        H.Create();
        MD5.Create();
    }
}
"""
    assert {(4, "MD5"), (5, "MD5")} <= found(src)
    monkeypatch.setenv("QP_PARSERS", "off")
    assert not parsers.available("csharp")
    got = found(src)
    assert (4, "MD5") not in got and (5, "MD5") in got


def test_boring_files_are_not_parsed(monkeypatch):
    calls = []
    monkeypatch.setattr(parsers, "parse", lambda *a: calls.append(a))
    assert csharp_ast.analyze("class Add { int Plus(int a, int b) => a + b; }\n", "Add.cs", "csharp") is None
    assert calls == []


def test_classifiers():
    assert csharp_ast.cs_hash_algos("MD5") == ["MD5"]
    assert csharp_ast.cs_hash_algos("SHA-1") == ["SHA-1"]
    assert csharp_ast.cs_hash_algos("SHA256") == []
    assert csharp_ast.cs_cipher_algos("TripleDES") == ["3DES"]
    assert csharp_ast.cs_security_algos("RsaSha256") == ["JWT-RS256"]
    assert csharp_ast.cs_security_algos("HmacSha1Digest") == []
    assert csharp_ast.cs_jose_algos("JwsAlgorithm", "PS512") == ["JWT-RS256"]
    assert csharp_ast.cs_jose_algos("JweAlgorithm", "ECDH_ES_A128KW") == ["ECDH"]
    assert csharp_ast.cs_jose_algos("JweEncryption", "A128CBC_HS256") == ["AES-128"]
    assert csharp_ast.cs_tls_algos("Ssl3") == ["TLS-Legacy"]
    assert csharp_ast.cs_tls_algos("Tls12") == ["TLS-1.2"]
    assert csharp_ast.cs_tls_algos("Tls13") == []


# --------------------------------------------------------------------------- review fixes

def test_primary_constructor_base_arguments_are_code() -> None:
    src = 'using System.Security.Cryptography;\nclass Store(byte[] k) : Base(MD5.Create()), IDisposable { }\n'
    assert ast_found(src) == {(2, "MD5")}
    assert found("using System.Security.Cryptography;\nclass H : HashWrapper<SHA1> { }\n") == set()
    assert found("using System.Security.Cryptography;\npublic abstract class E : CertificateAlgorithm<ECDsa> { }\n") == set()


def test_random_bytes_into_keys_and_new_random_chains() -> None:
    src = ('using System;\nclass A {\n  private readonly Random _rng = new Random();\n  void F(byte[] key, byte[] salt) {\n'
           '    _rng.NextBytes(key);\n    new Random().NextBytes(salt);\n    var token = new Random().Next().ToString();\n'
           '    var dice = new Random().Next(6);\n  }\n}\n')
    assert ast_found(src) == {(5, "Weak-PRNG"), (6, "Weak-PRNG"), (7, "Weak-PRNG")}
