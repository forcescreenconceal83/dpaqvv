"""The Java/Kotlin syntax-tree analyzer (scanner/jvm_ast.py). Needs the parsers extra; skipped without it."""

from __future__ import annotations

import pytest

pytest.importorskip("tree_sitter_java")
pytest.importorskip("tree_sitter_kotlin")

from quantumpatch_engine.scanner import jvm_ast, parsers
from quantumpatch_engine.scanner.engine import scan_text


@pytest.fixture(autouse=True)
def _parsers_on(monkeypatch):
    monkeypatch.delenv("QP_PARSERS", raising=False)


def hits(src: str, path: str = "src/App.java"):
    """{(line, algorithm): candidate} for everything that isn't likely noise."""
    return {(c.line_start, c.algorithm): c for c in scan_text(path, src) if not c.likely_noise}


def found(src: str, path: str = "src/App.java") -> set[tuple[int, str]]:
    return set(hits(src, path))


def ast_found(src: str, path: str = "src/App.java") -> set[tuple[int, str]]:
    return {k for k, c in hits(src, path).items() if c.detector == "ast"}


def noise(src: str, path: str = "src/App.java") -> set[tuple[int, str, str]]:
    return {(c.line_start, c.algorithm, c.detector) for c in scan_text(path, src) if c.likely_noise}


# ----------------------------------------------------------------------- imports, aliases, constants

def test_java_imports_static_imports_and_constants():
    src = """import java.security.MessageDigest;
import static org.apache.commons.codec.digest.DigestUtils.md5Hex;
class App {
    private static final String ALG = "MD" + "5";
    enum Hash { LEGACY("SHA-1"); final String v; Hash(String v) { this.v = v; } }
    void run(byte[] data, String s) throws Exception {
        MessageDigest.getInstance(ALG).digest(data);
        MessageDigest.getInstance(Hash.LEGACY).digest(data);
        md5Hex(s);
    }
}
"""
    got = ast_found(src)
    assert {(7, "MD5"), (8, "SHA-1"), (9, "MD5")} <= got
    assert "ALG = 'MD5'" in hits(src)[(7, "MD5")].matched_text


def test_kotlin_aliases_companion_object_elvis_and_raw_strings():
    src = """import java.security.MessageDigest as MD
import javax.crypto.Cipher
class Crypto {
    companion object {
        const val ALG = "MD5"
        val CIPHER = System.getProperty("c") ?: "DES/CBC/PKCS5Padding"
    }
    fun run(data: ByteArray) {
        MD.getInstance(ALG).digest(data)
        Cipher.getInstance(CIPHER)
        MD.getInstance(\"\"\"SHA-1\"\"\").digest(data)
    }
}
"""
    got = ast_found(src, "src/Crypto.kt")
    assert {(9, "MD5"), (10, "DES"), (11, "SHA-1")} <= got


def test_reassigned_variables_and_shadowed_classes_are_ignored():
    src = """class MessageDigest { static void getInstance(String s) {} }
class App {
    void run() {
        String alg = "MD5";
        alg = pickFromConfig();
        MessageDigest.getInstance(alg);
    }
}
"""
    assert found(src) == set()


def test_kotlin_wildcard_import_and_reassigned_var():
    src = """import java.security.*
fun run() {
    var alg = "MD5"
    alg = "SHA-256"
    MessageDigest.getInstance(alg)
}
"""
    assert found(src, "src/App.kt") == set()


# ----------------------------------------------------------------------- JCA factories & specs

def test_jca_cipher_rsa_ecb_not_aes_ecb_and_bare_aes_is_ecb():
    src = """import javax.crypto.Cipher;
class App {
    void run() throws Exception {
        Cipher.getInstance("RSA/ECB/PKCS1Padding");
        Cipher.getInstance("AES");
        Cipher.getInstance("AES/ECB/PKCS5Padding");
        Cipher.getInstance("DESede/CBC/PKCS5Padding");
        Cipher.getInstance("AES/GCM/NoPadding");
        Cipher.getInstance("PBEWithMD5AndDES");
        Cipher.getInstance("RSA/ECB/OAEPWithSHA-1AndMGF1Padding");
    }
}
"""
    got = ast_found(src)
    assert (4, "RSA") in got and (4, "AES-ECB") not in found(src)
    assert (5, "AES-ECB") in got
    assert (6, "AES-ECB") in got
    assert (7, "3DES") in got
    assert not {k for k in got if k[0] == 8}
    assert {(9, "MD5"), (9, "DES")} <= got
    assert {(10, "RSA"), (10, "SHA-1")} <= got


def test_jca_signature_keypair_agreement_mac_and_pbkdf2():
    src = """import java.security.*;
import javax.crypto.*;
import javax.crypto.spec.*;
class App {
    void run(char[] pw, byte[] salt) throws Exception {
        Signature.getInstance("SHA1withRSA");
        Signature.getInstance("SHA256withECDSA");
        KeyPairGenerator.getInstance("RSA");
        KeyPairGenerator.getInstance("Ed25519");
        KeyAgreement.getInstance("ECDH");
        KeyAgreement.getInstance("DH");
        Mac.getInstance("HmacSHA1");
        Mac.getInstance("HmacMD5");
        new PBEKeySpec(pw, salt, 1000, 256);
        new PBEKeySpec(pw, salt, 600_000, 256);
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(128);
        new ECGenParameterSpec("secp256r1");
    }
}
"""
    got = ast_found(src)
    assert {(6, "SHA-1"), (6, "RSA-Signature"), (7, "ECDSA"), (8, "RSA"), (9, "Ed25519"),
            (10, "ECDH"), (11, "DH"), (13, "MD5"), (14, "Weak-KDF"), (17, "AES-128"), (18, "ECDSA")} <= got
    assert not {k for k in found(src) if k[0] == 12}  # HmacSHA1 is secure
    assert not {k for k in found(src) if k[0] == 15}  # 600k iterations is strong


def test_tls_context_protocols_and_cipher_suites():
    src = """import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
class App {
    void run(SSLSocket socket) throws Exception {
        SSLContext.getInstance("TLSv1.1");
        SSLContext.getInstance("TLSv1.3");
        socket.setEnabledProtocols(new String[]{"TLSv1.2"});
        socket.setEnabledProtocols(new String[]{"TLSv1.2", "TLSv1.3"});
        socket.setEnabledProtocols(new String[]{"TLSv1"});
        socket.setEnabledCipherSuites(new String[]{"TLS_RSA_WITH_RC4_128_SHA"});
    }
}
"""
    got = ast_found(src)
    assert (5, "TLS-Legacy") in got
    assert not {k for k in found(src) if k[0] == 6}
    assert (7, "TLS-1.2") in got
    assert not {k for k in found(src) if k[0] == 8}
    assert (9, "TLS-Legacy") in got
    assert (10, "RC4") in got


# ----------------------------------------------------------------------- libraries

def test_libraries_digestutils_guava_spring_jwt_nimbus_bc_okhttp_android():
    src = """import org.apache.commons.codec.digest.DigestUtils;
import com.google.common.hash.Hashing;
import org.springframework.security.crypto.password.StandardPasswordEncoder;
import com.auth0.jwt.algorithms.Algorithm;
import io.jsonwebtoken.SignatureAlgorithm;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSASigner;
import org.bouncycastle.crypto.engines.RC4Engine;
import okhttp3.ConnectionSpec;
import okhttp3.TlsVersion;
import android.security.keystore.KeyProperties;
class Libs {
    void run(String password, String s) {
        DigestUtils.md5Hex(s);
        DigestUtils.sha256Hex(password);
        Hashing.sha1();
        new StandardPasswordEncoder();
        Algorithm.RSA256(null, null);
        Algorithm.ECDSA256(null, null);
        SignatureAlgorithm a = SignatureAlgorithm.PS384;
        JWSAlgorithm b = JWSAlgorithm.ES256;
        new RSASSASigner((java.security.PrivateKey) null);
        new RC4Engine();
        new ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS).tlsVersions(TlsVersion.TLS_1_0);
        String k = KeyProperties.KEY_ALGORITHM_RSA;
        String m = KeyProperties.BLOCK_MODE_ECB;
    }
}
"""
    got = ast_found(src)
    assert {
        (14, "MD5"), (15, "Weak-KDF"), (16, "SHA-1"), (17, "SHA-1"),
        (18, "JWT-RS256"), (19, "JWT-ES256"), (20, "JWT-RS256"), (21, "JWT-ES256"),
        (22, "JWT-RS256"), (23, "RC4"), (24, "TLS-Legacy"), (25, "RSA"), (26, "AES-ECB"),
    } <= got


def test_fast_hash_of_password_chained_and_tracked():
    src = """import java.security.MessageDigest;
class App {
    byte[] hash1(String password) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(password.getBytes());
    }
    byte[] hash2(String userPassword) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-512");
        return digest.digest(userPassword.getBytes());
    }
    byte[] hash3(String password) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update(password.getBytes());
        return digest.digest();
    }
    byte[] safe(String passwordResetToken) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(passwordResetToken.getBytes());
    }
}
"""
    got = ast_found(src)
    assert (4, "Weak-KDF") in got
    assert (8, "Weak-KDF") in got
    assert (12, "Weak-KDF") in got  # same local name `digest` in two methods
    assert not {k for k in found(src) if k[0] == 15}


def test_nimbus_jwk_key_generators():
    src = """import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.jwk.Curve;
class Keys {
    void gen() throws Exception {
        new RSAKeyGenerator(2048).generate();
        new ECKeyGenerator(Curve.P_256).generate();
    }
}
"""
    got = ast_found(src)
    assert {(6, "RSA"), (7, "ECDSA")} <= got


# ----------------------------------------------------------------------- PRNG

def test_prng_secret_sinks_and_new_random_kept():
    src = """import java.util.Random;
import java.util.concurrent.ThreadLocalRandom;
class App {
    String generateToken() {
        Random rng = new Random();
        String sessionToken = "" + rng.nextLong();
        int count = rng.nextInt(10);
        String apiKey = String.valueOf(ThreadLocalRandom.current().nextLong());
        return String.valueOf(Math.random());
    }
}
"""
    got = hits(src)
    # `new Random()` itself stays detectable for codemods
    assert (5, "Weak-PRNG") in got
    assert got[(6, "Weak-PRNG")].rule_id == "jvm.random_secret"
    assert (7, "Weak-PRNG") not in got
    assert got[(8, "Weak-PRNG")].rule_id == "jvm.random_secret"
    assert got[(9, "Weak-PRNG")].rule_id == "jvm.random_secret"


def test_kotlin_prng_secret_sink():
    src = """import kotlin.random.Random
fun generateOtp(): String {
    val otp = Random.nextInt(100000, 999999).toString()
    val displayCount = Random.nextInt(10)
    return otp
}
"""
    got = hits(src, "src/Otp.kt")
    assert got[(3, "Weak-PRNG")].rule_id == "jvm.random_secret"
    assert (4, "Weak-PRNG") not in got


# ----------------------------------------------------------------------- quieting

def test_java_comparisons_switch_logs_exceptions_and_annotations_quiet():
    src = """class App {
    @Deprecated("Use instead of 'RS256'")
    void run(String alg) throws Exception {
        if ("RS256".equals(alg)) {}
        if (alg.equalsIgnoreCase("ES256")) {}
        switch (alg) { case "PS256": break; }
        logger.warn("legacy algorithm 'RS256'");
        throw new IllegalArgumentException("unsupported 'ES256'");
    }
}
"""
    assert found(src) == set()
    n = noise(src)
    assert any(line == 2 and algo == "JWT-RS256" and det == "mention" for line, algo, det in n)
    assert any(line == 4 and algo == "JWT-RS256" and det == "mention" for line, algo, det in n)
    assert any(line == 5 and algo == "JWT-ES256" and det == "mention" for line, algo, det in n)
    assert any(line == 6 and algo == "JWT-RS256" and det == "mention" for line, algo, det in n)


def test_kotlin_comparisons_when_logs_and_interpolation_keeps_code():
    src = """import java.security.MessageDigest
fun check(alg: String, data: ByteArray) {
    if (alg == "RS256" || alg != "ES256") {}
    when (alg) {
        "PS256" -> println("no RS256")
    }
    logger.warn("using RS256 ${MessageDigest.getInstance("SHA-1").digest(data)}")
    throw IllegalArgumentException("bad ES256")
}
"""
    assert found(src, "src/Check.kt") == {(7, "SHA-1")}
    assert any(line == 3 and algo == "JWT-RS256" and det == "mention" for line, algo, det in noise(src, "src/Check.kt"))
    assert any(line == 5 and algo == "JWT-RS256" and det == "mention" for line, algo, det in noise(src, "src/Check.kt"))


# ----------------------------------------------------------------------- robustness

def test_positions_right_after_non_ascii_and_crlf():
    src = (
        '// ✓ 🚀 première\r\n'
        'class A {\r\n'
        '  void f(String alg) {\r\n'
        '    logger.warn("✓ 🚀", "RS256");\r\n'
        '    if ("🚀".equals(alg)) { String a = "RS256"; }\r\n'
        '  }\r\n'
        '}\r\n'
    )
    assert found(src) == {(5, "JWT-RS256")}
    assert (4, "JWT-RS256", "mention") in noise(src)


def test_syntax_errors_leave_rest_readable():
    src = """import java.security.MessageDigest;
class A {
    void broken() { int x = ; }
    void ok(byte[] d) throws Exception { MessageDigest.getInstance("MD5").digest(d); }
}
"""
    assert (4, "MD5") in ast_found(src)


def test_without_parsers_regex_fallback(monkeypatch):
    src = """import java.security.MessageDigest as MD
class A {
    companion object { const val ALG = "MD5" }
    fun f(d: ByteArray) {
        MD.getInstance(ALG).digest(d)
        MessageDigest.getInstance("SHA-1").digest(d)
    }
}
"""
    assert {(5, "MD5"), (6, "SHA-1")} <= found(src, "src/A.kt")
    monkeypatch.setenv("QP_PARSERS", "off")
    assert not parsers.available("kotlin")
    got = found(src, "src/A.kt")
    assert (5, "MD5") not in got and (6, "SHA-1") in got


def test_boring_files_are_not_parsed(monkeypatch):
    calls = []
    monkeypatch.setattr(parsers, "parse", lambda *a: calls.append(a))
    assert jvm_ast.analyze("class Add { int add(int a, int b) { return a + b; } }\n", "Add.java", "java") is None
    assert jvm_ast.analyze("fun add(a: Int, b: Int) = a + b\n", "Add.kt", "kotlin") is None
    assert calls == []


def test_classifiers():
    assert jvm_ast.jca_digest_algos("MD5") == ["MD5"]
    assert jvm_ast.jca_digest_algos("SHA") == ["SHA-1"]
    assert jvm_ast.jca_digest_algos("SHA-256") == []
    assert jvm_ast.jca_cipher_algos("RSA/ECB/PKCS1Padding") == ["RSA"]
    assert jvm_ast.jca_cipher_algos("AES") == ["AES-ECB"]
    assert jvm_ast.jca_cipher_algos("AES/GCM/NoPadding") == []
    assert jvm_ast.jca_cipher_algos("AES_128/ECB/NoPadding") == ["AES-ECB", "AES-128"]
    assert jvm_ast.jca_cipher_algos("DESede/CBC/PKCS5Padding") == ["3DES"]
    assert jvm_ast.jca_cipher_algos("PBEWithMD5AndDES") == ["MD5", "DES"]
    assert jvm_ast.jca_signature_algos("SHA1withRSA") == ["SHA-1", "RSA-Signature"]
    assert jvm_ast.jca_signature_algos("SHA256withECDSA") == ["ECDSA"]
    assert jvm_ast.jca_key_generator_algos("HmacSHA1") == []
    assert jvm_ast.jca_key_generator_algos("HmacMD5") == ["MD5"]
    assert jvm_ast.jca_tls_algos("TLSv1.1") == ["TLS-Legacy"]
    assert jvm_ast.jca_tls_algos("TLSv1.2") == ["TLS-1.2"]
    assert jvm_ast.jca_tls_algos("TLSv1.3") == []
    assert jvm_ast.jws_algos("PS512") == ["JWT-RS256"]
    assert jvm_ast.jws_algos("ES256K") == ["JWT-ES256"]
    assert jvm_ast.jws_algos("EdDSA") == ["Ed25519"]


# --------------------------------------------------------------------------- review fixes

def test_interface_constants_resolve() -> None:
    src = ('import java.security.MessageDigest;\nimport javax.crypto.Cipher;\ninterface CryptoConstants {\n'
           '  String HASH_ALG = "MD5";\n  String CIPHER = "DES/CBC/PKCS5Padding";\n}\nclass A {\n'
           '  void f() throws Exception {\n    Cipher.getInstance(CryptoConstants.CIPHER);\n'
           '    MessageDigest.getInstance(CryptoConstants.HASH_ALG);\n  }\n}\n')
    assert {(9, "DES"), (10, "MD5")} <= ast_found(src)


def test_a_parameter_is_not_a_same_named_value_from_elsewhere() -> None:
    java = ('import java.security.MessageDigest;\nclass A {\n  void legacy() throws Exception {\n    String alg = "MD5";\n'
            '    MessageDigest.getInstance(alg);\n  }\n  byte[] hash(String alg, byte[] d) throws Exception {\n'
            '    return MessageDigest.getInstance(alg).digest(d);\n  }\n}\n')
    assert ast_found(java) == {(5, "MD5")}
    other_method = ('import java.security.MessageDigest;\nclass A {\n  void a() { String alg = "MD5"; }\n'
                    '  void b() throws Exception { MessageDigest.getInstance(alg); }\n}\n')
    assert ast_found(other_method) == set()
    lam = ('import java.security.MessageDigest;\nclass A {\n  static final String alg = "MD5";\n'
           '  void f(java.util.List<String> xs) { xs.forEach(alg -> MessageDigest.getInstance(alg)); }\n}\n')
    assert ast_found(lam) == set()
    kotlin = ('import java.security.MessageDigest\nfun legacy() {\n  val alg = "MD5"\n  MessageDigest.getInstance(alg)\n}\n'
              'fun hash(alg: String, d: ByteArray) = MessageDigest.getInstance(alg).digest(d)\n'
              'fun each(xs: List<String>) { for (alg in xs) MessageDigest.getInstance(alg) }\n'
              'val f = { alg: String -> MessageDigest.getInstance(alg) }\n')
    assert ast_found(kotlin, "src/A.kt") == {(4, "MD5")}
    field = ('import java.security.MessageDigest;\nclass A {\n  private static final String ALG = "MD5";\n'
             '  void f() throws Exception { MessageDigest.getInstance(ALG); }\n}\n')
    assert ast_found(field) == {(4, "MD5")}
