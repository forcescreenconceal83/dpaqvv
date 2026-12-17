# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Java and Kotlin crypto detection on Tree-sitter syntax trees.

The regex rules still run on every `.java` and `.kt` file. This adds what they can't see:

* **Imports, static imports, aliases and constants.** `import java.security.MessageDigest as MD`
  (Kotlin), `import static ...DigestUtils.md5Hex` (Java), `private static final String ALG = "MD" + "5"`,
  Kotlin `const val` / `companion object` / `?:` defaults, and enum entries with string arguments.
* **JCA factories and specs**: `MessageDigest`, `Cipher` (including bare `"AES"` defaulting to ECB,
  while NOT confusing `"RSA/ECB/..."` with `AES-ECB`), `Signature`, `KeyPairGenerator`, `KeyFactory`,
  `KeyAgreement`, `KeyGenerator` (with `.init(128)` tracking), `SecretKeyFactory`, `Mac` (quieting
  `HmacSHA1`), `SSLContext`, `PBEKeySpec`, `ECGenParameterSpec`, and `setEnabledProtocols`.
* **Libraries by import / qualified name**: Apache Commons Codec `DigestUtils`, Guava `Hashing`,
  Spring Security weak password encoders, Auth0 `java-jwt` `Algorithm`, JJWT `SignatureAlgorithm` /
  `Jwts.SIG`, Nimbus `JWSAlgorithm` / `JWEAlgorithm` / signers / encrypters, BouncyCastle digests,
  engines and generators, OkHttp `ConnectionSpec` / `TlsVersion`, and Android `KeyProperties`.
* **Fast hashes over passwords** (`MessageDigest.getInstance("SHA-256").digest(pw.getBytes())`,
  `DigestUtils.sha256Hex(pw)`) and **weak PRNGs into secrets** (`Math.random()`, `ThreadLocalRandom`,
  `kotlin.random.Random`, and tracked `java.util.Random` instances).

It also marks text the regex should treat as a mention, not a use: strings that are only compared
against (`.equals`, `==`, `switch`/`when` labels), log and exception messages (preserving code inside
Kotlin `${...}` interpolations), deprecation/suppression annotations, and safe calls such as
`Mac.getInstance("HmacSHA1")`, strong `PBEKeySpec` iteration counts, and `SSLContext.getInstance("TLSv1.3")`.

Scope is the whole file and by name: a variable or field declared once is followed, anything assigned
more than once is not, and locally declared classes shadow JDK/library names.
"""

from __future__ import annotations

import bisect
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from quantumpatch_engine.scanner import parsers
from quantumpatch_engine.scanner.rules import (
    MIN_KDF_ITERATIONS,
    NOT_PASSWORD_NAME,
    PASSWORD_NAME,
    SENSITIVE_NAME,
)

# Files without any of these can't contain something this module reports or quiets: skip parsing them.
_PREFILTER = re.compile(
    r"MessageDigest|Cipher|Signature|KeyPairGenerator|KeyGenerator|KeyFactory|KeyAgreement|"
    r"SecretKeyFactory|Mac|SSLContext|SSLEngine|SSLSocket|TlsVersion|ConnectionSpec|PBEKeySpec|"
    r"ECGenParameterSpec|KeyProperties|DigestUtils|Hashing|PasswordEncoder|Algorithm|"
    r"SignatureAlgorithm|JWSAlgorithm|JWEAlgorithm|RSASSA|ECDSA|Ed25519|BouncyCastle|Digest|Engine|"
    r"Random|md[245]|sha|des|3des|desede|rc4|arcfour|blowfish|ecb|aes|rsa|ecdh|ed448|x25519|x448|"
    r"dsa|dh|tls|ssl|secp|prime256|P-[235]\d{2}|RS(?:256|384|512)|PS(?:256|384|512)|"
    r"ES(?:256|384|512)|EdDSA|COSE|xmldsig|xmlenc|pbkdf|setEnabled",
    re.IGNORECASE,
)

_UNKNOWN = object()
_MAX_DEPTH = 8
_COMPARE_METHODS = {"equals", "equalsIgnoreCase", "contentEquals"}
_MEMBERSHIP_METHODS = {"contains", "startsWith", "endsWith", "indexOf", "lastIndexOf"}
_LOG_CALLS = {
    "trace", "debug", "info", "warn", "warning", "error", "fatal", "println", "print", "printf",
    "d", "i", "w", "e", "v", "wtf", "log",
}
_LOG_OBJECTS = {"logger", "log", "system.out", "system.err", "timber", "console", "out", "err"}
_BARE_LOG_CALLS = {"println", "print"}
_QUIET_ANNOTATIONS = {"Deprecated", "SuppressWarnings", "Suppress", "kotlin.Deprecated", "java.lang.Deprecated"}
_ERROR_CLASS_RE = re.compile(r"(?:Exception|Error|Throwable)$")

# Known JDK / library simple class names (used when imported explicitly, via matching wildcard, or in FQN).
_KNOWN_CLASSES: dict[str, str] = {
    "MessageDigest": "java.security.MessageDigest",
    "Cipher": "javax.crypto.Cipher",
    "Signature": "java.security.Signature",
    "KeyPairGenerator": "java.security.KeyPairGenerator",
    "KeyGenerator": "javax.crypto.KeyGenerator",
    "KeyFactory": "java.security.KeyFactory",
    "KeyAgreement": "javax.crypto.KeyAgreement",
    "SecretKeyFactory": "javax.crypto.SecretKeyFactory",
    "Mac": "javax.crypto.Mac",
    "SSLContext": "javax.net.ssl.SSLContext",
    "PBEKeySpec": "javax.crypto.spec.PBEKeySpec",
    "ECGenParameterSpec": "java.security.spec.ECGenParameterSpec",
    "ThreadLocalRandom": "java.util.concurrent.ThreadLocalRandom",
    "Random": "java.util.Random",
    "Math": "java.lang.Math",
    "Objects": "java.util.Objects",
    "DigestUtils": "org.apache.commons.codec.digest.DigestUtils",
    "Hashing": "com.google.common.hash.Hashing",
    "MessageDigestPasswordEncoder": "org.springframework.security.crypto.password.MessageDigestPasswordEncoder",
    "Md4PasswordEncoder": "org.springframework.security.crypto.password.Md4PasswordEncoder",
    "StandardPasswordEncoder": "org.springframework.security.crypto.password.StandardPasswordEncoder",
    "Algorithm": "com.auth0.jwt.algorithms.Algorithm",
    "SignatureAlgorithm": "io.jsonwebtoken.SignatureAlgorithm",
    "Jwts": "io.jsonwebtoken.Jwts",
    "JWSAlgorithm": "com.nimbusds.jose.JWSAlgorithm",
    "JWEAlgorithm": "com.nimbusds.jose.JWEAlgorithm",
    "RSASSASigner": "com.nimbusds.jose.crypto.RSASSASigner",
    "RSASSAVerifier": "com.nimbusds.jose.crypto.RSASSAVerifier",
    "ECDSASigner": "com.nimbusds.jose.crypto.ECDSASigner",
    "ECDSAVerifier": "com.nimbusds.jose.crypto.ECDSAVerifier",
    "Ed25519Signer": "com.nimbusds.jose.crypto.Ed25519Signer",
    "Ed25519Verifier": "com.nimbusds.jose.crypto.Ed25519Verifier",
    "RSAEncrypter": "com.nimbusds.jose.crypto.RSAEncrypter",
    "RSADecrypter": "com.nimbusds.jose.crypto.RSADecrypter",
    "ECDHEncrypter": "com.nimbusds.jose.crypto.ECDHEncrypter",
    "ECDHDecrypter": "com.nimbusds.jose.crypto.ECDHDecrypter",
    "RSAKeyGenerator": "com.nimbusds.jose.jwk.gen.RSAKeyGenerator",
    "ECKeyGenerator": "com.nimbusds.jose.jwk.gen.ECKeyGenerator",
    "TlsVersion": "okhttp3.TlsVersion",
    "ConnectionSpec": "okhttp3.ConnectionSpec",
    "KeyProperties": "android.security.keystore.KeyProperties",
    # BouncyCastle
    "MD5Digest": "org.bouncycastle.crypto.digests.MD5Digest",
    "MD4Digest": "org.bouncycastle.crypto.digests.MD4Digest",
    "SHA1Digest": "org.bouncycastle.crypto.digests.SHA1Digest",
    "SHA224Digest": "org.bouncycastle.crypto.digests.SHA224Digest",
    "DESEngine": "org.bouncycastle.crypto.engines.DESEngine",
    "DESedeEngine": "org.bouncycastle.crypto.engines.DESedeEngine",
    "RC4Engine": "org.bouncycastle.crypto.engines.RC4Engine",
    "BlowfishEngine": "org.bouncycastle.crypto.engines.BlowfishEngine",
    "RSAEngine": "org.bouncycastle.crypto.engines.RSAEngine",
    "RSAKeyPairGenerator": "org.bouncycastle.crypto.generators.RSAKeyPairGenerator",
    "ECKeyPairGenerator": "org.bouncycastle.crypto.generators.ECKeyPairGenerator",
    "DSASigner": "org.bouncycastle.crypto.signers.DSASigner",
    "DSAKeyPairGenerator": "org.bouncycastle.crypto.generators.DSAKeyPairGenerator",
    "Ed25519KeyPairGenerator": "org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator",
    "Ed448Signer": "org.bouncycastle.crypto.signers.Ed448Signer",
    "ECDHBasicAgreement": "org.bouncycastle.crypto.agreement.ECDHBasicAgreement",
    "X25519Agreement": "org.bouncycastle.crypto.agreement.X25519Agreement",
    "X448Agreement": "org.bouncycastle.crypto.agreement.X448Agreement",
    "DHBasicAgreement": "org.bouncycastle.crypto.agreement.DHBasicAgreement",
    "DHKeyPairGenerator": "org.bouncycastle.crypto.generators.DHKeyPairGenerator",
}

# Packages implicitly available in Java/Kotlin without explicit import.
_IMPLICIT_PKGS = {"java.lang", "kotlin", "kotlin.random"}

# Exact FQN / prefix patterns for APIs whose algorithm is fixed by the symbol itself.
_REFERENCES: list[tuple[re.Pattern[str], str]] = [(re.compile(p), a) for p, a in [
    # Apache Commons Codec DigestUtils
    (r"^org\.apache\.commons\.codec\.digest\.DigestUtils\.(?:md5|md5Hex|getMd5Digest)$", "MD5"),
    (r"^org\.apache\.commons\.codec\.digest\.DigestUtils\.(?:sha1|sha1Hex|sha|shaHex|getSha1Digest|getShaDigest)$", "SHA-1"),
    # Guava Hashing
    (r"^com\.google\.common\.hash\.Hashing\.md5$", "MD5"),
    (r"^com\.google\.common\.hash\.Hashing\.sha1$", "SHA-1"),
    # Spring Security weak password encoders
    (r"^org\.springframework\.security\.crypto\.password\.Md4PasswordEncoder$", "MD5"),
    (r"^org\.springframework\.security\.crypto\.password\.StandardPasswordEncoder$", "SHA-1"),
    (r"^org\.springframework\.security\.crypto\.password\.MessageDigestPasswordEncoder$", "Weak-KDF"),
    # Auth0 java-jwt Algorithm
    (r"^com\.auth0\.jwt\.algorithms\.Algorithm\.RSA(?:256|384|512)$", "JWT-RS256"),
    (r"^com\.auth0\.jwt\.algorithms\.Algorithm\.ECDSA(?:256|384|512)$", "JWT-ES256"),
    # JJWT SignatureAlgorithm / Jwts.SIG
    (r"^io\.jsonwebtoken\.SignatureAlgorithm\.(?:RS|PS)(?:256|384|512)$", "JWT-RS256"),
    (r"^io\.jsonwebtoken\.SignatureAlgorithm\.ES(?:256|384|512)$", "JWT-ES256"),
    (r"^io\.jsonwebtoken\.SignatureAlgorithm\.EdDSA$", "Ed25519"),
    (r"^io\.jsonwebtoken\.Jwts\.SIG\.(?:RS|PS)(?:256|384|512)$", "JWT-RS256"),
    (r"^io\.jsonwebtoken\.Jwts\.SIG\.ES(?:256|384|512)$", "JWT-ES256"),
    (r"^io\.jsonwebtoken\.Jwts\.SIG\.EdDSA$", "Ed25519"),
    # Nimbus JOSE+JWT
    (r"^com\.nimbusds\.jose\.JWSAlgorithm\.(?:RS|PS)(?:256|384|512)$", "JWT-RS256"),
    (r"^com\.nimbusds\.jose\.JWSAlgorithm\.ES(?:256K?|384|512)$", "JWT-ES256"),
    (r"^com\.nimbusds\.jose\.JWSAlgorithm\.EdDSA$", "Ed25519"),
    (r"^com\.nimbusds\.jose\.JWEAlgorithm\.RSA(?:_OAEP(?:_256|_384|_512)?|1_5)$", "RSA"),
    (r"^com\.nimbusds\.jose\.JWEAlgorithm\.ECDH_ES", "ECDH"),
    (r"^com\.nimbusds\.jose\.crypto\.RSASSA(?:Signer|Verifier)$", "JWT-RS256"),
    (r"^com\.nimbusds\.jose\.crypto\.ECDSA(?:Signer|Verifier)$", "JWT-ES256"),
    (r"^com\.nimbusds\.jose\.crypto\.Ed25519(?:Signer|Verifier)$", "Ed25519"),
    (r"^com\.nimbusds\.jose\.crypto\.RSA(?:Encrypter|Decrypter)$", "RSA"),
    (r"^com\.nimbusds\.jose\.crypto\.ECDH(?:Encrypter|Decrypter)$", "ECDH"),
    (r"^com\.nimbusds\.jose\.jwk\.gen\.RSAKeyGenerator$", "RSA"),
    (r"^com\.nimbusds\.jose\.jwk\.gen\.ECKeyGenerator$", "ECDSA"),
    # BouncyCastle
    (r"^org\.bouncycastle\.crypto\.digests\.MD[45]Digest$", "MD5"),
    (r"^org\.bouncycastle\.crypto\.digests\.SHA1Digest$", "SHA-1"),
    (r"^org\.bouncycastle\.crypto\.digests\.SHA224Digest$", "SHA-224"),
    (r"^org\.bouncycastle\.crypto\.engines\.DESEngine$", "DES"),
    (r"^org\.bouncycastle\.crypto\.engines\.DESedeEngine$", "3DES"),
    (r"^org\.bouncycastle\.crypto\.engines\.RC4Engine$", "RC4"),
    (r"^org\.bouncycastle\.crypto\.engines\.BlowfishEngine$", "Blowfish"),
    (r"^org\.bouncycastle\.crypto\.engines\.RSAEngine$", "RSA"),
    (r"^org\.bouncycastle\.crypto\.generators\.RSAKeyPairGenerator$", "RSA"),
    (r"^org\.bouncycastle\.crypto\.signers\.ECDSASigner$", "ECDSA"),
    (r"^org\.bouncycastle\.crypto\.generators\.ECKeyPairGenerator$", "ECDSA"),
    (r"^org\.bouncycastle\.crypto\.signers\.DSASigner$", "DSA"),
    (r"^org\.bouncycastle\.crypto\.generators\.DSAKeyPairGenerator$", "DSA"),
    (r"^org\.bouncycastle\.crypto\.signers\.Ed(?:25519|448)Signer$", "Ed25519"),
    (r"^org\.bouncycastle\.crypto\.generators\.Ed25519KeyPairGenerator$", "Ed25519"),
    (r"^org\.bouncycastle\.crypto\.agreement\.ECDHBasicAgreement$", "ECDH"),
    (r"^org\.bouncycastle\.crypto\.agreement\.X(?:25519|448)Agreement$", "ECDH"),
    (r"^org\.bouncycastle\.crypto\.agreement\.DHBasicAgreement$", "DH"),
    (r"^org\.bouncycastle\.crypto\.generators\.DHKeyPairGenerator$", "DH"),
    # OkHttp TlsVersion
    (r"^okhttp3\.TlsVersion\.(?:SSL_3_0|TLS_1_0|TLS_1_1)$", "TLS-Legacy"),
    (r"^okhttp3\.TlsVersion\.TLS_1_2$", "TLS-1.2"),
    # Android KeyProperties
    (r"^android\.security\.keystore\.KeyProperties\.KEY_ALGORITHM_RSA$", "RSA"),
    (r"^android\.security\.keystore\.KeyProperties\.KEY_ALGORITHM_EC$", "ECDSA"),
    (r"^android\.security\.keystore\.KeyProperties\.KEY_ALGORITHM_3DES$", "3DES"),
    (r"^android\.security\.keystore\.KeyProperties\.BLOCK_MODE_ECB$", "AES-ECB"),
    (r"^android\.security\.keystore\.KeyProperties\.DIGEST_MD5$", "MD5"),
    (r"^android\.security\.keystore\.KeyProperties\.DIGEST_SHA1$", "SHA-1"),
]]

_FAST_DIGEST_NAMES = {"sha-224", "sha224", "sha-256", "sha256", "sha-384", "sha384", "sha-512", "sha512",
                      "sha3-256", "sha3-384", "sha3-512"}
_DIGESTUTILS_FAST = {"sha256", "sha256Hex", "sha384", "sha384Hex", "sha512", "sha512Hex"}
_WEAK_CIPHER_SUITE_RE = re.compile(r"(?:_RC4_|_DES_|_3DES_|_DES40_|_NULL_|_EXPORT_|_MD5$)", re.IGNORECASE)
_WRAPPER_NODES = {
    "binary_expression", "parenthesized_expression", "cast_expression", "as_expression",
    "ternary_expression", "if_expression", "array_creation_expression", "array_initializer",
    "string_literal", "multiline_string_literal", "interpolation", "postfix_expression",
    "non_null_expression", "annotated_expression",
}
_VALUE_WRAPPERS = {
    "toString", "valueOf", "toHexString", "toLong", "toInt", "toByteArray", "abs", "floor",
    "round", "substring", "take", "format", "encodeToString", "toUpperCase", "toLowerCase",
    "uppercase", "lowercase", "String", "append", "nextBytes",
}


# ----------------------------------------------------------------------------- classifiers

def _dedup(items: list[str]) -> list[str]:
    out: list[str] = []
    for item in items:
        if item and item not in out:
            out.append(item)
    return out


def jca_digest_algos(name: str) -> list[str]:
    """Weak hashes in a JCA MessageDigest name (MD2/MD4/MD5, SHA/SHA-1/SHA1, SHA-224)."""
    n = name.strip().upper().replace("_", "-")
    if n in {"MD2", "MD4", "MD5"}:
        return ["MD5"]
    if n in {"SHA", "SHA-1", "SHA1"}:
        return ["SHA-1"]
    if n in {"SHA-224", "SHA224"}:
        return ["SHA-224"]
    return []


def jca_cipher_algos(transformation: str) -> list[str]:
    """Algorithms in a JCA Cipher transformation: `alg` or `alg/mode/padding`."""
    parts = [p.strip() for p in transformation.split("/")]
    if not parts or not parts[0]:
        return []
    alg = parts[0].upper()
    mode = parts[1].upper() if len(parts) > 1 else ""
    padding = parts[2].upper() if len(parts) > 2 else ""

    if alg.startswith("PBEWITH"):
        out = []
        if "MD2" in alg or "MD4" in alg or "MD5" in alg:
            out.append("MD5")
        if "SHA1" in alg or "SHA-1" in alg:
            out.append("SHA-1")
        if "DESEDE" in alg or "TRIPLEDES" in alg or "3DES" in alg:
            out.append("3DES")
        elif "DES" in alg:
            out.append("DES")
        if "RC4" in alg or "ARCFOUR" in alg:
            out.append("RC4")
        return _dedup(out)

    if alg.startswith(("DESEDE", "TRIPLEDES", "3DES")):
        return ["3DES"]
    if alg == "DES" or alg.startswith("DES_"):
        return ["DES"]
    if alg.startswith(("RC4", "ARCFOUR")):
        return ["RC4"]
    if alg.startswith("BLOWFISH"):
        return ["Blowfish"]
    if alg == "RSA":
        # RSA/ECB/PKCS1Padding is standard JCA naming for RSA, NOT AES-ECB.
        out = ["RSA"]
        if re.search(r"OAEPWITHSHA-?1", padding):
            out.append("SHA-1")
        if re.search(r"MD5", padding):
            out.append("MD5")
        return out
    if alg == "AES" or alg.startswith("AES_") or alg.startswith("AES-"):
        out = []
        if mode in {"", "ECB"}:
            out.append("AES-ECB")
        if re.match(r"^AES[_-]128\b", alg):
            out.append("AES-128")
        return out
    return []


def jca_signature_algos(name: str) -> list[str]:
    """Algorithms in a JCA Signature name (SHA1withRSA, SHA256withECDSA, Ed25519, ...)."""
    n = name.strip().upper().replace("_", "-")
    out = []
    if re.search(r"^MD[245]WITH", n):
        out.append("MD5")
    elif re.search(r"^SHA-?1WITH", n):
        out.append("SHA-1")
    elif re.search(r"^SHA-?224WITH", n):
        out.append("SHA-224")

    if "WITHRSA" in n or "RSASSA-PSS" in n or n == "RSA":
        out.append("RSA-Signature")
    elif "WITHECDSA" in n or n == "ECDSA":
        out.append("ECDSA")
    elif re.search(r"WITHDSA\b", n) or n == "DSA":
        out.append("DSA")
    elif n in {"ED25519", "ED448", "EDDSA"}:
        out.append("Ed25519")
    return _dedup(out)


def jca_keypair_algos(name: str) -> list[str]:
    """Algorithms in KeyPairGenerator / KeyFactory.getInstance(alg)."""
    n = name.strip().upper().replace("_", "-")
    return {
        "RSA": ["RSA"],
        "RSASSA-PSS": ["RSA-Signature"],
        "EC": ["ECDSA"],
        "ECDSA": ["ECDSA"],
        "DSA": ["DSA"],
        "DH": ["DH"],
        "DIFFIEHELLMAN": ["DH"],
        "ED25519": ["Ed25519"],
        "ED448": ["Ed25519"],
        "EDDSA": ["Ed25519"],
        "X25519": ["ECDH"],
        "X448": ["ECDH"],
        "XDH": ["ECDH"],
        "ECDH": ["ECDH"],
    }.get(n, [])


def jca_key_agreement_algos(name: str) -> list[str]:
    n = name.strip().upper().replace("_", "-")
    if n in {"ECDH", "X25519", "X448", "XDH"}:
        return ["ECDH"]
    if n in {"DH", "DIFFIEHELLMAN"}:
        return ["DH"]
    return []


def jca_key_generator_algos(name: str) -> list[str]:
    n = name.strip().upper().replace("_", "-")
    if n == "DES":
        return ["DES"]
    if n in {"DESEDE", "TRIPLEDES", "3DES"}:
        return ["3DES"]
    if n in {"RC4", "ARCFOUR"}:
        return ["RC4"]
    if n == "BLOWFISH":
        return ["Blowfish"]
    if n in {"HMACMD5", "HMAC-MD5"}:
        return ["MD5"]
    return []


def jca_tls_algos(protocol: str) -> list[str]:
    p = protocol.strip().upper()
    if p in {"SSL", "SSLV2", "SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1"}:
        return ["TLS-Legacy"]
    if p == "TLSV1.2":
        return ["TLS-1.2"]
    return []


def jca_curve_algos(curve: str) -> list[str]:
    c = curve.strip().lower()
    if (c in {"secp256r1", "secp384r1", "secp521r1", "secp256k1", "prime256v1", "p-256", "p-384", "p-521"}
            or c.startswith("brainpoolp")):
        return ["ECDSA"]
    return []


def jws_algos(name: str) -> list[str]:
    u = name.strip().upper()
    if re.fullmatch(r"(?:RS|PS|RSA)(?:256|384|512)", u):
        return ["JWT-RS256"]
    if re.fullmatch(r"(?:ES|ECDSA)(?:256K?|384|512)", u):
        return ["JWT-ES256"]
    if u in {"EDDSA", "ED25519", "ED448"}:
        return ["Ed25519"]
    return []


def _sensitive(name: str) -> bool:
    return bool(SENSITIVE_NAME.search(name)) and name.strip("_").lower() not in {"key", "keys"}


def _is_password_expr(text: str) -> bool:
    for word in re.findall(r"[A-Za-z_]\w*", text):
        if PASSWORD_NAME.search(word) and not NOT_PASSWORD_NAME.search(word):
            return True
    return False


# ----------------------------------------------------------------------------- analysis

@dataclass
class JvmAnalysis:
    hits: list[tuple[int, int, str, str, str]] = field(default_factory=list)
    quiet: list[tuple[int, int, frozenset[str] | None, str]] = field(default_factory=list)
    line_starts: list[int] = field(default_factory=list)

    def quiet_reason(self, line: int, col: int, line_text: str, algorithm: str) -> str | None:
        if not self.quiet or not 0 < line <= len(self.line_starts):
            return None
        pos = self.line_starts[line - 1] + len(line_text[:col].encode("utf-8", "replace"))
        for start, end, algos, why in self.quiet:
            if start <= pos < end and (algos is None or algorithm in algos):
                return why
        return None


def analyze(text: str, path: str, language: str) -> JvmAnalysis | None:
    """Analyse a Java/Kotlin file, or None when Tree-sitter isn't installed or nothing matches."""
    if not _PREFILTER.search(text):
        return None
    grammar = parsers.grammar_for(language, path)
    if not parsers.available(grammar):
        return None
    source = text.encode("utf-8", "replace")
    tree = parsers.parse(grammar, source)
    if tree is None:
        return None
    return _Analyzer(text, source, tree, language).run()


_BINDERS = {"method_declaration", "constructor_declaration", "function_declaration", "secondary_constructor",
            "lambda_expression", "lambda_literal", "annotated_lambda", "enhanced_for_statement", "for_statement",
            "catch_clause", "class_declaration", "record_declaration", "primary_constructor", "anonymous_function"}


class _Analyzer:
    def __init__(self, text: str, source: bytes, tree: Any, language: str):
        self.source = source
        self.tree = tree
        self.is_kotlin = language == "kotlin"
        self.line_starts = [0]
        for line in text.splitlines(keepends=True):
            self.line_starts.append(self.line_starts[-1] + len(line.encode("utf-8", "replace")))
        self.line_starts.pop()
        self.out = JvmAnalysis(line_starts=self.line_starts)
        self.seen: set[tuple[int, str]] = set()

        self.imports: dict[str, str] = {}          # local name -> FQN
        self.wildcards: set[str] = set()           # package or class prefixes from `import pkg.*`
        self.local_types: set[str] = set()         # classes/objects/interfaces declared in this file
        self.decls: dict[str, Any] = {}            # simple or Class.NAME -> value node
        self.declared: Counter[str] = Counter()    # declarations + assignments per name
        self.enum_values: dict[str, str] = {}      # EnumName.MEMBER -> string value
        self.var_types: dict[tuple[int, str], str] = {}        # (scope, var) -> resolved class FQN
        self.var_init_alg: dict[tuple[int, str], tuple[str, str]] = {}  # (scope, var) -> ("keygen"|"digest", alg)
        self.scoped_decls: list[tuple[int, str, Any]] = []     # (scope, var, val_node) for init tracking
        self.scoped_declared: Counter[tuple[int, str]] = Counter()
        self.params: set[tuple[int, str]] = set()  # (method scope, name): parameters hide same-named values
        self.current_type_stack: list[str] = []
        self._resolving: set[str] = set()

    # ------------------------------------------------------------------ basics

    def text(self, node: Any) -> str:
        return self.source[node.start_byte:node.end_byte].decode("utf-8", "replace")

    def line_of(self, byte: int) -> int:
        return bisect.bisect_right(self.line_starts, byte)

    def add(self, evidence: Any, algorithm: str, rule: str, shown: Any, note: str = "") -> None:
        line = self.line_of(evidence.start_byte)
        if (line, algorithm) in self.seen:
            return
        self.seen.add((line, algorithm))
        matched = self.text(shown).split("\n", 1)[0].strip()[:160]
        self.out.hits.append((line, line, algorithm, rule, matched + (f"  [{note}]" if note else "")))

    def quiet(self, node: Any, why: str, algos: frozenset[str] | None = None) -> None:
        self.out.quiet.append((node.start_byte, node.end_byte, algos, why))

    def quiet_strings(self, node: Any, why: str, algos: frozenset[str] | None = None) -> None:
        """Mark string literal fragments inside `node` (never code inside Kotlin `${...}` interpolations)."""
        if node is None:
            return
        t = node.type
        if t == "value_argument":
            for c in node.named_children:
                self.quiet_strings(c, why, algos)
            return
        if t in {"string_literal", "multiline_string_literal"}:
            has_interp = any(c.type == "interpolation" for c in node.named_children)
            if not has_interp:
                self.quiet(node, why, algos)
            else:
                for c in node.named_children:
                    if c.type in {"string_content", "string_fragment", "multiline_string_fragment"}:
                        self.quiet(c, why, algos)
            return
        if t in {"binary_expression", "parenthesized_expression", "cast_expression", "as_expression",
                 "array_initializer", "element_value_array_initializer", "array_creation_expression",
                 "annotation_argument_list", "value_arguments"}:
            for c in node.named_children:
                if c.type not in {"type_identifier", "user_type", "dimensions"}:
                    self.quiet_strings(c, why, algos)
            return
        if t in {"ternary_expression", "if_expression"}:
            if t == "ternary_expression":
                self.quiet_strings(node.child_by_field_name("consequence"), why, algos)
                self.quiet_strings(node.child_by_field_name("alternative"), why, algos)
            else:
                for c in node.named_children:
                    if c != node.child_by_field_name("condition"):
                        self.quiet_strings(c, why, algos)

    def note(self, arg: Any, value: Any) -> str:
        if arg is None:
            return ""
        if arg.type in {"string_literal", "multiline_string_literal", "decimal_integer_literal", "number_literal"}:
            return ""
        return f"{self.text(arg)[:60]} = {value!r}"[:120]

    # ------------------------------------------------------------------ AST helpers

    def string_value(self, node: Any) -> str | None:
        if node is None or node.type not in {"string_literal", "multiline_string_literal"}:
            return None
        parts: list[str] = []
        for c in node.named_children:
            if c.type == "interpolation":
                return None
            if c.type in {"string_fragment", "multiline_string_fragment", "string_content"}:
                parts.append(self.text(c))
            elif c.type == "escape_sequence":
                raw = self.text(c)
                parts.append({"\\n": "\n", "\\t": "\t", "\\r": "\r", '\\"': '"', "\\'": "'", "\\\\": "\\"}.get(raw, raw))
        return "".join(parts)

    def unwrap_arg(self, node: Any) -> Any:
        if node is not None and node.type == "value_argument":
            # In Kotlin `name = expr`, the last named child is the expression.
            return node.named_children[-1] if node.named_children else None
        return node

    def call_args(self, node: Any) -> list[Any]:
        if node.type in {"method_invocation", "object_creation_expression"}:
            args = node.child_by_field_name("arguments")
            return [c for c in args.named_children if c.type != "comment"] if args is not None else []
        if node.type == "call_expression":
            va = next((c for c in node.named_children if c.type == "value_arguments"), None)
            return [self.unwrap_arg(c) for c in va.named_children if c.type == "value_argument"] if va else []
        return []

    def dotted_parts(self, node: Any) -> list[str] | None:
        if node is None:
            return None
        t = node.type
        if t in {"parenthesized_expression", "cast_expression", "as_expression", "postfix_expression"}:
            if t == "cast_expression":
                return self.dotted_parts(node.child_by_field_name("value"))
            if t == "as_expression":
                return self.dotted_parts(node.child_by_field_name("left"))
            return self.dotted_parts(node.named_children[0]) if node.named_children else None
        if t in {"identifier", "type_identifier"}:
            return [self.text(node)]
        if t == "scoped_identifier":
            s = self.dotted_parts(node.child_by_field_name("scope"))
            n = node.child_by_field_name("name")
            return [*s, self.text(n)] if s and n is not None else None
        if t == "scoped_type_identifier":
            kids = [c for c in node.named_children if c.type != "type_arguments"]
            if len(kids) >= 2:
                s = self.dotted_parts(kids[0])
                return [*s, self.text(kids[-1])] if s else None
        if t == "field_access":
            obj = self.dotted_parts(node.child_by_field_name("object"))
            fld = node.child_by_field_name("field")
            return [*obj, self.text(fld)] if obj and fld is not None else None
        if t == "navigation_expression":
            parts: list[str] = []
            for c in node.named_children:
                if c.type in {"identifier", "simple_identifier"}:
                    parts.append(self.text(c))
                elif c.type == "navigation_expression":
                    sub = self.dotted_parts(c)
                    if sub is None:
                        return None
                    parts.extend(sub)
                else:
                    return None
            return parts or None
        if t == "qualified_identifier":
            return [self.text(c) for c in node.named_children if c.type == "identifier"] or None
        if t == "user_type":
            return [self.text(c) for c in node.named_children if c.type == "identifier"] or None
        if t == "generic_type":
            first = node.named_children[0] if node.named_children else None
            return self.dotted_parts(first)
        if t == "this":
            return ["this"]
        return None

    def resolve_symbol(self, parts: list[str] | None) -> str | None:
        if not parts:
            return None
        first = parts[0]
        rest = parts[1:]
        if first in self.local_types:
            return None
        if first in self.imports:
            return ".".join([self.imports[first], *rest])
        # Already fully qualified?
        if len(parts) >= 2 and first in {"java", "javax", "org", "com", "io", "android", "okhttp3", "kotlin"}:
            return ".".join(parts)
        known = _KNOWN_CLASSES.get(first)
        if known:
            pkg = known.rsplit(".", 1)[0]
            if pkg in self.wildcards or pkg in _IMPLICIT_PKGS:
                return ".".join([known, *rest])
            # Also match wildcard imports on parent class (e.g. `import static ...Algorithm.*`).
            # Note: avoid resolving unimported JDK/lib names when a local var/param shadows them.
            if first in self.declared:
                return None
            # Still resolve JCA / standard library classes if the user wrote a static method call without
            # importing (Wait: only if not shadowed by a local type/var, matching tests with snippets!).
            return ".".join([known, *rest])
        # Static wildcard import: `import static com.auth0.jwt.algorithms.Algorithm.*;`
        for wc in self.wildcards:
            if wc.rsplit(".", 1)[-1] in _KNOWN_CLASSES:
                return ".".join([wc, *parts])
        return None

    def type_fqn(self, type_node: Any) -> str | None:
        if type_node is None:
            return None
        if type_node.type == "nullable_type":
            return self.type_fqn(type_node.named_children[0]) if type_node.named_children else None
        return self.resolve_symbol(self.dotted_parts(type_node))

    def _binary_op(self, node: Any) -> str:
        if self.is_kotlin:
            left = node.child_by_field_name("left")
            right = node.child_by_field_name("right")
            for c in node.children:
                if not c.is_named and left is not None and right is not None:
                    if left.end_byte <= c.start_byte and c.end_byte <= right.start_byte:
                        return self.text(c).strip()
            return ""
        op = node.child_by_field_name("operator")
        return self.text(op).strip() if op is not None else ""

    def value(self, node: Any, depth: int = 0) -> Any:
        if node is None or depth > _MAX_DEPTH:
            return _UNKNOWN
        node = self.unwrap_arg(node)
        t = node.type
        if t in {"string_literal", "multiline_string_literal"}:
            v = self.string_value(node)
            return _UNKNOWN if v is None else v
        if t in {"decimal_integer_literal", "number_literal"}:
            raw = self.text(node).replace("_", "").rstrip("lLuUfFdD")
            try:
                return int(raw, 0) if not re.search(r"[.eE]", raw) or raw.lower().startswith("0x") else int(float(raw))
            except ValueError:
                return _UNKNOWN
        if t in {"true", "false"}:
            return t == "true"
        if t == "null_literal":
            return None
        if t in {"parenthesized_expression", "postfix_expression"}:
            return self.value(node.named_children[0], depth + 1) if node.named_children else _UNKNOWN
        if t == "cast_expression":
            return self.value(node.child_by_field_name("value"), depth + 1)
        if t == "as_expression":
            return self.value(node.child_by_field_name("left"), depth + 1)
        if t == "identifier":
            name = self.text(node)
            if name == "null":
                return None
            if name == "true":
                return True
            if name == "false":
                return False
            if any((b, name) in self.params for b in self._binders(node)):
                return _UNKNOWN  # a parameter (method, lambda, loop, catch): its value comes from elsewhere
            scope = self._scope_id(node)
            if scope and not self.scoped_declared[(scope, name)] and not self.scoped_declared[(0, name)]:
                return _UNKNOWN  # only declared inside some other method
            return self._resolve_decl_value(name, depth + 1)
        if t in {"field_access", "navigation_expression"}:
            parts = self.dotted_parts(node)
            if parts:
                joined = ".".join(parts)
                if joined in self.enum_values:
                    return self.enum_values[joined]
                if len(parts) >= 2:
                    pair = f"{parts[-2]}.{parts[-1]}"
                    if pair in self.enum_values:
                        return self.enum_values[pair]
                    if parts[-2] == "Companion" and len(parts) >= 3:
                        val = self._resolve_decl_value(f"{parts[-3]}.{parts[-1]}", depth + 1)
                        if val is not _UNKNOWN:
                            return val
                    val = self._resolve_decl_value(pair, depth + 1)
                    if val is not _UNKNOWN:
                        return val
                    if parts[0] == "this":
                        return self._resolve_decl_value(parts[-1], depth + 1)
            return _UNKNOWN
        if t == "binary_expression":
            op = self._binary_op(node)
            left = self.value(node.child_by_field_name("left"), depth + 1)
            if op == "?:":
                return left if left is not _UNKNOWN and left is not None else self.value(
                    node.child_by_field_name("right"), depth + 1
                )
            right = self.value(node.child_by_field_name("right"), depth + 1)
            if op == "+" and isinstance(left, str) and isinstance(right, (str, int)):
                return left + str(right)
            if op == "+" and isinstance(left, int) and isinstance(right, int):
                return left + right
            return _UNKNOWN
        if t == "array_initializer":
            return [self.value(c, depth + 1) for c in node.named_children if c.type != "comment"]
        if t == "array_creation_expression":
            init = node.child_by_field_name("value")
            return self.value(init, depth + 1) if init is not None else _UNKNOWN
        if t == "array_access":
            arr = self.value(node.child_by_field_name("array"), depth + 1)
            idx = self.value(node.child_by_field_name("index"), depth + 1)
            if isinstance(arr, list) and isinstance(idx, int) and 0 <= idx < len(arr):
                return arr[idx]
            return _UNKNOWN
        if t == "call_expression":
            callee = node.named_children[0] if node.named_children else None
            cname = self.text(callee) if callee is not None and callee.type == "identifier" else ""
            if cname in {"arrayOf", "listOf", "mutableListOf", "setOf", "emptyArray"}:
                return [self.value(a, depth + 1) for a in self.call_args(node)]
        return _UNKNOWN

    def _resolve_decl_value(self, key: str, depth: int) -> Any:
        if key not in self.decls or key in self._resolving:
            return _UNKNOWN
        # Simple names must be single-assignment; scoped Class.CONST also tracks single assignment.
        simple = key.rsplit(".", 1)[-1]
        if self.declared[key] > 1 or (key == simple and self.declared[simple] != 1):
            return _UNKNOWN
        self._resolving.add(key)
        try:
            return self.value(self.decls[key], depth)
        finally:
            self._resolving.discard(key)

    # ------------------------------------------------------------------ collection pass

    def run(self) -> JvmAnalysis:
        calls: list[Any] = []
        refs: list[Any] = []
        self._walk(self.tree.root_node, calls, refs)

        # Second pass: resolve variable init metadata (KeyGenerator/MessageDigest/Random) per method scope.
        for scope, name, val_node in self.scoped_decls:
            if self.scoped_declared[(scope, name)] > 1:
                continue
            self._record_var_init(scope, name, val_node)

        for node in calls:
            self._on_call(node)
        for node in refs:
            self._on_standalone_ref(node)

        self.out.hits.sort()
        return self.out

    def _walk(self, node: Any, calls: list[Any], refs: list[Any]) -> None:
        t = node.type
        if t in {"line_comment", "block_comment", "comment"}:
            return

        if t in {"import_declaration", "import"}:
            self._on_import(node)
            return

        if t in {"class_declaration", "interface_declaration", "enum_declaration",
                 "object_declaration", "record_declaration"}:
            name_node = node.child_by_field_name("name")
            pushed = False
            if name_node is not None:
                cname = self.text(name_node)
                self.local_types.add(cname)
                self.current_type_stack.append(cname)
                pushed = True
            for c in node.children:
                self._walk(c, calls, refs)
            if pushed:
                self.current_type_stack.pop()
            return

        if t in {"formal_parameter", "spread_parameter", "catch_formal_parameter", "parameter", "class_parameter",
                 "lambda_parameters", "inferred_parameters", "enhanced_for_statement", "for_statement"}:
            self._on_parameter(node)
        elif t == "lambda_expression":  # Java `alg -> ...`: a bare identifier parameter
            prm = node.child_by_field_name("parameters")
            if prm is not None and prm.type == "identifier":
                self.params.add((node.start_byte, self.text(prm)))
        if t == "enum_constant":
            self._on_enum_constant(node)
        elif t == "enum_entry":
            self._on_enum_entry(node)
        elif t == "variable_declarator":
            self._on_java_declarator(node)
        elif t == "property_declaration":
            self._on_kotlin_property(node)
        elif t in {"assignment_expression", "assignment"}:
            left = node.child_by_field_name("left")
            if left is not None and left.type == "identifier":
                n = self.text(left)
                self.declared[n] += 1
                self.scoped_declared[(self._scope_id(node), n)] += 1
                if self.current_type_stack:
                    self.declared[f"{self.current_type_stack[-1]}.{n}"] += 1
        elif t == "annotation":
            self._on_annotation(node)
            return
        elif t in {"throw_statement", "throw_expression"}:
            for c in node.named_children:
                if c.type in {"object_creation_expression", "call_expression"}:
                    for a in self.call_args(c):
                        self.quiet_strings(a, "an exception message")
                else:
                    self.quiet_strings(c, "an exception message")
        elif t == "switch_label":
            for c in node.named_children:
                self.quiet_strings(c, "a switch case label (compared against)")
        elif t == "when_entry":
            for i, c in enumerate(node.children):
                if node.field_name_for_child(i) == "condition":
                    self.quiet_strings(c, "a when branch label (compared against)")
        elif t == "binary_expression":
            op = self._binary_op(node)
            if op in {"==", "!=", "===", "!=="}:
                for side in ("left", "right"):
                    child = node.child_by_field_name(side)
                    if child is not None and child.type in {"string_literal", "multiline_string_literal"}:
                        self.quiet_strings(child, "only compared against")
        elif t in {"method_invocation", "object_creation_expression", "call_expression"}:
            calls.append(node)
        elif t in {"field_access", "navigation_expression"}:
            refs.append(node)

        for c in node.children:
            self._walk(c, calls, refs)

    def _on_import(self, node: Any) -> None:
        if self.is_kotlin:
            qid = next((c for c in node.named_children if c.type == "qualified_identifier"), None)
            if qid is None:
                return
            full = self.text(qid)
            is_wildcard = any(not c.is_named and self.text(c) == "*" for c in node.children)
            if is_wildcard:
                self.wildcards.add(full)
                return
            alias = next((c for c in node.named_children if c.type == "identifier"), None)
            local = self.text(alias) if alias is not None else full.rsplit(".", 1)[-1]
            self.imports[local] = full
            return

        # Java import_declaration
        sid = next((c for c in node.named_children if c.type in {"scoped_identifier", "identifier"}), None)
        if sid is None:
            return
        full = self.text(sid)
        is_wildcard = any(c.type == "asterisk" for c in node.named_children)
        if is_wildcard:
            self.wildcards.add(full)
            return
        self.imports[full.rsplit(".", 1)[-1]] = full

    def _on_enum_constant(self, node: Any) -> None:
        if not self.current_type_stack:
            return
        name_node = node.child_by_field_name("name")
        args_node = node.child_by_field_name("arguments")
        if name_node is None or args_node is None:
            return
        first = next((c for c in args_node.named_children if c.type != "comment"), None)
        s = self.string_value(first)
        if s is not None:
            self.enum_values[f"{self.current_type_stack[-1]}.{self.text(name_node)}"] = s

    def _on_enum_entry(self, node: Any) -> None:
        if not self.current_type_stack:
            return
        ident = next((c for c in node.named_children if c.type == "identifier"), None)
        va = next((c for c in node.named_children if c.type == "value_arguments"), None)
        if ident is None or va is None:
            return
        first = next((self.unwrap_arg(c) for c in va.named_children if c.type == "value_argument"), None)
        s = self.string_value(first)
        if s is not None:
            self.enum_values[f"{self.current_type_stack[-1]}.{self.text(ident)}"] = s

    def _scope_id(self, node: Any) -> int:
        cur = node
        while cur is not None:
            if cur.type in {"method_declaration", "constructor_declaration", "function_declaration",
                            "secondary_constructor", "anonymous_initializer", "static_initializer"}:
                return cur.start_byte
            cur = cur.parent
        return 0

    def _lookup_var_type(self, node: Any, name: str) -> str | None:
        scope = self._scope_id(node)
        return self.var_types.get((scope, name)) or self.var_types.get((0, name))

    def _lookup_var_init_alg(self, node: Any, name: str) -> tuple[str, str] | None:
        scope = self._scope_id(node)
        return self.var_init_alg.get((scope, name)) or self.var_init_alg.get((0, name))

    def _on_java_declarator(self, node: Any) -> None:
        name_node = node.child_by_field_name("name")
        val_node = node.child_by_field_name("value")
        if name_node is None:
            return
        name = self.text(name_node)
        scope = self._scope_id(node)
        self.declared[name] += 1
        self.scoped_declared[(scope, name)] += 1
        parent = node.parent
        if parent is not None and parent.type in {"field_declaration", "local_variable_declaration"}:
            tnode = parent.child_by_field_name("type")
            fqn = self.type_fqn(tnode)
            if fqn:
                self.var_types[(scope, name)] = fqn
        if val_node is not None:
            self.decls[name] = val_node
            self.scoped_decls.append((scope, name, val_node))
            if parent is not None and parent.type in {"field_declaration", "constant_declaration"} and self.current_type_stack:
                scoped = f"{self.current_type_stack[-1]}.{name}"
                self.declared[scoped] += 1
                self.decls[scoped] = val_node

    def _binders(self, node: Any) -> list[int]:
        """Start bytes of the constructs around `node` that bind names: methods, lambdas, loops, catch, classes."""
        out, cur = [], node
        while cur is not None:
            if cur.type in _BINDERS:
                out.append(cur.start_byte)
            cur = cur.parent
        return out

    def _on_parameter(self, node: Any) -> None:
        """Method, constructor, lambda, catch and loop variables: names whose value isn't known here.
        Keyed by the construct that binds them, so a lambda's `alg` doesn't hide another function's."""
        binders = self._binders(node)
        scope = binders[0] if binders else 0
        if node.type == "for_statement" and not self.is_kotlin:
            return  # Java's classic for: its init is a local_variable_declaration, handled as a declarator
        names: list[str] = []
        named = node.child_by_field_name("name")
        if named is not None:
            names.append(self.text(named))
        elif node.type in {"lambda_parameters", "inferred_parameters"}:
            names += [self.text(c) for c in node.named_children if c.type == "identifier"]
            names += [self.text(i) for c in node.named_children if c.type == "variable_declaration"
                      for i in c.named_children if i.type in {"identifier", "simple_identifier"}]
        elif node.type == "for_statement":  # Kotlin: for (x in xs)
            names += [self.text(i) for c in node.named_children if c.type == "variable_declaration"
                      for i in c.named_children if i.type in {"identifier", "simple_identifier"}]
        else:
            ident = next((c for c in node.named_children if c.type in {"identifier", "simple_identifier"}), None)
            if ident is not None:
                names.append(self.text(ident))
        for name in names:
            self.params.add((scope, name))

    def _on_kotlin_property(self, node: Any) -> None:
        var_decl = next((c for c in node.named_children if c.type == "variable_declaration"), None)
        if var_decl is None:
            return
        ident = next((c for c in var_decl.named_children if c.type == "identifier"), None)
        if ident is None:
            return
        name = self.text(ident)
        scope = self._scope_id(node)
        self.declared[name] += 1
        self.scoped_declared[(scope, name)] += 1
        tnode = next((c for c in var_decl.named_children if c.type in {"user_type", "nullable_type"}), None)
        if tnode is not None:
            fqn = self.type_fqn(tnode)
            if fqn:
                self.var_types[(scope, name)] = fqn
        # Value node is the child after `=`.
        eq_seen = False
        val_node = None
        for c in node.children:
            if not c.is_named and self.text(c) == "=":
                eq_seen = True
            elif eq_seen and c.is_named:
                val_node = c
                break
        if val_node is not None:
            self.decls[name] = val_node
            self.scoped_decls.append((scope, name, val_node))
            if self.current_type_stack:
                scoped = f"{self.current_type_stack[-1]}.{name}"
                self.declared[scoped] += 1
                self.decls[scoped] = val_node

    def _record_var_init(self, scope: int, name: str, val_node: Any) -> None:
        if val_node.type == "object_creation_expression":
            fqn = self.type_fqn(val_node.child_by_field_name("type"))
            if fqn:
                self.var_types[(scope, name)] = fqn
            return
        if val_node.type in {"method_invocation", "call_expression"}:
            fqn = self._callee_fqn(val_node)
            if not fqn:
                return
            args = self.call_args(val_node)
            if fqn == "javax.crypto.KeyGenerator.getInstance" and args:
                v = self.value(args[0])
                if isinstance(v, str):
                    self.var_init_alg[(scope, name)] = ("keygen", v)
            elif fqn == "java.security.MessageDigest.getInstance" and args:
                v = self.value(args[0])
                if isinstance(v, str):
                    self.var_init_alg[(scope, name)] = ("digest", v)
            elif fqn == "java.util.Random":
                self.var_types[(scope, name)] = "java.util.Random"

    def _on_annotation(self, node: Any) -> None:
        if self.is_kotlin:
            ctor = next((c for c in node.named_children if c.type == "constructor_invocation"), None)
            if ctor is None:
                return
            ut = next((c for c in ctor.named_children if c.type == "user_type"), None)
            name = self.text(ut) if ut is not None else ""
            if name in _QUIET_ANNOTATIONS:
                va = next((c for c in ctor.named_children if c.type == "value_arguments"), None)
                if va is not None:
                    self.quiet_strings(va, "an annotation message")
            return
        name_node = node.child_by_field_name("name")
        args_node = node.child_by_field_name("arguments")
        if name_node is not None and args_node is not None and self.text(name_node) in _QUIET_ANNOTATIONS:
            self.quiet_strings(args_node, "an annotation message")

    # ------------------------------------------------------------------ call & ref analysis

    def _callee_parts(self, node: Any) -> tuple[list[str] | None, str]:
        """Returns (full dotted parts, method/constructor simple name)."""
        if node.type == "object_creation_expression":
            parts = self.dotted_parts(node.child_by_field_name("type"))
            return parts, (parts[-1] if parts else "")
        if node.type == "method_invocation":
            name_node = node.child_by_field_name("name")
            mname = self.text(name_node) if name_node is not None else ""
            obj = node.child_by_field_name("object")
            if obj is None:
                return [mname] if mname else None, mname
            oparts = self.dotted_parts(obj)
            if oparts is None:
                return None, mname
            return [*oparts, mname], mname
        if node.type == "call_expression":
            callee = node.named_children[0] if node.named_children else None
            parts = self.dotted_parts(callee)
            if parts:
                return parts, parts[-1]
            # Chained call: `foo().bar(...)` -> handle inner receiver separately.
            if callee is not None and callee.type == "navigation_expression" and len(callee.named_children) >= 2:
                mname = self.text(callee.named_children[-1])
                return None, mname
        return None, ""

    def _callee_fqn(self, node: Any) -> str | None:
        parts, mname = self._callee_parts(node)
        if not parts:
            return None
        # Static import of a method/constructor: `md5Hex(x)`
        if len(parts) == 1 and parts[0] in self.imports:
            return self.imports[parts[0]]
        # Instance method on a known variable type: `rng.nextInt()`
        if len(parts) == 2:
            vtype = self._lookup_var_type(node, parts[0])
            if vtype:
                return f"{vtype}.{parts[1]}"
        return self.resolve_symbol(parts)

    def _receiver_name(self, node: Any) -> str:
        if node.type == "method_invocation":
            obj = node.child_by_field_name("object")
            parts = self.dotted_parts(obj) if obj is not None else None
            return ".".join(parts) if parts else ""
        if node.type == "call_expression":
            callee = node.named_children[0] if node.named_children else None
            if callee is not None and callee.type == "navigation_expression" and len(callee.named_children) >= 2:
                parts = self.dotted_parts(callee.named_children[0])
                return ".".join(parts) if parts else ""
        return ""

    def _on_call(self, node: Any) -> None:
        args = self.call_args(node)
        parts, mname = self._callee_parts(node)
        recv = self._receiver_name(node)

        # Quieting: exception constructors, logging, string comparisons and membership checks.
        if node.type == "object_creation_expression" and _ERROR_CLASS_RE.search(mname):
            for a in args:
                self.quiet_strings(a, "an exception message")
            return
        if node.type == "call_expression" and mname and mname[0].isupper() and _ERROR_CLASS_RE.search(mname):
            for a in args:
                self.quiet_strings(a, "an exception message")
            return
        if mname in _COMPARE_METHODS:
            for a in args:
                self.quiet_strings(a, "only compared against")
            # `"RS256".equals(alg)`
            if node.type == "method_invocation":
                obj = node.child_by_field_name("object")
                if obj is not None and obj.type in {"string_literal", "multiline_string_literal"}:
                    self.quiet_strings(obj, "only compared against")
            elif node.type == "call_expression":
                callee = node.named_children[0] if node.named_children else None
                if callee is not None and callee.type == "navigation_expression":
                    first = callee.named_children[0] if callee.named_children else None
                    if first is not None and first.type in {"string_literal", "multiline_string_literal"}:
                        self.quiet_strings(first, "only compared against")
        if mname in _MEMBERSHIP_METHODS:
            for a in args:
                self.quiet_strings(a, "only compared against")
        if (mname.lower() in _LOG_CALLS and recv.lower() in _LOG_OBJECTS) or (
            self.is_kotlin and not recv and mname in _BARE_LOG_CALLS
        ):
            for a in args:
                self.quiet_strings(a, "a log message")
            return

        # Chained `MessageDigest.getInstance("SHA-256").digest(password.getBytes())`
        if mname in {"digest", "update"}:
            self._check_chained_digest(node, args)

        # Chained `ThreadLocalRandom.current().nextInt(...)`
        if mname.startswith("next") and self._is_thread_local_random_call(node):
            self._check_prng_sink(node)
            return

        fqn = self._callee_fqn(node)

        # Instance calls on tracked variables (`kg.init(128)`, `md.digest(pw)`, `rng.nextLong()`)
        if parts and len(parts) == 2:
            init_alg = self._lookup_var_init_alg(node, parts[0])
            if init_alg is not None:
                kind, alg = init_alg
                if kind == "keygen" and mname == "init" and args:
                    bits = self.value(args[0])
                    if alg.upper() == "AES" and bits == 128:
                        self.add(args[0], "AES-128", "jvm.jca.key_size", node, f"{parts[0]} initialized with 128 bits")
                elif kind == "digest" and mname in {"digest", "update"} and alg.lower().replace("_", "-") in _FAST_DIGEST_NAMES:
                    if args and _is_password_expr(self.text(args[0])):
                        self.add(node, "Weak-KDF", "jvm.fast_hash_password", node, f"{alg} of password")

        if fqn in {"java.lang.Math.random", "kotlin.random.Random.nextInt", "kotlin.random.Random.nextLong",
                   "kotlin.random.Random.nextBytes", "kotlin.random.Random.nextDouble",
                   "kotlin.random.Random.nextFloat", "kotlin.random.Random.nextBoolean"} or (
            fqn and fqn.startswith("java.util.Random.next")
        ) or (
            fqn and fqn.startswith("java.util.concurrent.ThreadLocalRandom.next")
        ):
            self._check_prng_sink(node)
            return

        # OkHttp / JSSE TLS protocol arrays: `setEnabledProtocols(arr)`, `tlsVersions(...)`, `setEnabledCipherSuites(arr)`
        if mname == "setEnabledProtocols" and args:
            self._check_tls_protocols(node, args)
            return
        if mname == "tlsVersions" and args:
            self._check_okhttp_tls(node, args)
            return
        if mname in {"setEnabledCipherSuites", "cipherSuites"} and args:
            self._check_cipher_suites(node, args)
            return

        if not fqn:
            return

        # JCA factories & specs
        self._on_known_call(fqn, node, args)
        self._on_reference(fqn, node)

    def _on_known_call(self, fqn: str, node: Any, args: list[Any]) -> None:
        if fqn == "java.security.MessageDigest.getInstance" and args:
            v = self.value(args[0])
            if isinstance(v, str):
                for algo in jca_digest_algos(v):
                    self.add(args[0], algo, "jvm.jca.digest", node, self.note(args[0], v))
        elif fqn == "javax.crypto.Cipher.getInstance" and args:
            v = self.value(args[0])
            if isinstance(v, str):
                algos = jca_cipher_algos(v)
                for algo in algos:
                    self.add(args[0], algo, "jvm.jca.cipher", node, self.note(args[0], v))
                if "RSA" in algos and "AES-ECB" not in algos:
                    self.quiet(args[0], "RSA/ECB is RSA, not AES-ECB", frozenset({"AES-ECB"}))
        elif fqn == "java.security.Signature.getInstance" and args:
            v = self.value(args[0])
            if isinstance(v, str):
                for algo in jca_signature_algos(v):
                    self.add(args[0], algo, "jvm.jca.signature", node, self.note(args[0], v))
        elif fqn in {"java.security.KeyPairGenerator.getInstance", "java.security.KeyFactory.getInstance"} and args:
            v = self.value(args[0])
            if isinstance(v, str):
                for algo in jca_keypair_algos(v):
                    self.add(args[0], algo, "jvm.jca.keypair", node, self.note(args[0], v))
        elif fqn == "javax.crypto.KeyAgreement.getInstance" and args:
            v = self.value(args[0])
            if isinstance(v, str):
                for algo in jca_key_agreement_algos(v):
                    self.add(args[0], algo, "jvm.jca.key_agreement", node, self.note(args[0], v))
        elif fqn == "javax.crypto.KeyGenerator.getInstance" and args:
            v = self.value(args[0])
            if isinstance(v, str):
                for algo in jca_key_generator_algos(v):
                    self.add(args[0], algo, "jvm.jca.key_generator", node, self.note(args[0], v))
        elif fqn == "javax.crypto.SecretKeyFactory.getInstance" and args:
            v = self.value(args[0])
            if isinstance(v, str):
                for algo in jca_cipher_algos(v):
                    self.add(args[0], algo, "jvm.jca.secret_key_factory", node, self.note(args[0], v))
        elif fqn == "javax.crypto.Mac.getInstance" and args:
            v = self.value(args[0])
            if isinstance(v, str):
                if v.strip().upper().replace("-", "") == "HMACSHA1":
                    self.quiet(args[0], "HMAC-SHA1 is still secure", frozenset({"SHA-1"}))
                elif "MD5" in v.upper():
                    self.add(args[0], "MD5", "jvm.jca.mac", node, self.note(args[0], v))
        elif fqn == "javax.net.ssl.SSLContext.getInstance" and args:
            v = self.value(args[0])
            if isinstance(v, str):
                algos = jca_tls_algos(v)
                for algo in algos:
                    self.add(args[0], algo, "jvm.jca.ssl_context", node, self.note(args[0], v))
                if not algos and v.strip().upper() in {"TLS", "TLSV1.3"}:
                    self.quiet(args[0], f"SSLContext {v!r} does not pin a legacy protocol",
                               frozenset({"TLS-Legacy", "TLS-1.2"}))
        elif fqn == "javax.crypto.spec.PBEKeySpec" and len(args) >= 3:
            it = self.value(args[2])
            if isinstance(it, int):
                if it < MIN_KDF_ITERATIONS:
                    self.add(args[2], "Weak-KDF", "jvm.jca.pbkdf2", node, self.note(args[2], it))
                else:
                    self.quiet(node, f"PBEKeySpec uses {it} iterations", frozenset({"Weak-KDF"}))
        elif fqn == "java.security.spec.ECGenParameterSpec" and args:
            v = self.value(args[0])
            if isinstance(v, str):
                for algo in jca_curve_algos(v):
                    self.add(args[0], algo, "jvm.jca.ec_curve", node, self.note(args[0], v))
        elif fqn.startswith("org.apache.commons.codec.digest.DigestUtils.") and args:
            method = fqn.rsplit(".", 1)[-1]
            if method in _DIGESTUTILS_FAST and _is_password_expr(self.text(args[0])):
                self.add(node, "Weak-KDF", "jvm.fast_hash_password", node, f"DigestUtils.{method} of password")
        elif fqn == "org.springframework.security.crypto.password.MessageDigestPasswordEncoder" and args:
            v = self.value(args[0])
            if isinstance(v, str):
                for algo in jca_digest_algos(v):
                    self.add(args[0], algo, "jvm.spring.password_encoder", node, self.note(args[0], v))
        elif fqn == "com.nimbusds.jose.JWSAlgorithm" and args:
            v = self.value(args[0])
            if isinstance(v, str):
                for algo in jws_algos(v):
                    self.add(args[0], algo, "jvm.nimbus.jws", node, self.note(args[0], v))

    def _on_reference(self, fqn: str, node: Any) -> None:
        for pattern, algo in _REFERENCES:
            if pattern.search(fqn):
                self.add(node, algo, "jvm.api", node)
                return

    def _on_standalone_ref(self, node: Any) -> None:
        parent = node.parent
        if parent is not None and parent.type in {"field_access", "navigation_expression"}:
            return
        if parent is not None and parent.type == "method_invocation" and parent.child_by_field_name("name") == node:
            return
        if parent is not None and parent.type == "call_expression" and parent.named_children and parent.named_children[0] == node:
            return
        parts = self.dotted_parts(node)
        fqn = self.resolve_symbol(parts)
        if fqn:
            self._on_reference(fqn, node)

    def _check_chained_digest(self, node: Any, args: list[Any]) -> None:
        if not args or not _is_password_expr(self.text(args[0])):
            return
        recv_call = None
        if node.type == "method_invocation":
            recv_call = node.child_by_field_name("object")
        elif node.type == "call_expression":
            callee = node.named_children[0] if node.named_children else None
            if callee is not None and callee.type == "navigation_expression" and callee.named_children:
                recv_call = callee.named_children[0]
        if recv_call is not None and recv_call.type in {"method_invocation", "call_expression"}:
            if self._callee_fqn(recv_call) == "java.security.MessageDigest.getInstance":
                rargs = self.call_args(recv_call)
                v = self.value(rargs[0]) if rargs else _UNKNOWN
                if isinstance(v, str) and v.lower().replace("_", "-") in _FAST_DIGEST_NAMES:
                    self.add(node, "Weak-KDF", "jvm.fast_hash_password", node, f"{v} of password")

    def _check_tls_protocols(self, node: Any, args: list[Any]) -> None:
        val = self.value(args[0])
        items = val if isinstance(val, list) else [val] if isinstance(val, str) else []
        strs = [s for s in items if isinstance(s, str)]
        if not strs:
            return
        upper = {s.upper() for s in strs}
        legacy = [s for s in strs if jca_tls_algos(s) == ["TLS-Legacy"]]
        if legacy:
            self.add(args[0], "TLS-Legacy", "jvm.tls.protocols", node, f"protocols = {strs!r}")
        elif "TLSV1.2" in upper and "TLSV1.3" not in upper:
            self.add(args[0], "TLS-1.2", "jvm.tls.protocols", node, f"protocols = {strs!r}")
        elif "TLSV1.3" in upper:
            self.quiet(args[0], "TLSv1.3 is enabled", frozenset({"TLS-Legacy", "TLS-1.2"}))

    def _check_okhttp_tls(self, node: Any, args: list[Any]) -> None:
        for arg in args:
            parts = self.dotted_parts(arg)
            fqn = self.resolve_symbol(parts) if parts else None
            if fqn:
                self._on_reference(fqn, arg)

    def _check_cipher_suites(self, node: Any, args: list[Any]) -> None:
        for arg in args:
            val = self.value(arg)
            items = val if isinstance(val, list) else [val] if isinstance(val, str) else []
            for s in items:
                if isinstance(s, str) and _WEAK_CIPHER_SUITE_RE.search(s):
                    u = s.upper()
                    algo = ("RC4" if "_RC4_" in u else "3DES" if "_3DES_" in u
                            else "DES" if "_DES_" in u or "_DES40_" in u else "RC4")
                    self.add(arg, algo, "jvm.tls.ciphers", node, s)

    def _is_thread_local_random_call(self, node: Any) -> bool:
        recv = None
        if node.type == "method_invocation":
            recv = node.child_by_field_name("object")
        elif node.type == "call_expression":
            callee = node.named_children[0] if node.named_children else None
            if callee is not None and callee.type == "navigation_expression" and callee.named_children:
                recv = callee.named_children[0]
        return (recv is not None and recv.type in {"method_invocation", "call_expression"}
                and self._callee_fqn(recv) == "java.util.concurrent.ThreadLocalRandom.current")

    # ------------------------------------------------------------------ PRNG sink tracking

    def _check_prng_sink(self, call: Any) -> None:
        found = self._prng_sink(call)
        if found is None:
            return
        sink = found
        if _sensitive(sink):
            self.add(call, "Weak-PRNG", "jvm.random_secret", call, f"goes to {sink}")

    def _prng_sink(self, call: Any) -> str | None:
        node = call
        for _ in range(12):
            parent = node.parent
            if parent is None:
                return None
            t = parent.type
            if t in _WRAPPER_NODES:
                node = parent
                continue
            if t in {"field_access", "navigation_expression"} and parent.named_children and parent.named_children[0] == node:
                node = parent
                continue
            if t == "method_invocation" and parent.child_by_field_name("object") == node:
                name_node = parent.child_by_field_name("name")
                if name_node is not None and self.text(name_node) in _VALUE_WRAPPERS:
                    node = parent
                    continue
                return None
            if t == "call_expression":
                callee = parent.named_children[0] if parent.named_children else None
                if callee == node:
                    node = parent
                    continue
                cname = self.text(callee.named_children[-1]) if (
                    callee is not None and callee.type == "navigation_expression" and callee.named_children
                ) else (self.text(callee) if callee is not None else "")
                if cname in _VALUE_WRAPPERS:
                    node = parent
                    continue
                return None
            if t == "value_argument":
                node = parent
                continue
            if t in {"argument_list", "value_arguments"}:
                outer = parent.parent
                if outer is not None and outer.type in {"method_invocation", "call_expression"}:
                    _, mname = self._callee_parts(outer)
                    if mname in _VALUE_WRAPPERS:
                        node = outer
                        continue
                return None
            if t == "variable_declarator":
                target = parent.child_by_field_name("name")
                return self.text(target) if target is not None else None
            if t == "property_declaration":
                vd = next((c for c in parent.named_children if c.type == "variable_declaration"), None)
                ident = next((c for c in vd.named_children if c.type == "identifier"), None) if vd else None
                return self.text(ident) if ident is not None else None
            if t in {"assignment_expression", "assignment"}:
                left = parent.child_by_field_name("left")
                return self.text(left) if left is not None else None
            if t in {"return_statement", "return_expression"}:
                return self._enclosing_method_name(parent)
            return None
        return None

    def _enclosing_method_name(self, node: Any) -> str | None:
        while node is not None:
            if node.type in {"method_declaration", "function_declaration"}:
                name_node = node.child_by_field_name("name")
                return self.text(name_node) if name_node is not None else None
            node = node.parent
        return None
