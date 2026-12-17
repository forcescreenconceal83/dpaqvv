# free signals: https://194-242-56-10.sslip.io/m/gh
"""PQC detection rules: algorithm catalog + regex patterns per language.

Aligned with the Cryptography Target Matrix (blueprint Step 3):
  Asymmetric KEX (RSA/DH/ECDH)       -> ML-KEM-768 / X25519MLKEM768      Tier 2
  Signatures/JWT (RSA/ECDSA/DSA)      -> ML-DSA-65 / SLH-DSA               Tier 2
  Symmetric & TLS (DES/3DES/RC4/...)  -> AES-256-GCM, TLS 1.3 + hybrid     Tier 1
  Hashes & passwords (MD5/SHA-1/...)  -> SHA-256/384, Argon2id/bcrypt      Tier 1
SHA-256+ and git commit hashes are intentionally NOT flagged (Q&A Precision Rule 2).
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field


@dataclass(frozen=True)
class AlgoInfo:
    algorithm: str
    category: str            # asymmetric_kex | signature | symmetric | tls | hash | prng
    fix_tier: str            # tier_1_auto | tier_2_review
    recommended_target: str
    standard_ref: str
    vulnerability: float     # 0-10 base quantum/classical vulnerability
    severity: str            # critical | high | medium | low
    quantum_threat: str      # shor | grover | classical
    # CycloneDX 1.6 hints
    primitive: str
    crypto_functions: tuple[str, ...]
    classical_bits: int
    nist_quantum_level: int = 0


ALGOS: dict[str, AlgoInfo] = {
    "RSA": AlgoInfo("RSA", "asymmetric_kex", "tier_2_review", "ML-KEM-768 (FIPS 203) / X25519MLKEM768 hybrid",
                    "NIST FIPS 203; NIST IR 8547", 9.5, "critical", "shor", "pke", ("encrypt", "decrypt", "keygen"), 112),
    "RSA-Signature": AlgoInfo("RSA-Signature", "signature", "tier_2_review", "ML-DSA-65 (FIPS 204)",
                              "NIST FIPS 204; NIST IR 8547", 9.0, "critical", "shor", "signature", ("sign", "verify"), 112),
    "ECDSA": AlgoInfo("ECDSA", "signature", "tier_2_review", "ML-DSA-65 (FIPS 204)",
                      "NIST FIPS 204; NIST IR 8547", 9.0, "critical", "shor", "signature", ("sign", "verify", "keygen"), 128),
    "DSA": AlgoInfo("DSA", "signature", "tier_2_review", "ML-DSA-65 (FIPS 204)",
                    "NIST FIPS 204; FIPS 186-5 (DSA withdrawn)", 9.5, "critical", "shor", "signature", ("sign", "verify"), 112),
    "Ed25519": AlgoInfo("Ed25519", "signature", "tier_2_review", "ML-DSA-65 (FIPS 204) or hybrid Ed25519+ML-DSA",
                        "NIST FIPS 204; NIST IR 8547", 8.0, "high", "shor", "signature", ("sign", "verify"), 128),
    "ECDH": AlgoInfo("ECDH", "asymmetric_kex", "tier_2_review", "X25519MLKEM768 hybrid / ML-KEM-768 (FIPS 203)",
                     "NIST FIPS 203; NIST IR 8547", 9.0, "critical", "shor", "key-agree", ("keygen",), 128),
    "DH": AlgoInfo("DH", "asymmetric_kex", "tier_2_review", "ML-KEM-768 (FIPS 203)",
                   "NIST FIPS 203; NIST IR 8547", 9.0, "critical", "shor", "key-agree", ("keygen",), 112),
    "JWT-RS256": AlgoInfo("JWT-RS256", "signature", "tier_2_review", "ML-DSA-65 JWS (draft-ietf-cose-dilithium)",
                          "NIST FIPS 204; RFC 7518", 9.0, "critical", "shor", "signature", ("sign", "verify"), 112),
    "JWT-ES256": AlgoInfo("JWT-ES256", "signature", "tier_2_review", "ML-DSA-65 JWS (draft-ietf-cose-dilithium)",
                          "NIST FIPS 204; RFC 7518", 9.0, "critical", "shor", "signature", ("sign", "verify"), 128),
    "DES": AlgoInfo("DES", "symmetric", "tier_1_auto", "AES-256-GCM", "NIST SP 800-131A Rev.2",
                    10.0, "critical", "classical", "block-cipher", ("encrypt", "decrypt"), 56),
    "3DES": AlgoInfo("3DES", "symmetric", "tier_1_auto", "AES-256-GCM", "NIST SP 800-131A Rev.2; SP 800-67 (withdrawn 2024)",
                     9.0, "high", "classical", "block-cipher", ("encrypt", "decrypt"), 112),
    "RC4": AlgoInfo("RC4", "symmetric", "tier_1_auto", "AES-256-GCM", "RFC 7465; NIST SP 800-131A",
                    10.0, "critical", "classical", "stream-cipher", ("encrypt", "decrypt"), 0),
    "Blowfish": AlgoInfo("Blowfish", "symmetric", "tier_1_auto", "AES-256-GCM", "NIST SP 800-131A",
                         8.0, "high", "classical", "block-cipher", ("encrypt", "decrypt"), 64),
    "AES-128": AlgoInfo("AES-128", "symmetric", "tier_1_auto", "AES-256-GCM", "CNSA 2.0; NIST IR 8547 (Grover)",
                        5.0, "medium", "grover", "block-cipher", ("encrypt", "decrypt"), 128, 1),
    "AES-ECB": AlgoInfo("AES-ECB", "symmetric", "tier_1_auto", "AES-256-GCM", "NIST SP 800-38A/38D",
                        7.0, "high", "classical", "block-cipher", ("encrypt", "decrypt"), 128, 1),
    "MD5": AlgoInfo("MD5", "hash", "tier_1_auto", "SHA-256 (or Argon2id/bcrypt for passwords)", "RFC 6151; NIST SP 800-131A",
                    9.0, "high", "classical", "hash", ("digest",), 0),
    "SHA-1": AlgoInfo("SHA-1", "hash", "tier_1_auto", "SHA-256 / SHA-384", "NIST SP 800-131A Rev.2; NIST SHA-1 retirement 2030",
                      8.0, "high", "classical", "hash", ("digest",), 63),
    "SHA-224": AlgoInfo("SHA-224", "hash", "tier_1_auto", "SHA-384", "CNSA 2.0", 4.0, "low", "grover", "hash", ("digest",), 112),
    "Weak-PRNG": AlgoInfo("Weak-PRNG", "prng", "tier_1_auto", "secrets / crypto.randomBytes (CSPRNG)", "NIST SP 800-90A",
                          7.0, "high", "classical", "drbg", ("generate",), 0),
    "Weak-KDF": AlgoInfo("Weak-KDF", "hash", "tier_1_auto", "Argon2id / bcrypt / PBKDF2-SHA256 (600k iters)",
                         "OWASP Password Storage; NIST SP 800-132", 7.0, "high", "classical", "kdf", ("keyderive",), 0),
    "TLS-Legacy": AlgoInfo("TLS-Legacy", "tls", "tier_1_auto", "TLS 1.3 + X25519MLKEM768", "RFC 8996; NIST SP 800-52 Rev.2",
                           8.0, "high", "classical", "other", ("other",), 0),
    "TLS-1.2": AlgoInfo("TLS-1.2", "tls", "tier_1_auto", "TLS 1.3 + X25519MLKEM768", "NIST SP 800-52 Rev.2; NIST IR 8547",
                        6.0, "medium", "shor", "other", ("other",), 128),
}


@dataclass(frozen=True)
class RegexRule:
    rule_id: str
    algorithm: str
    pattern: re.Pattern[str]
    languages: frozenset[str] = field(default_factory=frozenset)  # empty = all
    confidence: float = 0.8
    unless: re.Pattern[str] | None = None   # skip the line if this also matches it
    check: Callable[[str, re.Match[str], str], bool] | None = None  # (line, match, language) -> keep?
    requires: tuple[str, ...] = ()          # fast prefilter: skip files containing none of these strings


def _r(rule_id: str, algorithm: str, pattern: str, languages: set[str] | None = None,
       confidence: float = 0.8, flags: int = re.IGNORECASE, unless: str | None = None,
       check: Callable[[str, re.Match[str], str], bool] | None = None,
       requires: tuple[str, ...] = ()) -> RegexRule:
    return RegexRule(rule_id, algorithm, re.compile(pattern, flags), frozenset(languages or ()), confidence,
                     re.compile(unless, re.IGNORECASE) if unless else None, check, requires)


# ---------------------------------------------------------------- PBKDF2 iteration count

MIN_KDF_ITERATIONS = 10_000
_ITER_KEYWORD = re.compile(r"^(?:iterations?|iter|count|rounds|c)\s*[=:]\s*(.+)$", re.IGNORECASE)
_INT_LITERAL = re.compile(r"^\d+(?:_\d+)*$")  # int() accepts the underscores


def call_args(line: str, open_paren: int) -> list[str]:
    """Top-level arguments of the call whose `(` is at `open_paren`, as far as this line goes."""
    args, depth, current, quote = [], 0, [], None
    for ch in line[open_paren + 1:]:
        if quote:
            current.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in "'\"`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif ch == "," and depth == 0:
            args.append("".join(current).strip())
            current = []
            continue
        current.append(ch)
    tail = "".join(current).strip()
    if tail:
        args.append(tail)
    return args


def pbkdf2_iterations(line: str, match: re.Match[str], language: str) -> int | None:
    """The iteration count passed to a PBKDF2 call on this line, if it is a number literal.

    Keyword arguments win (`iterations=`, `count=`...). Otherwise the position depends on the API:
    Python's hashlib.pbkdf2_hmac(name, password, salt, iterations) and PyCryptodome's
    PBKDF2(password, salt, dkLen, count) take it 4th; Node's pbkdf2(password, salt, iterations, ...),
    Java's PBEKeySpec(password, salt, iterations, ...) and Go's pbkdf2.Key(...) take it 3rd.
    """
    args = call_args(line, match.end() - 1)
    value = None
    for arg in args:
        kw = _ITER_KEYWORD.match(arg)
        if kw:
            value = kw.group(1).strip()
            break
    else:
        index = 3 if language == "python" else 2
        if len(args) > index and not re.match(r"^\w+\s*=", args[index]):
            value = args[index]
    if value is None or not _INT_LITERAL.match(value):
        return None
    return int(value)


_OTHER_OBJECT = re.compile(r"[\w$.]$")


def _node_sign_call(line: str, match: re.Match[str], language: str) -> bool:
    """createSign( / createVerify( from Node's crypto, not a method of some other object (jws.createSign)."""
    if not match.group(0).lower().startswith("create"):
        return True
    before = line[:match.start()]
    return before.endswith("crypto.") or not _OTHER_OBJECT.search(before)


def _weak_kdf(line: str, match: re.Match[str], language: str) -> bool:
    iterations = pbkdf2_iterations(line, match, language)
    return iterations is not None and iterations < MIN_KDF_ITERATIONS


CODE = {"python", "javascript", "typescript", "java", "kotlin", "go", "csharp", "c", "cpp", "php", "ruby"}
JS = {"javascript", "typescript"}
JVM = {"java", "kotlin"}
CONFIG = {"config", "yaml", "json", "xml", "properties", "nginx", "toml", "ini", "env", "dockerfile", "terraform"}

# The COSE patterns have no literal prefix, so they're slow on big files: skip files without these.
_COSE = ("COSE", "AlgorithmID", "alg:", "alg :", "alg\":", "alg\" :", "alg':", "alg' :")

REGEX_RULES: list[RegexRule] = [
    # ---------------- hashes
    _r("hash.md5", "MD5", r"""(?:\bmd5\s*\(|createHash\(\s*['"]md5['"]|MessageDigest\.getInstance\(\s*"MD5"|\bmd5\.(?:New|Sum)\b|hashlib\.md5|['"]md5['"]\s*\)|\bMD5\.Create\(|Digest::MD5|\bmd5_hex\b|CryptoJS\.MD5|\bDigestUtils\.md5(?:Hex)?\(|['"`](?:RSA-)?MD5WithRSA(?:Encryption)?['"`]|['"`]RSA-MD5['"`]|\b(?:EVP_md5|MD5_Init|CC_MD5)\s*\()""", CODE, 0.9),
    _r("hash.sha1", "SHA-1", r"""(?:\bsha1\s*\(|createHash\(\s*['"]sha-?1['"]|MessageDigest\.getInstance\(\s*"SHA-?1"|\bsha1\.(?:New|Sum)\b|hashlib\.sha1|['"]sha-?1['"]\s*[,)]|\bSHA1\.Create\(|Digest::SHA1|CryptoJS\.SHA1|\bDigestUtils\.sha1?(?:Hex)?\(|['"`](?:RSA|ECDSA|DSA)-SHA1['"`]|\b(?:EVP_sha1|SHA1_Init|CC_SHA1)\s*\()""", CODE, 0.85,
       unless=r"hmac"),  # HMAC-SHA1 is still secure: SHA-1 collisions don't break HMAC
    _r("hash.sha224", "SHA-224", r"""(?:hashlib\.sha224|createHash\(\s*['"]sha224['"]|"SHA-224"|sha256\.New224|\bEVP_sha224\s*\()""", CODE, 0.8),
    # ---------------- symmetric
    _r("hash.django_md5", "MD5", r"""(?:Unsalted)?MD5PasswordHasher""", None, 0.9, 0),
    _r("hash.django_sha1", "SHA-1", r"""(?:Unsalted)?SHA1PasswordHasher""", None, 0.9, 0),
    _r("sym.des", "DES", r"""(?:\bDES\.new\(|Cipher\.getInstance\(\s*"DES[/"]|createCipheriv\(\s*['"]des(?:-(?:cbc|ecb))?['"]|\bdes\.NewCipher\b|\b(?:EVP_des_(?:ecb|cbc|cfb|ofb)|DES_ecb_encrypt|DES_ncbc_encrypt)\s*\()""", CODE, 0.9),
    _r("sym.3des", "3DES", r"""(?:\bDES3\.new\(|TripleDES|\bdes\.NewTripleDESCipher\b|DESede|['"]des-ede3-cbc['"]|['"]3des['"]|\bEVP_des_ede3?(?:_cbc|_ecb)?\s*\()""", CODE, 0.9),
    _r("sym.rc4", "RC4", r"""(?:\bARC4\.new\(|algorithms\.ARC4|['"](?:rc4|arcfour)['"]|\brc4\.NewCipher\b|Cipher\.getInstance\(\s*"(?:RC4|ARCFOUR)"|\b(?:EVP_rc4|RC4_set_key)\s*\()""", None, 0.9),
    _r("sym.blowfish", "Blowfish", r"""(?:\bBlowfish\.new\(|algorithms\.Blowfish|['"]bf-cbc['"]|Cipher\.getInstance\(\s*"Blowfish|\b(?:EVP_bf_(?:ecb|cbc|cfb|ofb)|BF_set_key)\s*\()""", CODE, 0.85),
    _r("sym.aes_ecb", "AES-ECB", r"""(?:AES\.MODE_ECB|modes\.ECB\(|['"]aes-\d{3}-ecb['"]|Cipher\.getInstance\(\s*"AES(?:/ECB[^"]*)?"\s*\)|\bEVP_aes_(?:128|192|256)_ecb\s*\()""", CODE, 0.85),
    _r("sym.aes128", "AES-128", r"""(?:['"]aes-?128-(?:cbc|gcm|ctr|cfb|ofb)['"]|\bAES_128\b|aes128|\bEVP_aes_128_(?:cbc|gcm|ctr|cfb|ofb)\s*\()""", CODE, 0.6),
    # ---------------- asymmetric / signatures
    _r("asym.rsa_gen", "RSA", r"""(?:rsa\.generate_private_key|RSA\.generate\(|generateKeyPair(?:Sync)?\(\s*['"]rsa['"]|KeyPairGenerator\.getInstance\(\s*"RSA"|\brsa\.GenerateKey\b|new\s+RSACryptoServiceProvider|RSA\.importKey|PKCS1_OAEP|PKCS1_v1_5|padding\.OAEP|publicEncrypt\(|privateDecrypt\(|\b(?:RSA_generate_key(?:_ex)?\s*\(|EVP_PKEY_RSA\b))""", CODE, 0.9,
       unless=r"COSEAlgorithm\w*\.RSASSA_PKCS1"),  # a passkey algorithm name: reported by cose.rsa
    _r("asym.rsa_sign", "RSA-Signature", r"""(?:SHA(?:1|224|256|384|512)withRSA\b|MD5withRSA\b|\brsa\.SignPKCS1v15\b|\brsa\.SignPSS\b|padding\.PSS\(|pkcs1_15\.new|\bcreate(?:Sign|Verify)\(|\bcrypto\.(?:sign|verify)\()""", CODE, 0.85,
       check=_node_sign_call),
    _r("asym.ecdsa", "ECDSA", r"""(?:ec\.generate_private_key|\bECDSA\b|\becdsa\.(?:GenerateKey|Sign|SignASN1)\b|KeyPairGenerator\.getInstance\(\s*"EC"|generateKeyPair(?:Sync)?\(\s*['"]ec['"]|SHA(?:1|224|256|384|512)withECDSA\b|\bSECP(?:256[KR]1|384R1|521R1)\b|prime(?:192|239|256)v1|\bP-(?:256|384|521)\b|\bbrainpoolP\d+[rt]1\b|elliptic\.P(?:256|384|521)\(\)|\b(?:EC_KEY_new_by_curve_name|ECDSA_sign|ECDSA_do_sign)\s*\()""", CODE, 0.85),
    _r("asym.dsa", "DSA", r"""(?:dsa\.generate_private_key|\bDSA\.generate\(|KeyPairGenerator\.getInstance\(\s*"DSA"|generateKeyPair(?:Sync)?\(\s*['"]dsa['"]|SHA\d+withDSA|\b(?:DSA_generate_(?:parameters(?:_ex)?|key)\s*\(|EVP_PKEY_DSA\b))""", CODE, 0.9),
    _r("asym.ed25519", "Ed25519", r"""(?:Ed25519PrivateKey|\bed25519\.(?:GenerateKey|Sign)\b|generateKeyPair(?:Sync)?\(\s*['"]ed25519['"]|\bEVP_PKEY_ED25519\b)""", CODE, 0.75),
    _r("asym.ecdh", "ECDH", r"""(?:\bECDH\b|createECDH\(|ec\.ECDH\(\)|X25519PrivateKey|\becdh\.P256\(\)|KeyAgreement\.getInstance\(\s*"ECDH"|\bEVP_PKEY_X25519\b)""", CODE, 0.85),
    _r("asym.dh", "DH", r"""(?:\bdh\.generate_parameters|createDiffieHellman\(|getDiffieHellman\(|KeyAgreement\.getInstance\(\s*"DH"|(?<!EC)DiffieHellman|\b(?:DH_generate_(?:parameters(?:_ex)?|key)\s*\(|EVP_PKEY_DH\b))""", CODE, 0.85),
    # ---------------- XML Signature / XML Encryption algorithm URIs (SAML, WS-Security, XAdES)
    _r("xmldsig.rsa", "RSA-Signature", r"""(?:xmldsig(?:-more|11)?#(?:rsa-(?:sha\d+|ripemd160|md5)|sha\d+-rsa-MGF1)|xmldsig-more#rsa-pss)""", None, 0.85, requires=("xmldsig",)),
    _r("xmldsig.ecdsa", "ECDSA", r"""xmldsig(?:-more|11)?#ecdsa-(?:sha\d+|ripemd160)""", None, 0.85, requires=("xmldsig",)),
    _r("xmldsig.dsa", "DSA", r"""xmldsig(?:11)?#dsa-sha\d+""", None, 0.85, requires=("xmldsig",)),
    _r("xmldsig.sha1", "SHA-1", r"""xmldsig(?:-more)?#(?:(?:rsa|ecdsa|dsa)-)?sha1\b""", None, 0.85, requires=("xmldsig",)),
    _r("xmldsig.md5", "MD5", r"""xmldsig-more#(?:rsa-)?md5\b""", None, 0.85, requires=("xmldsig",)),
    _r("xmlenc.rsa", "RSA", r"""xmlenc(?:11)?#rsa-(?:1_5|oaep(?:-mgf1p)?)\b""", None, 0.85, requires=("xmlenc",)),
    _r("xmlenc.dh", "DH", r"""xmlenc(?:11)?#dh(?:-es)?\b""", None, 0.85, requires=("xmlenc",)),
    _r("xmlenc.ecdh", "ECDH", r"""xmlenc11#ECDH-ES\b""", None, 0.85, requires=("xmlenc",)),
    _r("xmlenc.3des", "3DES", r"""xmlenc#(?:kw-)?tripledes(?:-cbc)?\b""", None, 0.85, requires=("xmlenc",)),
    # ---------------- JWT
    _r("jwt.rs256", "JWT-RS256", r"""['"](?:RS|PS)(?:256|384|512)['"]""", CODE | {"json", "yaml", "env", "properties"}, 0.85),
    _r("jwt.es256", "JWT-ES256", r"""['"]ES(?:256|384|512)['"]""", CODE | {"json", "yaml", "env", "properties"}, 0.85),
    _r("jwt.yaml_rs256", "JWT-RS256", r"""^[ \t]*(?i:[\w.-]*alg(?:orithm)?)[ \t]*:[ \t]*(?:RS|PS)(?:256|384|512)(?:[ \t]+#.*)?[ \t]*$""", {"yaml"}, 0.85, re.MULTILINE),
    _r("jwt.yaml_es256", "JWT-ES256", r"""^[ \t]*(?i:[\w.-]*alg(?:orithm)?)[ \t]*:[ \t]*ES(?:256|384|512)(?:[ \t]+#.*)?[ \t]*$""", {"yaml"}, 0.85, re.MULTILINE),
    # ---------------- WebAuthn / passkeys: COSE algorithm identifiers (RFC 9053)
    # Named constants (SimpleWebAuthn COSEALG, py_webauthn / java-webauthn COSEAlgorithmIdentifier) or the
    # raw numbers in pubKeyCredParams / supportedAlgorithmIDs: -7/-35/-36 ECDSA, -8 EdDSA, -257.. RSA.
    _r("cose.ecdsa", "ECDSA", r"""(?:\b(?:COSEALG|COSEAlgorithmIdentifier|COSEAlgorithm)\.(?:ES(?:256|384|512)K?|ECDSA_SHA_\d+)\b|\balg['"]?\s*:\s*-(?:7|35|36|47)\b|AlgorithmIDs?['"]?\s*[:=]\s*\[[^\]\n]*-(?:7|35|36|47)\b)""", CODE | {"json", "yaml"}, 0.85, 0,
       requires=_COSE),
    _r("cose.eddsa", "Ed25519", r"""(?:\b(?:COSEALG|COSEAlgorithmIdentifier|COSEAlgorithm)\.(?:EdDSA|EDDSA|Ed25519)\b|\balg['"]?\s*:\s*-(?:8|19)\b|AlgorithmIDs?['"]?\s*[:=]\s*\[[^\]\n]*-(?:8|19)\b)""", CODE | {"json", "yaml"}, 0.85, 0,
       requires=_COSE),
    _r("cose.rsa", "RSA-Signature", r"""(?:\b(?:COSEALG|COSEAlgorithmIdentifier|COSEAlgorithm)\.(?:RS|PS)(?:1|256|384|512)\b|\b(?:COSEAlgorithmIdentifier|COSEAlgorithm)\.RSASSA_\w+|\balg['"]?\s*:\s*-(?:257|258|259|37|38|39|65535)\b|AlgorithmIDs?['"]?\s*[:=]\s*\[[^\]\n]*-(?:257|258|259|37|38|39|65535)\b)""", CODE | {"json", "yaml"}, 0.85, 0,
       requires=_COSE),
    # ---------------- PRNG / KDF
    _r("prng.math_random", "Weak-PRNG", r"""Math\.random\(\)\s*\.toString\(\s*36\s*\)|(?:token|secret|password|salt|nonce|otp|session|key)\w*\s*[:=]\s*[^;\n]*Math\.random\(""", JS, 0.7),
    _r("prng.java_random", "Weak-PRNG", r"""new\s+java\.util\.Random\(|new\s+Random\(\)""", JVM, 0.55),
    _r("prng.py_random", "Weak-PRNG", r"""(?:token|secret|password|salt|nonce|otp|session|key)\w*\s*=\s*[^\n]*\brandom\.(?:random|randint|choice|choices|getrandbits)\(""", {"python"}, 0.75),
    # A fast hash (built for speed, so cheap to brute-force) applied to a password. MD5/SHA-1 already
    # have their own rules; Python is handled by the AST (py.fast_hash_password).
    _r("kdf.fast_hash_password", "Weak-KDF", r"""(?:createHash\(\s*['"]sha-?(?:224|256|384|512|3-\d+)['"]\s*\)\s*\.update\(\s*[\w.]*(?:passw|passphrase|pwd)|\bsha(?:256|512)\.Sum(?:224|256|384|512)?\(\s*\[\]byte\(\s*[\w.]*(?:passw|passphrase|pwd)|DigestUtils\.sha(?:256|384|512)Hex\(\s*[\w.]*(?:passw|passphrase|pwd)|CryptoJS\.SHA(?:256|384|512|3)\(\s*[\w.]*(?:passw|passphrase|pwd))""", CODE, 0.75),
    _r("kdf.low_iter", "Weak-KDF", r"""(?:\bpbkdf2\w*|\bpbkdf2\.Key|\bPBEKeySpec)\s*\(""", CODE, 0.6,
       check=_weak_kdf),
    # ---------------- key material
    _r("pem.rsa_key", "RSA", r"""-----BEGIN RSA (?:PRIVATE|PUBLIC) KEY-----""", None, 0.9, 0),
    _r("pem.ec_key", "ECDSA", r"""-----BEGIN EC PRIVATE KEY-----""", None, 0.9, 0),
    _r("pem.dsa_key", "DSA", r"""-----BEGIN DSA PRIVATE KEY-----""", None, 0.9, 0),
    # ---------------- TLS / configs
    _r("tls.legacy_proto", "TLS-Legacy", r"""(?:PROTOCOL_TLSv1(?:_1)?\b|PROTOCOL_SSLv[23]|TLSv1(?:\.1)?_method|ssl_protocols[^;\n]*\b(?:SSLv3|TLSv1(?:\.1)?)(?![.\d])|minVersion\s*[:=]\s*['"]TLSv1(?:\.1)?['"]|secureProtocol\s*[:=]\s*['"](?:TLSv1|SSLv3)|tls\.Version(?:SSL30|TLS1[01])\b|\bSSLv3\b|"TLSv1(?:\.1)?"|\b(?:SSLv[23]_(?:client|server)?_?method|TLSv1(?:_1)?_(?:client|server)_method|SSL3_VERSION|TLS1_VERSION|TLS1_1_VERSION)\b)""", None, 0.85),
    _r("tls.12_max", "TLS-1.2", r"""(?:maxVersion\s*[:=]\s*['"]TLSv1\.2['"]|MaxVersion:\s*tls\.VersionTLS12|ssl_protocols\s+TLSv1\.2\s*;|PROTOCOL_TLSv1_2\b|\bSSL(?:_CTX)?_set_max_proto_version\([^,\n]+,\s*TLS1_2_VERSION\b)""", None, 0.7),
    _r("tls.weak_cipher", "RC4", r"""ssl_ciphers[^;\n]*(?:RC4|DES|3DES|MD5|NULL|EXPORT)""", {"nginx"}, 0.8),
]

# Low-confidence "mention" rules (comments, docs strings, variable names). Deliberately noisy:
# the AI analyst is expected to dismiss most of them as false positives with evidence.
MENTION_RULES: list[RegexRule] = [
    _r("mention.md5", "MD5", r"\bMD5\b", CODE, 0.3, 0),
    _r("mention.sha1", "SHA-1", r"\bSHA-?1\b", CODE, 0.3, 0, unless=r"hmac"),
    _r("mention.rsa", "RSA", r"\bRSA\b", CODE, 0.3, 0),
    _r("mention.des", "DES", r"\b(?:3?DES)\b", CODE, 0.25, 0),
]

# Python-specific AST call detection: dotted-call suffix -> algorithm
PY_CALLS: dict[str, str] = {
    "hashlib.md5": "MD5",
    "hashlib.sha1": "SHA-1",
    "hashlib.sha224": "SHA-224",
    "MD5.new": "MD5",
    "SHA.new": "SHA-1",
    "SHA1.new": "SHA-1",
    "DES.new": "DES",
    "DES3.new": "3DES",
    "ARC4.new": "RC4",
    "Blowfish.new": "Blowfish",
    "algorithms.TripleDES": "3DES",
    "algorithms.ARC4": "RC4",
    "algorithms.Blowfish": "Blowfish",
    "modes.ECB": "AES-ECB",
    "rsa.generate_private_key": "RSA",
    "RSA.generate": "RSA",
    "RSA.importKey": "RSA",
    "RSA.import_key": "RSA",
    "PKCS1_OAEP.new": "RSA",
    "PKCS1_v1_5.new": "RSA",
    "pkcs1_15.new": "RSA-Signature",
    "padding.PSS": "RSA-Signature",
    "ec.generate_private_key": "ECDSA",
    "ec.ECDH": "ECDH",
    "DSA.generate": "DSA",
    "dsa.generate_private_key": "DSA",
    "dh.generate_parameters": "DH",
    "X25519PrivateKey.generate": "ECDH",
    "Ed25519PrivateKey.generate": "Ed25519",
    "make_password": "",  # resolved via hasher kwarg; ignored unless weak hasher
}
PY_HASHLIB_NEW = {"md5": "MD5", "sha1": "SHA-1", "sha-1": "SHA-1", "sha224": "SHA-224", "md4": "MD5"}
PY_ATTRS = {"PROTOCOL_TLSv1": "TLS-Legacy", "PROTOCOL_TLSv1_1": "TLS-Legacy", "PROTOCOL_SSLv23": "TLS-Legacy",
            "PROTOCOL_SSLv3": "TLS-Legacy", "PROTOCOL_SSLv2": "TLS-Legacy", "MODE_ECB": "AES-ECB"}
PY_WEAK_HASHERS = {"MD5PasswordHasher": "MD5", "UnsaltedMD5PasswordHasher": "MD5",
                   "SHA1PasswordHasher": "SHA-1", "UnsaltedSHA1PasswordHasher": "SHA-1"}
PY_RANDOM_FUNCS = {"random", "randint", "choice", "choices", "getrandbits", "randrange", "sample"}
# Fast hashes: fine for checksums, too fast for passwords (MD5/SHA-1 are reported as weak hashes anyway).
PY_FAST_HASHES = {"sha224", "sha256", "sha384", "sha512", "sha3_224", "sha3_256", "sha3_384", "sha3_512",
                  "blake2b", "blake2s"}
PASSWORD_NAME = re.compile(r"(passw|passphrase|\bpwd\b|^pwd|pwd$)", re.IGNORECASE)
# ...but not values derived from a password flow that are fine to hash fast (random reset tokens, links).
NOT_PASSWORD_NAME = re.compile(r"(reset|token|url|link|hash|salt)", re.IGNORECASE)
SENSITIVE_NAME = re.compile(r"(token|secret|passw|salt|nonce|otp|session|api_?key|csrf|reset|key)", re.I)
