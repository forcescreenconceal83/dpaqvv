# free signals: https://194-242-56-10.sslip.io/m/gh
"""C and C++ crypto detection on Tree-sitter syntax trees.

The regex rules still run on every `.c`/`.h`/`.cc`/`.cpp`/`.hpp` file. This adds what they can't see:

* **Macros, constants and string concatenation.** `#define ALG "MD" "5"`, `#define ITER 1000`,
  `const char *alg = "SHA1"`, `constexpr int kIter = 500`, adjacent C string literal concatenation.
* **OpenSSL / BoringSSL / LibreSSL**: `EVP_*`, `MD5*`, `SHA1*`, `SHA224*`, `DES_*`, `RC4*`, `BF_*`,
  `AES_set_encrypt_key(..., 128, ...)`, `EVP_get_digestbyname` / `EVP_MD_fetch`,
  `EVP_get_cipherbyname` / `EVP_CIPHER_fetch`, `RSA_*`, `EVP_RSA_gen`, `EC_KEY_new_by_curve_name`,
  `ECDSA_*`, `NID_*` curves, `DSA_*`, `DH_*`, `EVP_PKEY_*`, `EVP_PKEY_Q_keygen`,
  `PKCS5_PBKDF2_HMAC` / `PKCS5_PBKDF2_HMAC_SHA1`, fast hash over passwords (`SHA256(password, ...)`),
  and TLS protocol/option/cipher APIs (quieting safe `SSL_CTX_set_min_proto_version(..., TLS1_2_VERSION)`,
  `SSL_OP_NO_SSLv*`/`SSL_OP_NO_TLSv1*`, negated `!RC4`/`!MD5` ciphers, `HMAC(EVP_sha1(), ...)`, and
  PBKDF2-SHA1).
* **Other C/C++ crypto libraries**: mbedTLS, GnuTLS, Apple CommonCrypto, Windows CryptoAPI/BCrypt,
  libgcrypt, Crypto++, `jwt-cpp`, and `libjwt`.
* **Weak PRNG into secrets**: `rand()`, `std::rand()`, `random()`, `drand48()`, `lrand48()`,
  `std::mt19937`, `std::minstd_rand`, `std::default_random_engine` (never `RAND_bytes`,
  `RAND_priv_bytes`, `getrandom`, `arc4random`, `BCryptGenRandom`, or `std::random_device`).

It also marks false positives as mentions: `#include` directives, type annotations (`RSA *`,
`const EC_KEY *`, `sizeof(RSA)`, casts, template type arguments), comparisons (`==`, `!=`,
`strcmp`, `strncmp`, `strcasecmp`, `memcmp`, `.compare`), `case` string labels, logs (`printf`,
`fprintf`, `snprintf`, `syslog`, `std::cerr << ...`, `spdlog::*`), and `throw` messages.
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
    r"EVP_|MD5|MD4|MD2|SHA1|SHA224|SHA256|SHA384|SHA512|DES_|TripleDES|RC4|ARCFOUR|Blowfish|BF_|"
    r"AES_|aes_|RSA|ECDSA|EC_KEY|ECDH|DSA|DH_|ED25519|X25519|NID_|PKCS5_PBKDF2|HMAC|"
    r"SSLv|TLSv|SSL3_|TLS1_|DTLS1_|SSL_CTX_|SSL_set_|SSL_OP_|"
    r"mbedtls_|MBEDTLS_|GNUTLS_|gnutls_|CC_MD5|CC_SHA1|kCCAlgorithm|kCCOptionECB|"
    r"CALG_|BCRYPT_|GCRY_|CryptoPP|jwt::algorithm|JWT_ALG_|"
    r"rand\s*\(|random\s*\(|drand48|lrand48|mt19937|minstd_rand|default_random_engine|"
    r"RS(?:256|384|512)|PS(?:256|384|512)|ES(?:256|384|512)|P-(?:256|384|521)|secp|prime256v1|"
    r"xmldsig|xmlenc|COSE|set_cipher_list",
    re.IGNORECASE,
)

_UNKNOWN = object()
_MAX_DEPTH = 8

_COMPARE_FUNCS = {"strcmp", "strncmp", "strcasecmp", "strncasecmp", "memcmp", "stricmp", "strnicmp"}
_LOG_FUNCS = {"printf", "fprintf", "sprintf", "snprintf", "vprintf", "vfprintf", "vsprintf",
              "vsnprintf", "syslog", "perror", "puts", "fputs"}
_LOG_PREFIXES = ("LOG_", "log_", "spdlog::")
_STD_STREAMS = {"std::cout", "std::cerr", "std::clog", "cout", "cerr", "clog"}
_ERROR_TYPE_RE = re.compile(r"(?:error|exception)$", re.IGNORECASE)

_WEAK_PRNG_FUNCS = {"rand", "std::rand", "random", "drand48", "lrand48"}
_WEAK_PRNG_ENGINES = {"mt19937", "mt19937_64", "minstd_rand", "minstd_rand0", "default_random_engine",
                      "std::mt19937", "std::mt19937_64", "std::minstd_rand", "std::minstd_rand0",
                      "std::default_random_engine"}
_SAFE_SSL_OPS = {"SSL_OP_NO_SSLv2", "SSL_OP_NO_SSLv3", "SSL_OP_NO_TLSv1", "SSL_OP_NO_TLSv1_1"}
_WRAPPER_NODES = {"binary_expression", "parenthesized_expression", "cast_expression", "unary_expression",
                  "conditional_expression", "call_expression", "subscript_expression"}

# Direct C/C++ function calls -> algorithm
_CALL_PATTERNS: list[tuple[re.Pattern[str], str]] = [(re.compile(p), a) for p, a in [
    # OpenSSL / BoringSSL hashes
    (r"^(?:EVP_md[245]|MD5|MD5_Init|MD4|MD4_Init)$", "MD5"),
    (r"^(?:EVP_sha1|SHA1|SHA1_Init)$", "SHA-1"),
    (r"^(?:EVP_sha224|SHA224|SHA224_Init)$", "SHA-224"),
    # OpenSSL symmetric
    (r"^(?:EVP_des_(?:ecb|cbc|cfb\d*|ofb)|DES_ecb_encrypt|DES_ncbc_encrypt|DES_cbc_encrypt|DES_set_key(?:_checked|_unchecked)?)$", "DES"),
    (r"^(?:EVP_des_ede3?(?:_cbc|_ecb|_cfb\d*|_ofb|_wrap)?|DES_ede3_\w+)$", "3DES"),
    (r"^(?:EVP_rc4(?:_40|_hmac_md5)?|RC4|RC4_set_key)$", "RC4"),
    (r"^(?:EVP_bf_(?:ecb|cbc|cfb\d*|ofb)|BF_set_key|BF_ecb_encrypt|BF_cbc_encrypt)$", "Blowfish"),
    (r"^EVP_aes_(?:128|192|256)_ecb$", "AES-ECB"),
    (r"^EVP_aes_128_(?:cbc|gcm|ctr|cfb\d*|ofb|ccm|ocb|wrap|xts)$", "AES-128"),
    # OpenSSL asymmetric
    (r"^(?:RSA_generate_key(?:_ex)?|RSA_new|RSA_public_encrypt|RSA_private_decrypt|EVP_RSA_gen)$", "RSA"),
    (r"^(?:RSA_sign|RSA_verify)$", "RSA-Signature"),
    (r"^(?:EC_KEY_new|EC_KEY_new_by_curve_name|ECDSA_sign|ECDSA_verify|ECDSA_do_sign|ECDSA_do_verify|EVP_EC_gen)$", "ECDSA"),
    (r"^(?:DSA_generate_parameters(?:_ex)?|DSA_generate_key|DSA_sign|DSA_verify)$", "DSA"),
    (r"^(?:DH_generate_parameters(?:_ex)?|DH_generate_key|DH_compute_key)$", "DH"),
    # OpenSSL legacy TLS methods
    (r"^(?:SSLv[23]_(?:client_|server_)?method|TLSv1(?:_1)?_(?:client_|server_)?method)$", "TLS-Legacy"),
    # mbedTLS
    (r"^mbedtls_md5(?:_ret|_starts|_starts_ret)?$", "MD5"),
    (r"^mbedtls_sha1(?:_ret|_starts|_starts_ret)?$", "SHA-1"),
    (r"^mbedtls_des_(?:setkey_enc|setkey_dec|crypt_ecb|crypt_cbc)$", "DES"),
    (r"^mbedtls_des3_(?:set2key_enc|set3key_enc|crypt_ecb|crypt_cbc)$", "3DES"),
    (r"^mbedtls_arc4_(?:setup|crypt)$", "RC4"),
    (r"^mbedtls_blowfish_(?:setkey|crypt_ecb|crypt_cbc)$", "Blowfish"),
    (r"^mbedtls_rsa_(?:gen_key|pkcs1_encrypt|pkcs1_decrypt|pkcs1_sign|pkcs1_verify|rsaes_\w+|rsassa_\w+)$", "RSA"),
    (r"^mbedtls_ecdsa_(?:genkey|sign|verify|write_signature|read_signature)$", "ECDSA"),
    (r"^mbedtls_ecdh_(?:gen_public|compute_shared|calc_secret)$", "ECDH"),
    (r"^mbedtls_dhm_(?:make_params|make_public|calc_secret)$", "DH"),
    # CommonCrypto
    (r"^CC_MD5(?:_Init)?$", "MD5"),
    (r"^CC_SHA1(?:_Init)?$", "SHA-1"),
    # jwt-cpp
    (r"^(?:jwt::)?algorithm::(?:rs|ps)(?:256|384|512)$", "JWT-RS256"),
    (r"^(?:jwt::)?algorithm::es(?:256k?|384|512)$", "JWT-ES256"),
    (r"^(?:jwt::)?algorithm::ed25519$", "Ed25519"),
]]

# Direct C/C++ identifiers / constants / C++ qualified types -> algorithm
_IDENT_PATTERNS: list[tuple[re.Pattern[str], str]] = [(re.compile(p), a) for p, a in [
    # OpenSSL EVP_PKEY / NID / TLS constants
    (r"^EVP_PKEY_RSA(?:_PSS)?$", "RSA"),
    (r"^EVP_PKEY_EC$", "ECDSA"),
    (r"^EVP_PKEY_DSA$", "DSA"),
    (r"^EVP_PKEY_DH$", "DH"),
    (r"^EVP_PKEY_ED25519$", "Ed25519"),
    (r"^EVP_PKEY_X25519$", "ECDH"),
    (r"^NID_(?:X9_62_prime(?:192|239|256)v1|secp(?:256[kr]1|384r1|521r1)|brainpoolP\d+[rt]1)$", "ECDSA"),
    (r"^(?:SSL3_VERSION|TLS1_VERSION|TLS1_1_VERSION|DTLS1_VERSION)$", "TLS-Legacy"),
    (r"^SSL_OP_NO_TLSv1_3$", "TLS-1.2"),
    # mbedTLS constants
    (r"^MBEDTLS_MD_MD5$", "MD5"),
    (r"^MBEDTLS_MD_SHA1$", "SHA-1"),
    (r"^MBEDTLS_SSL_MINOR_VERSION_[12]$", "TLS-Legacy"),
    # GnuTLS constants
    (r"^GNUTLS_DIG_MD5$", "MD5"),
    (r"^GNUTLS_DIG_SHA1$", "SHA-1"),
    (r"^GNUTLS_CIPHER_DES(?:_\w+)?$", "DES"),
    (r"^GNUTLS_CIPHER_3DES(?:_\w+)?$", "3DES"),
    (r"^GNUTLS_CIPHER_ARCFOUR(?:_\w+)?$", "RC4"),
    (r"^GNUTLS_CIPHER_AES_128_\w+$", "AES-128"),
    (r"^GNUTLS_PK_RSA(?:_PSS)?$", "RSA"),
    (r"^GNUTLS_SIGN_RSA_\w+$", "RSA-Signature"),
    (r"^GNUTLS_(?:PK|SIGN)_ECDSA(?:_\w+)?$", "ECDSA"),
    (r"^GNUTLS_(?:PK|SIGN)_DSA(?:_\w+)?$", "DSA"),
    (r"^GNUTLS_PK_DH$", "DH"),
    (r"^GNUTLS_(?:PK|SIGN)_EDDSA_ED25519$", "Ed25519"),
    # CommonCrypto / Windows CryptoAPI / BCrypt / libgcrypt
    (r"^(?:CALG_MD5|BCRYPT_MD5_ALGORITHM|GCRY_MD_MD5)$", "MD5"),
    (r"^(?:CALG_SHA1|BCRYPT_SHA1_ALGORITHM|GCRY_MD_SHA1)$", "SHA-1"),
    (r"^(?:kCCAlgorithmDES|CALG_DES|GCRY_CIPHER_DES)$", "DES"),
    (r"^(?:kCCAlgorithm3DES|CALG_3DES|GCRY_CIPHER_3DES)$", "3DES"),
    (r"^(?:kCCAlgorithmRC4|CALG_RC4|GCRY_CIPHER_ARCFOUR)$", "RC4"),
    (r"^(?:kCCAlgorithmBlowfish|GCRY_CIPHER_BLOWFISH)$", "Blowfish"),
    (r"^(?:kCCOptionECBMode|GCRY_CIPHER_MODE_ECB)$", "AES-ECB"),
    (r"^GCRY_CIPHER_AES128$", "AES-128"),
    (r"^BCRYPT_RSA_ALGORITHM$", "RSA"),
    (r"^BCRYPT_ECDSA_P(?:256|384|521)_ALGORITHM$", "ECDSA"),
    # libjwt constants
    (r"^JWT_ALG_(?:RS|PS)(?:256|384|512)$", "JWT-RS256"),
    (r"^JWT_ALG_ES(?:256K?|384|512)$", "JWT-ES256"),
    (r"^JWT_ALG_EDDSA$", "Ed25519"),
    # Crypto++ qualified types
    # (prefixes: Weak1::MD5, RSA::PrivateKey, RSAES_OAEP_SHA_Encryptor, ECDSA<ECP, SHA256>::Signer, DES_EDE3_Encryption)
    (r"^CryptoPP::(?:Weak1?::)?MD5\b", "MD5"),
    (r"^CryptoPP::SHA1\b", "SHA-1"),
    (r"^CryptoPP::DES(?:_Encryption|_Decryption)?\b", "DES"),
    (r"^CryptoPP::DES_EDE[23](?:_\w+)?\b", "3DES"),
    (r"^CryptoPP::(?:Weak1?::)?ARC4\b", "RC4"),
    (r"^CryptoPP::Blowfish\b", "Blowfish"),
    (r"^CryptoPP::RSA(?:ES|SS)?(?:_\w+)?\b", "RSA"),
    (r"^CryptoPP::ECDSA\b", "ECDSA"),
]]


# ----------------------------------------------------------------------------- classifiers

def c_digest_algos(name: str) -> list[str]:
    n = name.strip().upper().replace("_", "-")
    if n in {"MD5", "MD4", "MD2"}:
        return ["MD5"]
    if n in {"SHA1", "SHA-1", "SHA"}:
        return ["SHA-1"]
    if n in {"SHA224", "SHA-224"}:
        return ["SHA-224"]
    return []


def c_cipher_algos(name: str) -> list[str]:
    n = name.strip().upper().replace("_", "-")
    if "DES-EDE" in n or "3DES" in n or "TRIPLEDES" in n:
        return ["3DES"]
    if n == "DES" or n.startswith("DES-"):
        return ["DES"]
    if n.startswith(("RC4", "ARCFOUR")):
        return ["RC4"]
    if n.startswith(("BF-", "BLOWFISH")):
        return ["Blowfish"]
    if "AES" in n and "ECB" in n:
        return ["AES-ECB"]
    if n.startswith("AES-128-") or n == "AES128":
        return ["AES-128"]
    return []


def c_cipher_list_algos(spec: str) -> list[str]:
    """OpenSSL SSL_CTX_set_cipher_list string: ignore negated entries (`!RC4`, `-MD5`)."""
    out: list[str] = []
    for raw in re.split(r"[:,\s]+", spec):
        tok = raw.strip()
        if not tok or tok[0] in {"!", "-", "+"}:
            continue
        u = tok.upper()
        if "RC4" in u:
            out.append("RC4")
        elif "3DES" in u or "DES-CBC3" in u:
            out.append("3DES")
        elif u == "DES" or "DES-CBC" in u or "EXP-DES" in u:
            out.append("DES")
        elif "MD5" in u:
            out.append("MD5")
        elif u in {"NULL", "ENULL", "ANULL", "EXPORT", "EXP"}:
            out.append("RC4")
    return list(dict.fromkeys(out))


def _sensitive(name: str) -> bool:
    return bool(SENSITIVE_NAME.search(name)) and name.strip("_").lower() not in {"key", "keys"}


def _is_password_expr(text: str) -> bool:
    for word in re.findall(r"[A-Za-z_]\w*", text):
        if PASSWORD_NAME.search(word) and not NOT_PASSWORD_NAME.search(word):
            return True
    return False


# ----------------------------------------------------------------------------- analysis

@dataclass
class CAnalysis:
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


def analyze(text: str, path: str, language: str) -> CAnalysis | None:
    """Analyse a C or C++ file, or None when Tree-sitter isn't installed or nothing matches."""
    if not _PREFILTER.search(text):
        return None
    grammar = parsers.grammar_for(language, path)
    if not parsers.available(grammar):
        return None
    source = text.encode("utf-8", "replace")
    tree = parsers.parse(grammar, source)
    if tree is None:
        return None
    return _Analyzer(text, source, tree).run()


class _Analyzer:
    def __init__(self, text: str, source: bytes, tree: Any):
        self.source = source
        self.tree = tree
        self.line_starts = [0]
        for line in text.splitlines(keepends=True):
            self.line_starts.append(self.line_starts[-1] + len(line.encode("utf-8", "replace")))
        self.line_starts.pop()
        self.out = CAnalysis(line_starts=self.line_starts)
        self.seen: set[tuple[int, str]] = set()

        self.macros: dict[str, Any] = {}                 # #define NAME value
        self.decls: dict[tuple[int, str], Any] = {}      # (scope, name) -> init expr node
        self.declared: Counter[tuple[int, str]] = Counter()
        self.prng_vars: dict[tuple[int, str], str] = {}  # (scope, var) -> weak C++ PRNG engine
        self.quiet_nodes: set[int] = set()
        self._resolving: set[tuple[int, str]] = set()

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
        if node is None:
            return
        t = node.type
        if t in {"string_literal", "concatenated_string", "raw_string_literal"}:
            self.quiet(node, why, algos)
        elif t in {"binary_expression", "parenthesized_expression", "cast_expression", "argument_list"}:
            for c in node.named_children:
                self.quiet_strings(c, why, algos)

    def _scope_id(self, node: Any) -> int:
        cur = node
        while cur is not None:
            if cur.type == "function_definition":
                return cur.start_byte
            cur = cur.parent
        return 0

    def _string_literal_value(self, node: Any) -> str | None:
        if node.type == "string_literal":
            parts = []
            for c in node.named_children:
                if c.type == "string_content":
                    parts.append(self.text(c))
                elif c.type == "escape_sequence":
                    raw = self.text(c)
                    parts.append({"\\n": "\n", "\\t": "\t", "\\r": "\r", '\\"': '"', "\\\\": "\\"}.get(raw, raw))
            return "".join(parts)
        if node.type == "concatenated_string":
            out = []
            for c in node.named_children:
                v = self._string_literal_value(c)
                if v is None:
                    return None
                out.append(v)
            return "".join(out)
        if node.type == "raw_string_literal":
            c = next((ch for ch in node.named_children if ch.type == "raw_string_content"), None)
            return self.text(c) if c is not None else None
        return None

    def _parse_macro_val(self, raw: str) -> Any:
        s = raw.strip()
        # Strip trailing line/block comments inside #define
        s = re.sub(r"//.*$|/\*.*?\*/", "", s).strip()
        if not s:
            return _UNKNOWN
        if s.startswith("(") and s.endswith(")"):
            s = s[1:-1].strip()
        # Adjacent C string literals: "MD" "5"
        if re.fullmatch(r'(?:"(?:\\.|[^"\\])*"\s*)+', s):
            return "".join(m.group(1) for m in re.finditer(r'"((?:\\.|[^"\\])*)"', s))
        # Integer literal
        if re.fullmatch(r"(?:0[xX][0-9a-fA-F]+|\d+)[uUlL]*", s):
            try:
                return int(s.rstrip("uUlL"), 0)
            except ValueError:
                return _UNKNOWN
        return _UNKNOWN

    def value(self, node: Any, depth: int = 0) -> Any:
        if node is None or depth > _MAX_DEPTH:
            return _UNKNOWN
        t = node.type
        if t in {"string_literal", "concatenated_string", "raw_string_literal"}:
            v = self._string_literal_value(node)
            return _UNKNOWN if v is None else v
        if t == "number_literal":
            raw = self.text(node).replace("'", "").rstrip("uUlLfF")
            try:
                return int(raw, 0)
            except ValueError:
                return _UNKNOWN
        if t == "parenthesized_expression":
            return self.value(node.named_children[0], depth + 1) if node.named_children else _UNKNOWN
        if t == "identifier":
            name = self.text(node)
            if name in self.macros:
                return self.macros[name]
            scope = self._scope_id(node)
            for key in ((scope, name), (0, name)):
                if key in self.decls and self.declared[key] == 1 and key not in self._resolving:
                    self._resolving.add(key)
                    try:
                        return self.value(self.decls[key], depth + 1)
                    finally:
                        self._resolving.discard(key)
            return _UNKNOWN
        return _UNKNOWN

    def note(self, arg: Any, value: Any) -> str:
        if arg is None or arg.type in {"string_literal", "concatenated_string", "number_literal"}:
            return ""
        return f"{self.text(arg)[:60]} = {value!r}"[:120]

    def _call_args(self, call: Any) -> list[Any]:
        al = call.child_by_field_name("arguments")
        if al is None:
            return []
        return [c for c in al.named_children if c.type != "comment"]

    def _func_name(self, fn: Any) -> str:
        if fn is None:
            return ""
        t = fn.type
        if t in {"identifier", "qualified_identifier"}:
            return self.text(fn)
        if t == "field_expression":
            f = fn.child_by_field_name("field")
            return self.text(f) if f is not None else ""
        if t == "template_function":
            n = fn.child_by_field_name("name")
            return self.text(n) if n is not None else self.text(fn)
        return self.text(fn)

    def _declarator_name(self, decl: Any) -> str | None:
        if decl is None:
            return None
        t = decl.type
        if t == "identifier":
            return self.text(decl)
        if t in {"pointer_declarator", "reference_declarator", "array_declarator",
                 "parenthesized_declarator", "init_declarator"}:
            inner = decl.child_by_field_name("declarator")
            if inner is not None:
                return self._declarator_name(inner)
            for c in decl.named_children:
                n = self._declarator_name(c)
                if n:
                    return n
        return None

    # ------------------------------------------------------------------ walk & run

    def run(self) -> CAnalysis:
        calls: list[Any] = []
        idents: list[Any] = []
        self._walk(self.tree.root_node, calls, idents)

        # Pre-pass: mark safe contexts (HMAC(EVP_sha1()), PKCS5_PBKDF2_HMAC(..., EVP_sha1()),
        # SSL_CTX_set_min_proto_version(..., TLS1_2_VERSION), SSL_OP_NO_*).
        for call in calls:
            self._mark_safe_args(call)

        for call in calls:
            self._on_call(call)
        for ident in idents:
            self._on_ident(ident)

        self.out.hits.sort()
        return self.out

    def _walk(self, node: Any, calls: list[Any], idents: list[Any]) -> None:
        t = node.type
        if t == "comment":
            return
        if t == "preproc_include":
            self.quiet(node, "an #include directive, not a crypto call")
            return
        if t == "preproc_def":
            name = node.child_by_field_name("name")
            val = node.child_by_field_name("value")
            if name is not None and val is not None:
                parsed = self._parse_macro_val(self.text(val))
                if parsed is not _UNKNOWN:
                    self.macros[self.text(name)] = parsed
            return
        if t == "sizeof_expression":
            self.quiet(node, "a sizeof() expression, not a crypto call")
            return
        if t == "type_descriptor":
            self.quiet(node, "a C/C++ type, not a crypto call")
            return
        if t == "template_argument_list":
            self.quiet(node, "a C++ template type argument, not a crypto call")
            return
        if t in {"type_identifier", "struct_specifier", "enum_specifier"}:
            # Quiet type references unless this is a CryptoPP::* type instantiation (handled on declaration).
            if t == "type_identifier":
                self.quiet(node, "a C/C++ type, not a crypto call")
        if t == "declaration":
            self._on_declaration(node)
        elif t == "parameter_declaration":
            tnode = node.child_by_field_name("type")
            if self._direct_init(node):
                self._on_direct_init_arg(node)
            elif tnode is not None:
                self.quiet(tnode, "a parameter type, not a crypto call")
        elif t == "function_definition":
            tnode = node.child_by_field_name("type")
            if tnode is not None:
                self.quiet(tnode, "a return type, not a crypto call")
        elif t == "throw_statement":
            for c in node.named_children:
                self.quiet_strings(c, "an exception message")
        elif t == "case_statement":
            val = node.child_by_field_name("value")
            if val is not None:
                self.quiet_strings(val, "a switch case label")
        elif t == "binary_expression":
            op = node.child_by_field_name("operator")
            op_txt = self.text(op) if op is not None else ""
            if op_txt in {"==", "!="}:
                for side in ("left", "right"):
                    self.quiet_strings(node.child_by_field_name(side), "only compared against")
            elif op_txt == "<<":
                if self._is_std_stream_chain(node):
                    self.quiet_strings(node.child_by_field_name("right"), "a log stream message")
        elif t == "assignment_expression":
            left = node.child_by_field_name("left")
            if left is not None and left.type == "identifier":
                self.declared[(self._scope_id(node), self.text(left))] += 1
        elif t == "call_expression":
            calls.append(node)
        elif t in {"identifier", "qualified_identifier"}:
            # Skip identifiers inside type-only nodes already quieted, and skip callees handled by calls.
            parent = node.parent
            if parent is not None and parent.type == "call_expression" and parent.child_by_field_name("function") == node:
                pass
            elif parent is not None and parent.type == "qualified_identifier":
                pass
            else:
                idents.append(node)

        for c in node.children:
            self._walk(c, calls, idents)

    def _direct_init(self, param: Any) -> bool:
        """C++'s most vexing parse: `Digest d(EVP_md5());` or `bssl::UniquePtr<EC_KEY> k(EC_KEY_new_by_curve_name(nid));`
        parses as a function declaration whose parameter "types" are really the constructor's arguments. Only
        call shapes (`X()`) and known constant names are reported, which a real prototype's types never are."""
        cur = param.parent
        while cur is not None and cur.type in {"parameter_list", "parameter_declaration", "function_declarator",
                                               "abstract_function_declarator", "pointer_declarator",
                                               "reference_declarator", "init_declarator"}:
            cur = cur.parent
        return cur is not None and cur.type == "declaration"

    def _on_direct_init_arg(self, param: Any) -> None:
        """`EVP_md5()` read as a parameter of type EVP_md5 returning a function: really a call (or a constant)."""
        tnode = param.child_by_field_name("type")
        if tnode is None:
            return
        name = self.text(tnode)
        decl = param.child_by_field_name("declarator")
        is_call = decl is not None and decl.type == "abstract_function_declarator"
        for pat, algo in (_CALL_PATTERNS if is_call else _IDENT_PATTERNS):
            if pat.search(name):
                self.add(param, algo, "c.api" if is_call else "c.const", param)
                return

    def _is_std_stream_chain(self, node: Any) -> bool:
        cur = node
        while cur is not None and cur.type == "binary_expression":
            op = cur.child_by_field_name("operator")
            if op is None or self.text(op) != "<<":
                break
            cur = cur.child_by_field_name("left")
        return cur is not None and self.text(cur) in _STD_STREAMS

    def _on_declaration(self, node: Any) -> None:
        scope = self._scope_id(node)
        tnode = node.child_by_field_name("type")
        type_txt = self.text(tnode) if tnode is not None else ""
        # Check for CryptoPP::* object declarations (`CryptoPP::Weak::MD5 h;`) before quieting type
        is_cryptopp = False
        if type_txt.startswith("CryptoPP::"):
            for pat, algo in _IDENT_PATTERNS:
                if pat.search(type_txt):
                    self.add(tnode, algo, "c.cryptopp", node)
                    is_cryptopp = True
                    break
        if tnode is not None and not is_cryptopp:
            self.quiet(tnode, "a C/C++ type, not a crypto call")

        # Track weak C++ PRNG engine variables (`std::mt19937 rng;`)
        is_prng_engine = type_txt in _WEAK_PRNG_ENGINES
        for child in node.named_children:
            if child.type == "init_declarator":
                name = self._declarator_name(child.child_by_field_name("declarator"))
                val = child.child_by_field_name("value")
                if name:
                    self.declared[(scope, name)] += 1
                    if val is not None:
                        self.decls[(scope, name)] = val
                    if is_prng_engine:
                        self.prng_vars[(scope, name)] = type_txt
            elif is_prng_engine and child.type in {"identifier", "pointer_declarator"}:
                name = self._declarator_name(child)
                if name:
                    self.prng_vars[(scope, name)] = type_txt

    # ------------------------------------------------------------------ safe args

    def _mark_safe_args(self, call: Any) -> None:
        fn = self._func_name(call.child_by_field_name("function"))
        args = self._call_args(call)
        # HMAC(EVP_sha1(), ...) or HMAC_Init_ex(ctx, key, len, EVP_sha1(), NULL)
        if fn in {"HMAC", "HMAC_Init", "HMAC_Init_ex", "PKCS5_PBKDF2_HMAC"}:
            for a in args:
                if self.text(a).strip() in {"EVP_sha1()", "EVP_sha1"}:
                    self.quiet_nodes.add(a.start_byte)
                    self.quiet(a, "SHA-1 inside HMAC/PBKDF2 is still secure", frozenset({"SHA-1"}))
        # SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) allows TLS 1.2 + 1.3 (safe floor)
        elif fn in {"SSL_CTX_set_min_proto_version", "SSL_set_min_proto_version"} and len(args) >= 2:
            if self.text(args[1]).strip() == "TLS1_2_VERSION":
                self.quiet_nodes.add(args[1].start_byte)
                self.quiet(args[1], "TLS 1.2 as minimum allows TLS 1.3", frozenset({"TLS-1.2"}))

    # ------------------------------------------------------------------ calls & identifiers

    def _on_call(self, call: Any) -> None:
        if call.start_byte in self.quiet_nodes:
            return
        fn_node = call.child_by_field_name("function")
        fn = self._func_name(fn_node)
        if not fn:
            return
        args = self._call_args(call)

        # Quieting: comparisons, logs, exception constructors
        if fn in _COMPARE_FUNCS or (fn_node is not None and fn_node.type == "field_expression" and fn == "compare"):
            for a in args:
                self.quiet_strings(a, "only compared against")
            return
        if fn in _LOG_FUNCS or fn.startswith(_LOG_PREFIXES):
            for a in args:
                self.quiet_strings(a, "a log message")
            return
        if _ERROR_TYPE_RE.search(fn):
            for a in args:
                self.quiet_strings(a, "an exception message")
            return

        # Weak PRNG calls -> check secret sink
        if fn in _WEAK_PRNG_FUNCS:
            self._check_prng_sink(call)
            return
        scope = self._scope_id(call)
        if (scope, fn) in self.prng_vars or (0, fn) in self.prng_vars:
            self._check_prng_sink(call)
            return

        # Dynamic OpenSSL digest/cipher lookup: EVP_get_digestbyname(name), EVP_MD_fetch(ctx, name, props)
        if fn == "EVP_get_digestbyname" and args:
            v = self.value(args[0])
            if isinstance(v, str):
                for algo in c_digest_algos(v):
                    self.add(args[0], algo, "c.openssl_digest", call, self.note(args[0], v))
            return
        if fn == "EVP_MD_fetch" and len(args) >= 2:
            v = self.value(args[1])
            if isinstance(v, str):
                for algo in c_digest_algos(v):
                    self.add(args[1], algo, "c.openssl_digest", call, self.note(args[1], v))
            return
        if fn == "EVP_get_cipherbyname" and args:
            v = self.value(args[0])
            if isinstance(v, str):
                for algo in c_cipher_algos(v):
                    self.add(args[0], algo, "c.openssl_cipher", call, self.note(args[0], v))
            return
        if fn == "EVP_CIPHER_fetch" and len(args) >= 2:
            v = self.value(args[1])
            if isinstance(v, str):
                for algo in c_cipher_algos(v):
                    self.add(args[1], algo, "c.openssl_cipher", call, self.note(args[1], v))
            return

        # AES 128-bit key setup: AES_set_encrypt_key(userKey, 128, &key) / mbedtls_aes_setkey_enc(ctx, key, 128)
        if fn in {"AES_set_encrypt_key", "AES_set_decrypt_key"} and len(args) >= 2:
            bits = self.value(args[1])
            if bits == 128:
                self.add(args[1], "AES-128", "c.aes_key_size", call, self.note(args[1], bits))
            return
        if fn in {"mbedtls_aes_setkey_enc", "mbedtls_aes_setkey_dec"} and len(args) >= 3:
            bits = self.value(args[2])
            if bits == 128:
                self.add(args[2], "AES-128", "c.aes_key_size", call, self.note(args[2], bits))
            return

        # OpenSSL 3.0 EVP_PKEY_Q_keygen(ctx, props, "RSA"|"EC"|"ED25519", ...) and
        # EVP_PKEY_CTX_new_from_name(ctx, "RSA"|"EC"|"ED25519", props)
        if fn in {"EVP_PKEY_Q_keygen", "EVP_PKEY_CTX_new_from_name"}:
            idx = 2 if fn == "EVP_PKEY_Q_keygen" else 1
            if len(args) > idx:
                v = self.value(args[idx])
                if isinstance(v, str):
                    u = v.strip().upper()
                    algo = {"RSA": "RSA", "RSA-PSS": "RSA", "EC": "ECDSA", "DSA": "DSA", "DH": "DH",
                            "ED25519": "Ed25519", "X25519": "ECDH"}.get(u)
                    if algo:
                        self.add(args[idx], algo, "c.openssl_keygen", call, self.note(args[idx], v))
            return

        # OpenSSL TLS max version and cipher list
        if fn in {"SSL_CTX_set_max_proto_version", "SSL_set_max_proto_version"} and len(args) >= 2:
            if self.text(args[1]).strip() == "TLS1_2_VERSION":
                self.add(args[1], "TLS-1.2", "c.tls_max_version", call)
            return
        if fn in {"SSL_CTX_set_cipher_list", "SSL_set_cipher_list"} and len(args) >= 2:
            v = self.value(args[1])
            if isinstance(v, str):
                algos = c_cipher_list_algos(v)
                if algos:
                    for algo in algos:
                        self.add(args[1], algo, "c.tls_cipher_list", call, self.note(args[1], v))
                else:
                    self.quiet(args[1], "cipher list excludes weak ciphers (e.g. !RC4/!MD5)")
            return

        # PBKDF2: PKCS5_PBKDF2_HMAC(pass, passlen, salt, saltlen, iter, digest, keylen, out)
        if fn in {"PKCS5_PBKDF2_HMAC", "PKCS5_PBKDF2_HMAC_SHA1"} and len(args) >= 5:
            it = self.value(args[4])
            if isinstance(it, int):
                if it < MIN_KDF_ITERATIONS:
                    self.add(args[4], "Weak-KDF", "c.pbkdf2", call, self.note(args[4], it))
                else:
                    self.quiet(call, f"PBKDF2 uses {it} iterations", frozenset({"Weak-KDF"}))
            return

        # Fast hash directly over password: SHA256(password, ...) / EVP_Digest(password, ..., EVP_sha256(), ...)
        if fn in {"SHA256", "SHA384", "SHA512", "CC_SHA256", "CC_SHA384", "CC_SHA512"} and args:
            if _is_password_expr(self.text(args[0])):
                self.add(call, "Weak-KDF", "c.fast_hash_password", call, f"{fn} of password")
            return
        if fn == "EVP_Digest" and len(args) >= 5 and _is_password_expr(self.text(args[0])):
            md = self.text(args[4]).strip()
            if md in {"EVP_sha256()", "EVP_sha384()", "EVP_sha512()"}:
                self.add(call, "Weak-KDF", "c.fast_hash_password", call, "EVP_Digest(SHA-2) of password")
                return

        # Direct call pattern table
        for pat, algo in _CALL_PATTERNS:
            if pat.search(fn):
                self.add(call, algo, "c.api", call)
                return

    def _on_ident(self, node: Any) -> None:
        if node.start_byte in self.quiet_nodes:
            return
        name = self.text(node)
        if name in _SAFE_SSL_OPS:
            self.quiet(node, "disables a legacy TLS/SSL protocol", frozenset({"TLS-Legacy"}))
            return
        # Don't flag enum/macro definitions themselves (`enum { JWT_ALG_RS256 = ... }` or `#define ...`)
        parent = node.parent
        if parent is not None and parent.type in {"enumerator", "preproc_def", "preproc_ifdef", "preproc_defined"}:
            return
        for pat, algo in _IDENT_PATTERNS:
            if pat.search(name):
                self.add(node, algo, "c.const", node)
                return

    # ------------------------------------------------------------------ PRNG sink tracking

    def _check_prng_sink(self, call: Any) -> None:
        sink = self._prng_sink(call)
        if sink and _sensitive(sink):
            self.add(call, "Weak-PRNG", "c.random_secret", call, f"goes to {sink}")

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
            if t == "init_declarator":
                return self._declarator_name(parent.child_by_field_name("declarator"))
            if t == "assignment_expression":
                left = parent.child_by_field_name("left")
                return self.text(left) if left is not None else None
            if t == "return_statement":
                return self._enclosing_func_name(parent)
            return None
        return None

    def _enclosing_func_name(self, node: Any) -> str | None:
        cur = node
        while cur is not None:
            if cur.type == "function_definition":
                decl = cur.child_by_field_name("declarator")
                return self._find_func_ident(decl)
            cur = cur.parent
        return None

    def _find_func_ident(self, node: Any) -> str | None:
        if node is None:
            return None
        if node.type == "function_declarator":
            d = node.child_by_field_name("declarator")
            return self.text(d) if d is not None else None
        for c in node.named_children:
            got = self._find_func_ident(c)
            if got:
                return got
        return None
