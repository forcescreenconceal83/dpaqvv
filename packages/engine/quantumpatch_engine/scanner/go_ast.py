# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Go crypto detection on Tree-sitter syntax trees.

The regex rules still run on every `.go` file. This adds what they can't see:

* **Imports, aliases, dot imports and versioned paths.** `mymd5 "crypto/md5"`, `. "crypto/sha1"`,
  `github.com/golang-jwt/jwt/v5`, and `math/rand/v2` resolve accurately, while blank imports
  (`_ "crypto/sha1"`) are ignored and `crypto/rand` (CSPRNG) is never confused with `math/rand`.
* **Constants and per-function local tracking.** `const alg = "RS256"`, `var minTLS = tls.VersionTLS10`,
  `h := sha256.New(); h.Write([]byte(password))`, `key := make([]byte, 16); aes.NewCipher(key)`, and
  `r := rand.New(src)` tracked per function scope so local variables in separate functions never collide.
* **Standard library and ecosystem APIs by import path**: `crypto/{md5,sha1,sha256,sha512,des,rc4,
  aes,rsa,ecdsa,ecdh,ed25519,dsa,elliptic,x509,tls,hmac,pbkdf2}`, `golang.org/x/crypto/{md4,blowfish,
  curve25519,pbkdf2,sha3,blake2b,blake2s}`, `golang-jwt/jwt`, `go-jose/go-jose`, `lestrrat-go/jwx/jwa`,
  and `russellhaering/goxmldsig`.
* **Weak PRNG into secrets** (`math/rand` and `math/rand/v2`, including tracked `rand.New(...)` instances),
  and **HMAC-SHA1 / PBKDF2-SHA1 quieting**.

It also marks strings that are only mentions: comparisons (`==`, `!=`), `switch`/`case` labels,
`strings.EqualFold`/`Contains`/`HasPrefix`/`HasSuffix`, `slices.Contains`, log/error calls
(`fmt.Errorf`, `errors.New`, `log.*`, `slog.*`, `panic`), and safe `tls.Config` versions.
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
    r"crypto/|golang\.org/x/crypto|math/rand|tls\.|x509\.|elliptic\.|jwt\.|jose\.|dsig\.|jwa\.|"
    r"md[45]|sha1|sha224|sha256|sha512|sha3|blake2|des|rc4|blowfish|aes|rsa|ecdsa|ecdh|ed25519|"
    r"dsa|pbkdf2|hmac|VersionTLS|VersionSSL|CipherSuites|MinVersion|MaxVersion|"
    r"RS(?:256|384|512)|PS(?:256|384|512)|ES(?:256|384|512)|EdDSA|xmldsig|xmlenc|COSE|"
    r"P256|P384|P521|X25519|NewCipher|GenerateKey|SignPKCS1|SignPSS|EncryptPKCS1|EncryptOAEP|"
    r"SigningMethod",
    re.IGNORECASE,
)

_UNKNOWN = object()
_MAX_DEPTH = 8
# Major versions anywhere in a module path: jwt/v5, jwx/v2/jwa, gopkg.in/square/go-jose.v2
_VERSION_SUFFIX = re.compile(r"/v[2-9]\d*(?=/|$)|\.v\d+$")
# golang-jwt method types and PEM key parsers: `t.Method.(*jwt.SigningMethodRSA)`, jwt.ParseRSAPublicKeyFromPEM
_JWT_METHOD_TYPES = {"SigningMethodRSA": "RS256", "SigningMethodRSAPSS": "PS256", "SigningMethodECDSA": "ES256",
                     "SigningMethodEd25519": "EdDSA"}
_JWT_PEM_PARSERS = re.compile(r"Parse(RSA|EC|Ed)(?:Public|Private)KeyFrom(?:PEM|PEMWithPassword)")

# Fallback stdlib names ONLY when scanning a bare snippet with no `package` clause.
# `rand` is intentionally excluded: never guess `math/rand` vs `crypto/rand` without an import.
_SNIPPET_STDLIB: dict[str, str] = {
    "crypto": "crypto",
    "md5": "crypto/md5",
    "sha1": "crypto/sha1",
    "sha256": "crypto/sha256",
    "sha512": "crypto/sha512",
    "des": "crypto/des",
    "rc4": "crypto/rc4",
    "aes": "crypto/aes",
    "rsa": "crypto/rsa",
    "ecdsa": "crypto/ecdsa",
    "ecdh": "crypto/ecdh",
    "ed25519": "crypto/ed25519",
    "dsa": "crypto/dsa",
    "elliptic": "crypto/elliptic",
    "x509": "crypto/x509",
    "tls": "crypto/tls",
    "hmac": "crypto/hmac",
    "pbkdf2": "golang.org/x/crypto/pbkdf2",
}

# Exact "normalized_pkg.Symbol" -> list[algorithm]
_SYMBOLS: dict[str, list[str]] = {
    # Hashes
    "crypto/md5.New": ["MD5"],
    "crypto/md5.Sum": ["MD5"],
    "crypto.MD5": ["MD5"],
    "golang.org/x/crypto/md4.New": ["MD5"],
    "crypto/sha1.New": ["SHA-1"],
    "crypto/sha1.Sum": ["SHA-1"],
    "crypto.SHA1": ["SHA-1"],
    "crypto/sha256.New224": ["SHA-224"],
    "crypto/sha256.Sum224": ["SHA-224"],
    "crypto.SHA224": ["SHA-224"],
    # Symmetric ciphers
    "crypto/des.NewCipher": ["DES"],
    "crypto/des.NewTripleDESCipher": ["3DES"],
    "crypto/rc4.NewCipher": ["RC4"],
    "golang.org/x/crypto/blowfish.NewCipher": ["Blowfish"],
    "golang.org/x/crypto/blowfish.NewSaltedCipher": ["Blowfish"],
    # Asymmetric / Signatures / KEX / Curves
    "crypto/rsa.GenerateKey": ["RSA"],
    "crypto/rsa.GenerateMultiPrimeKey": ["RSA"],
    "crypto/rsa.EncryptOAEP": ["RSA"],
    "crypto/rsa.DecryptOAEP": ["RSA"],
    "crypto/rsa.EncryptPKCS1v15": ["RSA"],
    "crypto/rsa.DecryptPKCS1v15": ["RSA"],
    "crypto/rsa.SignPKCS1v15": ["RSA-Signature"],
    "crypto/rsa.VerifyPKCS1v15": ["RSA-Signature"],
    "crypto/rsa.SignPSS": ["RSA-Signature"],
    "crypto/rsa.VerifyPSS": ["RSA-Signature"],
    "crypto/ecdsa.GenerateKey": ["ECDSA"],
    "crypto/ecdsa.Sign": ["ECDSA"],
    "crypto/ecdsa.SignASN1": ["ECDSA"],
    "crypto/ecdsa.Verify": ["ECDSA"],
    "crypto/ecdsa.VerifyASN1": ["ECDSA"],
    "crypto/elliptic.P224": ["ECDSA"],
    "crypto/elliptic.P256": ["ECDSA"],
    "crypto/elliptic.P384": ["ECDSA"],
    "crypto/elliptic.P521": ["ECDSA"],
    "crypto/ecdh.P256": ["ECDH"],
    "crypto/ecdh.P384": ["ECDH"],
    "crypto/ecdh.P521": ["ECDH"],
    "crypto/ecdh.X25519": ["ECDH"],
    "golang.org/x/crypto/curve25519.X25519": ["ECDH"],
    "golang.org/x/crypto/curve25519.ScalarMult": ["ECDH"],
    "golang.org/x/crypto/curve25519.ScalarBaseMult": ["ECDH"],
    "crypto/ed25519.GenerateKey": ["Ed25519"],
    "crypto/ed25519.Sign": ["Ed25519"],
    "crypto/ed25519.Verify": ["Ed25519"],
    "crypto/ed25519.NewKeyFromSeed": ["Ed25519"],
    "crypto/dsa.GenerateParameters": ["DSA"],
    "crypto/dsa.GenerateKey": ["DSA"],
    "crypto/dsa.Sign": ["DSA"],
    "crypto/dsa.Verify": ["DSA"],
    # crypto/x509 key parse/marshal
    "crypto/x509.ParseECPrivateKey": ["ECDSA"],
    "crypto/x509.MarshalECPrivateKey": ["ECDSA"],
    "crypto/x509.ParsePKCS1PrivateKey": ["RSA"],
    "crypto/x509.ParsePKCS1PublicKey": ["RSA"],
    "crypto/x509.MarshalPKCS1PrivateKey": ["RSA"],
    "crypto/x509.MarshalPKCS1PublicKey": ["RSA"],
    # goxmldsig
    "github.com/russellhaering/goxmldsig.RSASHA1SignatureMethod": ["RSA-Signature", "SHA-1"],
    "github.com/russellhaering/goxmldsig.RSASHA256SignatureMethod": ["RSA-Signature"],
    "github.com/russellhaering/goxmldsig.RSASHA512SignatureMethod": ["RSA-Signature"],
    "github.com/russellhaering/goxmldsig.ECDSASHA1SignatureMethod": ["ECDSA", "SHA-1"],
    "github.com/russellhaering/goxmldsig.ECDSASHA256SignatureMethod": ["ECDSA"],
    "github.com/russellhaering/goxmldsig.ECDSASHA384SignatureMethod": ["ECDSA"],
    "github.com/russellhaering/goxmldsig.ECDSASHA512SignatureMethod": ["ECDSA"],
}

_FAST_HASH_SUMS = {
    "crypto/sha256.Sum256", "crypto/sha256.Sum224",
    "crypto/sha512.Sum384", "crypto/sha512.Sum512", "crypto/sha512.Sum512_256", "crypto/sha512.Sum512_224",
    "golang.org/x/crypto/sha3.Sum224", "golang.org/x/crypto/sha3.Sum256",
    "golang.org/x/crypto/sha3.Sum384", "golang.org/x/crypto/sha3.Sum512",
    "golang.org/x/crypto/blake2b.Sum256", "golang.org/x/crypto/blake2b.Sum384", "golang.org/x/crypto/blake2b.Sum512",
    "golang.org/x/crypto/blake2s.Sum256",
}
_FAST_HASH_NEWS = {
    "crypto/sha256.New", "crypto/sha256.New224",
    "crypto/sha512.New", "crypto/sha512.New384", "crypto/sha512.New512_256", "crypto/sha512.New512_224",
    "golang.org/x/crypto/sha3.New224", "golang.org/x/crypto/sha3.New256",
    "golang.org/x/crypto/sha3.New384", "golang.org/x/crypto/sha3.New512",
}
_JWT_PKGS = {"github.com/golang-jwt/jwt", "github.com/dgrijalva/jwt-go"}
_JOSE_PKGS = {
    "github.com/go-jose/go-jose",
    "gopkg.in/square/go-jose",
    "github.com/lestrrat-go/jwx/jwa",
}
_DEFAULT_PKG_ALIAS = {
    "github.com/go-jose/go-jose": "jose",
    "gopkg.in/square/go-jose": "jose",
}
_RAND_FUNCS = {
    "Int", "Intn", "IntN", "Int31", "Int31n", "Int32", "Int32N",
    "Int63", "Int63n", "Int64", "Int64N", "Uint32", "Uint32N", "Uint64", "Uint64N",
    "Float32", "Float64", "ExpFloat64", "NormFloat64", "Read", "Perm",
}
_STRING_COMPARE_HELPERS = {"strings.EqualFold", "strings.Contains", "strings.HasPrefix",
                           "strings.HasSuffix", "slices.Contains"}
_LOG_PKGS = {"log", "slog", "zap", "logrus", "zerolog"}
_LOG_METHODS = {"print", "printf", "println", "fatal", "fatalf", "fatalln", "panic", "panicf", "panicln",
                "debug", "debugf", "info", "infof", "warn", "warnf", "warning", "error", "errorf", "trace"}
_LOG_RECEIVERS = {"log", "logger", "slog", "l"}
_ERROR_FUNC_RE = re.compile(r"(?:Error|Errorf)$")
_VALUE_WRAPPERS = {"Itoa", "FormatInt", "FormatUint", "Sprintf", "Sprint", "EncodeToString",
                   "String", "Bytes", "ToUpper", "ToLower", "TrimSpace"}
_WRAPPER_NODES = {"binary_expression", "parenthesized_expression", "type_conversion_expression",
                  "slice_expression", "composite_literal", "literal_value", "literal_element"}


# ----------------------------------------------------------------------------- classifiers

def jws_algos(name: str) -> list[str]:
    u = name.strip().upper()
    if re.fullmatch(r"(?:RS|PS)(?:256|384|512)", u):
        return ["JWT-RS256"]
    if re.fullmatch(r"ES(?:256K?|384|512)", u):
        return ["JWT-ES256"]
    if u in {"EDDSA", "ED25519", "ED448"}:
        return ["Ed25519"]
    return []


def jose_const_algos(const_name: str) -> list[str]:
    u = const_name.strip().upper()
    if re.fullmatch(r"(?:RS|PS)(?:256|384|512)", u):
        return ["JWT-RS256"]
    if re.fullmatch(r"ES(?:256K?|384|512)", u):
        return ["JWT-ES256"]
    if u in {"EDDSA", "ED25519"}:
        return ["Ed25519"]
    if u in {"RSA1_5", "RSA_OAEP", "RSA_OAEP_256", "RSA_OAEP_384", "RSA_OAEP_512"}:
        return ["RSA"]
    if u.startswith("ECDH_ES"):
        return ["ECDH"]
    return []


def tls_version_algos(field_name: str, const_name: str) -> list[str] | None:
    if field_name == "MinVersion":
        if const_name in {"VersionSSL30", "VersionTLS10", "VersionTLS11"}:
            return ["TLS-Legacy"]
        if const_name in {"VersionTLS12", "VersionTLS13"}:
            return []
        return None
    if field_name == "MaxVersion":
        if const_name in {"VersionSSL30", "VersionTLS10", "VersionTLS11"}:
            return ["TLS-Legacy"]
        if const_name == "VersionTLS12":
            return ["TLS-1.2"]
        if const_name == "VersionTLS13":
            return []
        return None
    return None


def tls_cipher_suite_algos(const_name: str) -> list[str]:
    u = const_name.upper()
    if "_RC4_" in u:
        return ["RC4"]
    if "_3DES_" in u:
        return ["3DES"]
    return []


def x509_sig_algos(const_name: str) -> list[str]:
    if const_name in {"MD2WithRSA", "MD5WithRSA"}:
        return ["MD5", "RSA-Signature"]
    if const_name == "SHA1WithRSA":
        return ["SHA-1", "RSA-Signature"]
    if re.fullmatch(r"SHA(?:256|384|512)WithRSA(?:PSS)?", const_name):
        return ["RSA-Signature"]
    if const_name == "DSAWithSHA1":
        return ["SHA-1", "DSA"]
    if const_name == "DSAWithSHA256":
        return ["DSA"]
    if const_name == "ECDSAWithSHA1":
        return ["SHA-1", "ECDSA"]
    if re.fullmatch(r"ECDSAWithSHA(?:256|384|512)", const_name):
        return ["ECDSA"]
    if const_name == "PureEd25519":
        return ["Ed25519"]
    return []


def _norm_import_path(raw: str) -> str:
    return _VERSION_SUFFIX.sub("", raw.strip())


def _sensitive(name: str) -> bool:
    return bool(SENSITIVE_NAME.search(name)) and name.strip("_").lower() not in {"key", "keys"}


def _is_password_expr(text: str) -> bool:
    for word in re.findall(r"[A-Za-z_]\w*", text):
        if PASSWORD_NAME.search(word) and not NOT_PASSWORD_NAME.search(word):
            return True
    return False


# ----------------------------------------------------------------------------- analysis

@dataclass
class GoAnalysis:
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


def analyze(text: str, path: str, language: str) -> GoAnalysis | None:
    """Analyse a Go file, or None when Tree-sitter isn't installed or nothing matches."""
    if not _PREFILTER.search(text):
        return None
    if not parsers.available("go"):
        return None
    source = text.encode("utf-8", "replace")
    tree = parsers.parse("go", source)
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
        self.out = GoAnalysis(line_starts=self.line_starts)
        self.seen: set[tuple[int, str]] = set()

        self.has_package = False
        self.imports: dict[str, str] = {}          # local pkg alias -> normalized import path
        self.dot_imports: set[str] = set()         # normalized import paths imported with `.`
        self.decls: dict[tuple[int, str], Any] = {}
        self.declared: Counter[tuple[int, str]] = Counter()
        self.key_lengths: dict[tuple[int, str], int] = {}
        self.hash_vars: set[tuple[int, str]] = set()
        self.rand_vars: set[tuple[int, str]] = set()
        self.quiet_nodes: set[int] = set()         # start_byte of sha1.New inside hmac/pbkdf2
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
        if t in {"interpreted_string_literal", "raw_string_literal"}:
            self.quiet(node, why, algos)
        elif t in {"binary_expression", "parenthesized_expression", "literal_element"}:
            for c in node.named_children:
                self.quiet_strings(c, why, algos)

    def string_value(self, node: Any) -> str | None:
        if node is None:
            return None
        if node.type == "interpreted_string_literal":
            parts = []
            for c in node.named_children:
                if c.type == "interpreted_string_literal_content":
                    parts.append(self.text(c))
                elif c.type == "escape_sequence":
                    raw = self.text(c)
                    parts.append({"\\n": "\n", "\\t": "\t", "\\r": "\r", '\\"': '"', "\\\\": "\\"}.get(raw, raw))
            return "".join(parts)
        if node.type == "raw_string_literal":
            c = next((x for x in node.named_children if x.type == "raw_string_literal_content"), None)
            return self.text(c) if c is not None else ""
        return None

    def note(self, arg: Any, value: Any) -> str:
        if arg is None or arg.type in {"interpreted_string_literal", "raw_string_literal", "int_literal"}:
            return ""
        return f"{self.text(arg)[:60]} = {value!r}"[:120]

    def _scope_id(self, node: Any) -> int:
        cur = node
        while cur is not None:
            if cur.type in {"function_declaration", "method_declaration", "func_literal"}:
                return cur.start_byte
            cur = cur.parent
        return 0

    def _scopes(self, node: Any) -> list[int]:
        """Enclosing function scopes, innermost first (a closure sees its outer functions), then 0."""
        out, cur = [], node
        while cur is not None:
            if cur.type in {"function_declaration", "method_declaration", "func_literal"}:
                out.append(cur.start_byte)
            cur = cur.parent
        return [*out, 0]

    def _owner_scope(self, node: Any, name: str) -> int:
        """The scope whose `name` this use refers to: the nearest that declares it (parameters included)."""
        for scope in self._scopes(node):
            if self.declared[(scope, name)] > 0:
                return scope
        return 0

    def _is_local_shadow(self, node: Any, name: str) -> bool:
        return self._owner_scope(node, name) != 0

    def _resolve_pkg(self, node: Any, name: str) -> str | None:
        if self._is_local_shadow(node, name):
            return None
        if name in self.imports:
            return self.imports[name]
        if not self.has_package:
            return _SNIPPET_STDLIB.get(name)
        return None

    def _call_args(self, call: Any) -> list[Any]:
        al = call.child_by_field_name("arguments")
        return [c for c in al.named_children if c.type != "comment"] if al is not None else []

    def _selector_pkg_sym(self, node: Any) -> tuple[str | None, str]:
        if node.type != "selector_expression":
            return None, ""
        op = node.child_by_field_name("operand")
        fld = node.child_by_field_name("field")
        if op is None or fld is None or op.type != "identifier":
            return None, ""
        return self._resolve_pkg(node, self.text(op)), self.text(fld)

    def _key_size_from_node(self, node: Any) -> int | None:
        if node is None:
            return None
        if node.type == "array_type":
            ln = self.value(node.child_by_field_name("length"))
            return ln if isinstance(ln, int) else None
        if node.type == "call_expression":
            fn = node.child_by_field_name("function")
            args = self._call_args(node)
            if fn is not None and fn.type == "identifier" and self.text(fn) == "make" and len(args) >= 2:
                if args[0].type == "slice_type" and self.text(args[0]) == "[]byte":
                    ln = self.value(args[1])
                    return ln if isinstance(ln, int) else None
        return None

    def value(self, node: Any, depth: int = 0) -> Any:
        if node is None or depth > _MAX_DEPTH:
            return _UNKNOWN
        t = node.type
        if t in {"interpreted_string_literal", "raw_string_literal"}:
            return self.string_value(node)
        if t == "int_literal":
            raw = self.text(node).replace("_", "")
            try:
                return int(raw, 0)
            except ValueError:
                return _UNKNOWN
        if t == "literal_element":
            return self.value(node.named_children[0], depth + 1) if node.named_children else _UNKNOWN
        if t == "parenthesized_expression":
            return self.value(node.named_children[0], depth + 1) if node.named_children else _UNKNOWN
        if t == "identifier":
            name = self.text(node)
            key = (self._owner_scope(node, name), name)
            if key in self.decls and self.declared[key] == 1 and key not in self._resolving:
                self._resolving.add(key)
                try:
                    return self.value(self.decls[key], depth + 1)
                finally:
                    self._resolving.discard(key)
            return _UNKNOWN
        if t == "binary_expression":
            op = node.child_by_field_name("operator")
            op_txt = self.text(op) if op is not None else ""
            left = self.value(node.child_by_field_name("left"), depth + 1)
            right = self.value(node.child_by_field_name("right"), depth + 1)
            if op_txt == "+" and isinstance(left, str) and isinstance(right, str):
                return left + right
            if op_txt == "+" and isinstance(left, int) and isinstance(right, int):
                return left + right
        return _UNKNOWN

    # ------------------------------------------------------------------ collection pass

    def run(self) -> GoAnalysis:
        calls: list[Any] = []
        selectors: list[Any] = []
        composites: list[Any] = []
        assigns: list[Any] = []
        self._walk(self.tree.root_node, calls, selectors, composites, assigns)

        # Second pass: resolve local var metadata (hash writers, AES key lengths, math/rand instances).
        for (scope, name), val in list(self.decls.items()):
            if self.declared[(scope, name)] > 1:
                continue
            ks = self._key_size_from_node(val)
            if ks is not None:
                self.key_lengths[(scope, name)] = ks
            if val.type == "call_expression":
                fn = val.child_by_field_name("function")
                if fn is not None and fn.type == "selector_expression":
                    pkg, sym = self._selector_pkg_sym(fn)
                    if pkg and f"{pkg}.{sym}" in _FAST_HASH_NEWS:
                        self.hash_vars.add((scope, name))
                    elif pkg == "math/rand" and sym == "New":
                        self.rand_vars.add((scope, name))

        # Pre-pass for safe HMAC-SHA1 and PBKDF2-SHA1 so their sha1.New arg is quieted.
        for call in calls:
            self._mark_safe_sha1_args(call)

        for call in calls:
            self._on_call(call)
        for sel in selectors:
            self._on_selector(sel)
        for comp in composites:
            self._on_composite(comp)
        for asn in assigns:
            self._on_tls_field_assign(asn)

        self.out.hits.sort()
        return self.out

    def _walk(self, node: Any, calls: list[Any], selectors: list[Any],
              composites: list[Any], assigns: list[Any]) -> None:
        t = node.type
        if t == "comment":
            return
        if t == "package_clause":
            self.has_package = True
            return
        if t == "import_spec":
            self._on_import_spec(node)
            return
        if t in {"const_spec", "var_spec"}:
            self._on_spec(node)
        elif t == "parameter_declaration":
            scope = self._scope_id(node)
            for c in node.named_children:
                if c.type == "identifier":
                    self.declared[(scope, self.text(c))] += 1
        elif t == "short_var_declaration":
            self._on_short_decl(node)
        elif t == "assignment_statement":
            assigns.append(node)
            left = node.child_by_field_name("left")
            if left is not None:
                scope = self._scope_id(node)
                for c in left.named_children:
                    if c.type == "identifier":
                        self.declared[(scope, self.text(c))] += 1
        elif t in {"inc_statement", "dec_statement"}:
            for c in node.named_children:
                if c.type == "identifier":
                    self.declared[(self._scope_id(node), self.text(c))] += 1
        elif t == "binary_expression":
            op = node.child_by_field_name("operator")
            if op is not None and self.text(op) in {"==", "!="}:
                for side in ("left", "right"):
                    child = node.child_by_field_name(side)
                    if child is not None and child.type in {"interpreted_string_literal", "raw_string_literal"}:
                        self.quiet_strings(child, "only compared against")
        elif t == "field_declaration":
            tag = node.child_by_field_name("tag")
            if tag is not None:  # `json:"alg" jsonschema:"enum=RS256"`: metadata about the field
                self.quiet(tag, "a struct tag (field metadata), not a crypto call")
        elif t == "expression_case":
            val = node.child_by_field_name("value")
            if val is not None:
                for c in val.named_children:
                    self.quiet_strings(c, "a switch case label (compared against)")
        elif t == "call_expression":
            calls.append(node)
        elif t == "selector_expression":
            selectors.append(node)
        elif t == "qualified_type":
            pkg_node, name_node = node.child_by_field_name("package"), node.child_by_field_name("name")
            if (pkg_node is not None and name_node is not None and self.text(name_node) in _JWT_METHOD_TYPES
                    and _norm_import_path(self.imports.get(self.text(pkg_node), "")) in _JWT_PKGS):
                for algo in jws_algos(_JWT_METHOD_TYPES[self.text(name_node)]):
                    self.add(node, algo, "go.jwt", node)
            else:
                self.quiet(node, "a Go type, not a crypto call")
        elif t == "composite_literal":
            composites.append(node)

        for c in node.children:
            self._walk(c, calls, selectors, composites, assigns)

    def _on_import_spec(self, node: Any) -> None:
        self.quiet(node, "an import path, not a crypto call")
        path_node = node.child_by_field_name("path")
        raw = self.string_value(path_node)
        if not raw:
            return
        norm = _norm_import_path(raw)
        name_node = node.child_by_field_name("name")
        if name_node is not None:
            alias = self.text(name_node)
            if alias == "_":
                return
            if alias == ".":
                self.dot_imports.add(norm)
                return
            self.imports[alias] = norm
            return
        local = _DEFAULT_PKG_ALIAS.get(norm, norm.rsplit("/", 1)[-1])
        self.imports[local] = norm

    def _on_spec(self, node: Any) -> None:
        scope = self._scope_id(node)
        names = [c for i, c in enumerate(node.children) if node.field_name_for_child(i) == "name"]
        vals_node = node.child_by_field_name("value")
        vals = vals_node.named_children if vals_node is not None else []
        tnode = node.child_by_field_name("type")
        for idx, nnode in enumerate(names):
            name = self.text(nnode)
            self.declared[(scope, name)] += 1
            if tnode is not None:
                ks = self._key_size_from_node(tnode)
                if ks is not None:
                    self.key_lengths[(scope, name)] = ks
            if idx < len(vals):
                self.decls[(scope, name)] = vals[idx]

    def _on_short_decl(self, node: Any) -> None:
        scope = self._scope_id(node)
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        lnodes = left.named_children if left is not None else []
        rnodes = right.named_children if right is not None else []
        for idx, lnode in enumerate(lnodes):
            if lnode.type == "identifier":
                name = self.text(lnode)
                self.declared[(scope, name)] += 1
                if idx < len(rnodes):
                    self.decls[(scope, name)] = rnodes[idx]

    # ------------------------------------------------------------------ safe SHA-1 args

    def _mark_safe_sha1_args(self, call: Any) -> None:
        fn = call.child_by_field_name("function")
        if fn is None or fn.type != "selector_expression":
            return
        pkg, sym = self._selector_pkg_sym(fn)
        if not pkg:
            return
        args = self._call_args(call)
        hash_arg = None
        if f"{pkg}.{sym}" == "crypto/hmac.New" and args:
            hash_arg = args[0]
        elif pkg == "golang.org/x/crypto/pbkdf2" and sym == "Key" and len(args) >= 5:
            hash_arg = args[4]
        elif pkg == "crypto/pbkdf2" and sym == "Key" and args:
            hash_arg = args[0]
        if hash_arg is not None:
            h_pkg, h_sym = (self._selector_pkg_sym(hash_arg) if hash_arg.type == "selector_expression" else (None, ""))
            if h_pkg == "crypto/sha1" and h_sym == "New":
                self.quiet_nodes.add(hash_arg.start_byte)
                self.quiet(hash_arg, "SHA-1 inside HMAC/PBKDF2 is still secure", frozenset({"SHA-1"}))

    # ------------------------------------------------------------------ calls

    def _on_call(self, call: Any) -> None:
        fn = call.child_by_field_name("function")
        if fn is None:
            return
        args = self._call_args(call)

        # Bare panic("...") or custom error constructors (`newError("ECDSA ...")`)
        if fn.type == "identifier":
            name = self.text(fn)
            if name == "panic":
                for a in args:
                    self.quiet_strings(a, "a panic message")
                return
            if _ERROR_FUNC_RE.search(name):
                for a in args:
                    self.quiet_strings(a, "an error message")
                return
            # Dot-imported crypto function: `New()` from `. "crypto/md5"`
            for pkg in self.dot_imports:
                full = f"{pkg}.{name}"
                if full in _SYMBOLS:
                    for algo in _SYMBOLS[full]:
                        self.add(call, algo, "go.dot_import", call)
            return

        if fn.type != "selector_expression":
            return

        op = fn.child_by_field_name("operand")
        fld = fn.child_by_field_name("field")
        if op is None or fld is None:
            return
        method = self.text(fld)

        # Tracked hash writer: `h.Write([]byte(password))`
        if op.type == "identifier" and method == "Write":
            vname = self.text(op)
            if (self._owner_scope(call, vname), vname) in self.hash_vars and args:
                if _is_password_expr(self.text(args[0])):
                    self.add(call, "Weak-KDF", "go.fast_hash_password", call, f"{vname}.Write(password)")
                    return

        # Tracked math/rand instance: `r.Intn(...)`
        if op.type == "identifier" and method in _RAND_FUNCS:
            vname = self.text(op)
            if (self._owner_scope(call, vname), vname) in self.rand_vars:
                self._check_prng_sink(call)
                return

        pkg, sym = self._selector_pkg_sym(fn)

        # Quieting: string compare helpers, logs, errors (preserve nested calls inside args!)
        if op.type == "identifier":
            op_name = self.text(op)
            if (pkg and f"{pkg}.{sym}" in _STRING_COMPARE_HELPERS) or f"{op_name}.{sym}" in _STRING_COMPARE_HELPERS:
                for a in args:
                    self.quiet_strings(a, "only compared against")
                return
            if (f"{op_name}.{sym}" in {"fmt.Errorf", "errors.New"}
                    or _ERROR_FUNC_RE.search(sym)
                    or (op_name == "fmt" and sym.startswith(("Print", "Fprint")))
                    or op_name in _LOG_PKGS or op_name.lower() in _LOG_RECEIVERS
                    or sym.lower() in _LOG_METHODS and op_name.lower() in _LOG_RECEIVERS):
                for a in args:
                    self.quiet_strings(a, "a log or error message")
                return

        if not pkg:
            return
        full = f"{pkg}.{sym}"

        # math/rand (and math/rand/v2) — NEVER crypto/rand
        if pkg == "math/rand" and sym in _RAND_FUNCS:
            self._check_prng_sink(call)
            return

        # Fast hash over password: sha256.Sum256([]byte(password))
        if full in _FAST_HASH_SUMS and args and _is_password_expr(self.text(args[0])):
            self.add(call, "Weak-KDF", "go.fast_hash_password", call, f"{full} of password")
            return

        # AES-128 via tracked 16-byte key
        if full == "crypto/aes.NewCipher" and args and args[0].type == "identifier":
            kname = self.text(args[0])
            ks = self.key_lengths.get((self._owner_scope(call, kname), kname))
            if ks == 16:
                self.add(args[0], "AES-128", "go.crypto.aes_key_size", call, f"{kname} is 16 bytes")
            return

        # PBKDF2 iteration count: x/crypto (iter index 2), stdlib crypto/pbkdf2 (iter index 3)
        if full in {"golang.org/x/crypto/pbkdf2.Key", "crypto/pbkdf2.Key"}:
            idx = 2 if full.startswith("golang.org/x/crypto/") else 3
            if len(args) > idx:
                it = self.value(args[idx])
                if isinstance(it, int):
                    if it < MIN_KDF_ITERATIONS:
                        self.add(args[idx], "Weak-KDF", "go.pbkdf2", call, self.note(args[idx], it))
                    else:
                        self.quiet(call, f"PBKDF2 uses {it} iterations", frozenset({"Weak-KDF"}))
            return

        # jwt.GetSigningMethod("RS256")
        if pkg in _JWT_PKGS and sym == "GetSigningMethod" and args:
            v = self.value(args[0])
            if isinstance(v, str):
                for algo in jws_algos(v):
                    self.add(args[0], algo, "go.jwt", call, self.note(args[0], v))
            return

        if pkg in _JWT_PKGS and (m := _JWT_PEM_PARSERS.fullmatch(sym)):
            self.add(call, {"RSA": "RSA", "EC": "ECDSA", "Ed": "Ed25519"}[m.group(1)], "go.jwt", call)
            return
        if pkg in _JOSE_PKGS and not args:  # jwx v3: algorithms are functions, jwa.RS256()
            for algo in jose_const_algos(sym):
                self.add(call, algo, "go.jose", call)
            return

        if full in _SYMBOLS:
            for algo in _SYMBOLS[full]:
                if algo == "SHA-1" and fn.start_byte in self.quiet_nodes:
                    continue
                self.add(call, algo, "go.api", call)

    # ------------------------------------------------------------------ selectors

    def _on_selector(self, sel: Any) -> None:
        parent = sel.parent
        if parent is not None and parent.type == "call_expression" and parent.child_by_field_name("function") == sel:
            return
        pkg, sym = self._selector_pkg_sym(sel)
        if not pkg:
            return
        full = f"{pkg}.{sym}"
        if full in _SYMBOLS:
            for algo in _SYMBOLS[full]:
                if algo == "SHA-1" and sel.start_byte in self.quiet_nodes:
                    continue
                self.add(sel, algo, "go.api", sel)
            return
        if pkg == "crypto/x509":
            for algo in x509_sig_algos(sym):
                self.add(sel, algo, "go.x509", sel)
            return
        if pkg in _JWT_PKGS and sym in _JWT_METHOD_TYPES:
            for algo in jws_algos(_JWT_METHOD_TYPES[sym]):
                self.add(sel, algo, "go.jwt", sel)
            return
        if pkg in _JWT_PKGS and sym.startswith("SigningMethod"):
            alg = sym[len("SigningMethod"):]
            for algo in jws_algos(alg):
                self.add(sel, algo, "go.jwt", sel)
            return
        if pkg in _JOSE_PKGS:
            for algo in jose_const_algos(sym):
                self.add(sel, algo, "go.jose", sel)

    # ------------------------------------------------------------------ TLS configs

    def _on_composite(self, comp: Any) -> None:
        tnode = comp.child_by_field_name("type")
        if tnode is None or tnode.type != "qualified_type":
            return
        pkg_node = tnode.child_by_field_name("package")
        name_node = tnode.child_by_field_name("name")
        if pkg_node is None or name_node is None or self.text(name_node) != "Config":
            return
        if self._resolve_pkg(comp, self.text(pkg_node)) != "crypto/tls":
            return
        body = comp.child_by_field_name("body")
        if body is None:
            return
        for elem in body.named_children:
            if elem.type != "keyed_element":
                continue
            key_el = elem.child_by_field_name("key")
            val_el = elem.child_by_field_name("value")
            if key_el is None or val_el is None:
                continue
            fname = self.text(key_el).strip()
            val = val_el.named_children[0] if val_el.named_children else val_el
            self._check_tls_field(fname, val, elem)

    def _on_tls_field_assign(self, asn: Any) -> None:
        left = asn.child_by_field_name("left")
        right = asn.child_by_field_name("right")
        if left is None or right is None or not left.named_children or not right.named_children:
            return
        for lhs, rhs in zip(left.named_children, right.named_children, strict=False):
            if lhs.type != "selector_expression":
                continue
            fld = lhs.child_by_field_name("field")
            if fld is None:
                continue
            fname = self.text(fld)
            if fname in {"MinVersion", "MaxVersion", "CipherSuites"}:
                self._check_tls_field(fname, rhs, asn)

    def _check_tls_field(self, fname: str, val: Any, shown: Any) -> None:
        if fname in {"MinVersion", "MaxVersion"} and val.type == "selector_expression":
            pkg, const = self._selector_pkg_sym(val)
            if pkg == "crypto/tls":
                algos = tls_version_algos(fname, const)
                if algos is None:
                    return
                for algo in algos:
                    self.add(val, algo, "go.tls", shown)
                if not algos:
                    self.quiet(shown, f"TLS {fname} {const} is fine", frozenset({"TLS-Legacy", "TLS-1.2"}))
        elif fname == "CipherSuites" and val.type == "composite_literal":
            body = val.child_by_field_name("body")
            if body is None:
                return
            for item in body.named_children:
                inner = item.named_children[0] if item.type == "literal_element" and item.named_children else item
                if inner.type == "selector_expression":
                    pkg, const = self._selector_pkg_sym(inner)
                    if pkg == "crypto/tls":
                        for algo in tls_cipher_suite_algos(const):
                            self.add(inner, algo, "go.tls.cipher", shown)

    # ------------------------------------------------------------------ PRNG sink tracking

    def _check_prng_sink(self, call: Any) -> None:
        fn = call.child_by_field_name("function")
        args = self._call_args(call)
        if fn is not None and self.text(fn).endswith(".Read") and args and args[0].type == "identifier":
            sink = self.text(args[0])  # rand.Read(key) fills key
            fills = True
        else:
            sink, fills = self._prng_sink(call), False
        # A buffer filled with random bytes and named `key` is a key (a bare `key` elsewhere is usually a map key).
        if sink and (_sensitive(sink) or (fills and sink.strip("_").lower() in {"key", "keys"})):
            self.add(call, "Weak-PRNG", "go.random_secret", call, f"goes to {sink}")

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
            if t == "argument_list":
                outer = parent.parent
                if outer is not None and outer.type == "call_expression":
                    fn = outer.child_by_field_name("function")
                    fname = self.text(fn).rsplit(".", 1)[-1] if fn is not None else ""
                    if fname in _VALUE_WRAPPERS:
                        node = outer
                        continue
                return None
            if t == "keyed_element":
                key = parent.child_by_field_name("key")
                return self.text(key).strip().strip('"`') if key is not None else None
            if t == "index_expression" and parent.child_by_field_name("index") == node:
                node = parent  # alphabet[rand.Intn(len(alphabet))]: the picked element
                continue
            if t == "expression_list":
                node = parent
                continue
            if t in {"short_var_declaration", "assignment_statement"}:
                left = parent.child_by_field_name("left")
                if left is None or not left.named_children:
                    return None
                target = left.named_children[0]
                if target.type == "index_expression":  # b[i] = ...: filling a buffer, named or returned
                    buf = target.child_by_field_name("operand")
                    name = self.text(buf) if buf is not None else ""
                    return name if _sensitive(name) else self._enclosing_func_name(parent)
                return self.text(target)
            if t == "var_spec":
                n = parent.child_by_field_name("name")
                return self.text(n) if n is not None else None
            if t == "return_statement":
                return self._enclosing_func_name(parent)
            return None
        return None

    def _enclosing_func_name(self, node: Any) -> str | None:
        cur = node
        while cur is not None:
            if cur.type in {"function_declaration", "method_declaration"}:
                n = cur.child_by_field_name("name")
                return self.text(n) if n is not None else None
            cur = cur.parent
        return None
