# free signals: https://194-242-56-10.sslip.io/m/gh
"""JavaScript / TypeScript crypto detection on Tree-sitter syntax trees.

The regex rules still run on every JS/TS file. This adds what they can't see:

* **Imports and aliases.** `import { createHash as h } from "node:crypto"; h(ALG)` resolves to
  `crypto.createHash`, and `const ALG = "md5"` (or an enum member, a config object's field, a
  `process.env.X || "md5"` default) is followed to its value.
* **Library APIs by module**, not by name: `xmlenc.decrypt` from `xml-encryption`, `forge.pki.rsa`,
  `new NodeRSA()`, `new EC("secp256k1")` from `elliptic`, tweetnacl, @noble/curves, libsodium.
* **WebCrypto parameter objects**: `subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" })`.
* **Where `Math.random()` goes**: into a secret (`secret: "" + Math.random()`) is a finding; into
  something named like an id is not, and the regex hit for it is marked as noise.

It also marks text the regex should treat as a mention, not a use: strings that are only compared
against (`alg === "RS256"`, `case "sha1":`), log and error messages, and TypeScript literal types.

Scope is the whole file and by name: a variable declared once is followed, anything assigned more
than once is not. That is deliberately simple; it's right for how crypto setup is usually written.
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
    r"crypto|subtle|jwt|jose|jws|forge|random|md5|sha|des|rc4|arcfour|rsa|ecdsa|ecdh|elliptic|ed25519|"
    r"x25519|nacl|noble|sodium|tls|ssl|cipher|pbkdf|minVersion|maxVersion|secureProtocol|xml-?enc|xmldsig|"
    r"blowfish|diffie|curve|secp|prime|alg|aes|P-\d{3}|COSE",
    re.IGNORECASE,
)

_UNKNOWN = object()
_MAX_DEPTH = 8
_COMPARE_OPS = {"===", "!==", "==", "!="}
_MEMBERSHIP = {"includes", "indexOf", "lastIndexOf", "has", "startsWith", "endsWith"}
_LOG_CALLS = {"log", "debug", "debuglog", "info", "warn", "warning", "error", "trace", "fatal", "notice",
              "verbose", "silly", "deprecate", "assert", "fail", "emitwarning"}
_LOG_OBJECTS = {"console", "logger", "log", "logging"}
_ERROR_CTOR = re.compile(r"(?:Error|Exception|Warning)$")
# Calls that pass a value through (Math.floor(Math.random() * n), String(x), x.toString(36)...).
_VALUE_WRAPPERS = {"floor", "round", "ceil", "trunc", "abs", "String", "Number", "parseInt", "parseFloat",
                   "toString", "toFixed", "toPrecision", "substring", "substr", "slice", "padStart", "padEnd",
                   "repeat", "join", "concat", "replace", "toUpperCase", "toLowerCase", "from", "fill", "map"}
_WRAPPER_NODES = {"binary_expression", "parenthesized_expression", "template_substitution", "template_string",
                  "unary_expression", "ternary_expression", "as_expression", "satisfies_expression",
                  "non_null_expression", "array", "spread_element", "await_expression"}
_TS_WRAPPERS = {"parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression",
                "type_assertion", "await_expression"}
_GLOBALS = {"CryptoJS": "crypto-js", "forge": "node-forge", "nacl": "tweetnacl", "KEYUTIL": "jsrsasign.KEYUTIL",
            "KJUR": "jsrsasign.KJUR", "sodium": "libsodium-wrappers"}
# Bare names that mean something without an import. Any other name that isn't imported or declared in
# the file (a parameter, a global from a script tag) resolves to nothing, so a parameter called `md5`
# isn't taken for the md5 package.
_KNOWN_GLOBALS = {"crypto", "Math", "window", "self", "globalThis", "global"}
_CRYPTOJS_SUBMODULES = {"md5": "MD5", "sha1": "SHA1", "tripledes": "TripleDES", "rc4": "RC4",
                        "mode-ecb": "mode.ECB", "hmac-md5": "HmacMD5", "hmac-sha1": "HmacSHA1"}
_JWT_MODULES = {"jsonwebtoken", "express-jwt", "jose", "jws", "passport-jwt", "koa-jwt", "@fastify/jwt",
                "fastify-jwt", "@nestjs/jwt", "jwt-simple", "njwt", "jwt-decode"}

# References to library APIs that are one algorithm whatever their arguments: (qualname pattern, algorithm).
_REFERENCES: list[tuple[re.Pattern[str], str]] = [(re.compile(p), a) for p, a in [
    (r"^crypto\.(?:publicEncrypt|privateDecrypt|privateEncrypt|publicDecrypt)$", "RSA"),
    (r"^crypto\.(?:createDiffieHellman|getDiffieHellman|createDiffieHellmanGroup|DiffieHellman)$", "DH"),
    (r"^crypto\.(?:createECDH|ECDH)$", "ECDH"),
    (r"^xml-encryption\.(?:encrypt|decrypt|encryptKeyInfo|decryptKeyInfo)$", "RSA"),
    (r"^node-rsa(?:\.|$)", "RSA"),
    (r"^node-forge\.(?:pki\.)?rsa(?:\.|$)", "RSA"),
    (r"^node-forge\.(?:pki\.)?ed25519(?:\.|$)", "Ed25519"),
    (r"^node-forge\.md\.md5(?:\.|$)|^node-forge\.md5(?:\.|$)", "MD5"),
    (r"^node-forge\.md\.sha1(?:\.|$)|^node-forge\.sha1(?:\.|$)", "SHA-1"),
    (r"^node-forge\.des(?:\.|$)", "DES"),
    (r"^crypto-js\.(?:algo\.)?MD5(?:\.|$)", "MD5"),
    (r"^crypto-js\.(?:algo\.)?SHA1(?:\.|$)", "SHA-1"),
    (r"^crypto-js\.(?:algo\.)?DES(?:\.|$)", "DES"),
    (r"^crypto-js\.(?:algo\.)?TripleDES(?:\.|$)", "3DES"),
    (r"^crypto-js\.(?:algo\.)?RC4(?:Drop)?(?:\.|$)", "RC4"),
    (r"^crypto-js\.mode\.ECB(?:\.|$)", "AES-ECB"),
    (r"^(?:md5|js-md5|blueimp-md5|spark-md5|md5-hex|md5-file)(?:\.|$)", "MD5"),
    (r"^(?:sha1|js-sha1)(?:\.|$)", "SHA-1"),
    (r"^elliptic\.ec(?:\.|$)", "ECDSA"),
    (r"^elliptic\.eddsa(?:\.|$)", "Ed25519"),
    (r"^tweetnacl\.sign(?:\.|$)", "Ed25519"),
    (r"^tweetnacl\.(?:box|scalarMult)(?:\.|$)", "ECDH"),
    (r"^libsodium-wrappers(?:-sumo)?\.crypto_sign", "Ed25519"),
    (r"^libsodium-wrappers(?:-sumo)?\.crypto_(?:box|kx|scalarmult)", "ECDH"),
    (r"^@noble/(?:curves/)?ed(?:25519|448)\.(?:x25519|x448)(?:\.|$)", "ECDH"),
    (r"^@noble/(?:curves/)?ed(?:25519|448)(?:\.|$)", "Ed25519"),
    (r"^@noble/(?:curves/)?(?:secp256k1|p256|p384|p521|nist)\.\w+\.getSharedSecret$", "ECDH"),
    (r"^@noble/(?:curves/)?(?:secp256k1|p256|p384|p521|nist)(?:\.|$)", "ECDSA"),
]]

_SUBTLE_ALG_ARG = {"generateKey": 0, "importKey": 2, "sign": 0, "verify": 0, "encrypt": 0, "decrypt": 0,
                   "deriveKey": 0, "deriveBits": 0, "wrapKey": 3, "unwrapKey": 3, "digest": 0}


# ----------------------------------------------------------------------------- classifiers

def hash_algos(name: str) -> list[str]:
    """MD5 / SHA-1 / SHA-224 inside a hash or signature name (md5, RSA-SHA1, sha1WithRSAEncryption)."""
    n = name.lower().replace("_", "-")
    out = []
    if re.search(r"(?<![a-z0-9])md[45](?![0-9])|md5", n):
        out.append("MD5")
    if re.search(r"sha-?1(?![0-9])", n) and "hmac" not in n:
        out.append("SHA-1")
    if re.search(r"sha-?224", n):
        out.append("SHA-224")
    return out


def cipher_algos(name: str) -> list[str]:
    """Algorithms in an OpenSSL / node-forge cipher name (des-ede3-cbc, aes-128-ecb, bf-cbc, AES-ECB)."""
    n = name.lower()
    if n.startswith(("des-ede", "des3", "3des", "tripledes")):
        return ["3DES"]
    if n.startswith("des"):
        return ["DES"]
    if n.startswith(("rc4", "arcfour")):
        return ["RC4"]
    if n == "bf" or n.startswith(("bf-", "blowfish")):
        return ["Blowfish"]
    out = []
    if n.startswith(("aes", "id-aes")):
        if "ecb" in n:
            out.append("AES-ECB")
        if re.match(r"(?:id-)?aes-?128", n):
            out.append("AES-128")
    return out


def keypair_algos(kind: str) -> list[str]:
    """crypto.generateKeyPair(type): rsa, rsa-pss, dsa, ec, ed25519, ed448, x25519, x448, dh."""
    return {"rsa": ["RSA"], "rsa-pss": ["RSA"], "dsa": ["DSA"], "ec": ["ECDSA"], "ed25519": ["Ed25519"],
            "ed448": ["Ed25519"], "x25519": ["ECDH"], "x448": ["ECDH"], "dh": ["DH"]}.get(kind.lower(), [])


def jwt_algos(value: Any) -> list[str]:
    """JWS algorithm names (RS256, PS384, ES256K, EdDSA) in a string or a list of strings."""
    values = value if isinstance(value, list) else [value]
    out: list[str] = []
    for v in values:
        if not isinstance(v, str):
            continue
        u = v.strip().upper()
        algo = ("JWT-RS256" if re.fullmatch(r"(?:RS|PS)(?:256|384|512)", u)
                else "JWT-ES256" if re.fullmatch(r"ES(?:256K?|384|512)", u)
                else "Ed25519" if u in {"EDDSA", "ED25519", "ED448"} else None)
        if algo and algo not in out:
            out.append(algo)
    return out


def webcrypto_algos(value: Any) -> list[str]:
    """Algorithms in a WebCrypto AlgorithmIdentifier: "RSA-OAEP" or { name, namedCurve, hash, length }."""
    params = value if isinstance(value, dict) else {}
    name = value if isinstance(value, str) else params.get("name")
    if not isinstance(name, str):
        return []
    n = name.upper()
    out = []
    if n in {"RSA-OAEP", "RSAES-PKCS1-V1_5"}:
        out.append("RSA")
    elif n in {"RSASSA-PKCS1-V1_5", "RSA-PSS"}:
        out.append("RSA-Signature")
    elif n == "ECDSA":
        out.append("ECDSA")
    elif n == "ECDH" or n in {"X25519", "X448"}:
        out.append("ECDH")
    elif n in {"ED25519", "ED448", "EDDSA"}:
        out.append("Ed25519")
    elif n in {"SHA-1", "SHA1"}:
        out.append("SHA-1")
    elif n.startswith("AES-"):
        if params.get("length") == 128:
            out.append("AES-128")
    elif n == "PBKDF2":
        it = params.get("iterations")
        if isinstance(it, int) and it < MIN_KDF_ITERATIONS:
            out.append("Weak-KDF")
    h = params.get("hash")
    h = h.get("name") if isinstance(h, dict) else h
    if isinstance(h, str) and h.upper() in {"SHA-1", "SHA1"} and n != "HMAC":
        out.append("SHA-1")
    return out


def tls_pair_algos(key: str, value: Any) -> list[str] | None:
    """For a TLS option (minVersion, maxVersion, secureProtocol, ciphers): the weak algorithms it sets,
    [] when the value is known and fine, None when it isn't a TLS option or the value is unknown."""
    if not isinstance(value, str):
        return None
    if key == "minVersion":
        return ["TLS-Legacy"] if value in {"TLSv1", "TLSv1.1", "SSLv3"} else []
    if key == "maxVersion":
        return ["TLS-Legacy"] if value in {"TLSv1", "TLSv1.1", "SSLv3"} else ["TLS-1.2"] if value == "TLSv1.2" else []
    if key == "secureProtocol":
        legacy = re.fullmatch(r"(?:TLSv1|TLSv1_1|SSLv3|SSLv2)_(?:client_|server_)?method", value)
        return ["TLS-Legacy"] if legacy else []
    if key == "ciphers":
        out = []
        for entry in re.split(r"[:,\s]+", value):
            if not entry or entry[0] in "!-":
                continue
            e = entry.upper()
            algo = ("RC4" if "RC4" in e else "3DES" if "3DES" in e or "DES-CBC3" in e
                    else "DES" if re.search(r"(?:^|-)DES(?:-|$)", e) else None)
            if algo and algo not in out:
                out.append(algo)
        return out
    return None


def _sensitive(name: str) -> bool:
    """A name that holds a secret (sessionToken, apiKey, secret, salt), but not a bare React/list `key`."""
    return bool(SENSITIVE_NAME.search(name)) and name.strip("_").lower() not in {"key", "keys"}


# ----------------------------------------------------------------------------- analysis

@dataclass
class JsAnalysis:
    # (line_start, line_end, algorithm, rule_id, matched)
    hits: list[tuple[int, int, str, str, str]] = field(default_factory=list)
    # (start_byte, end_byte, algorithms or None for all, why): regex hits inside are only mentions
    quiet: list[tuple[int, int, frozenset[str] | None, str]] = field(default_factory=list)
    line_starts: list[int] = field(default_factory=list)

    def quiet_reason(self, line: int, col: int, line_text: str, algorithm: str) -> str | None:
        """Why a regex match at (line, col) is only a mention, if it is (1-based line, character column)."""
        if not self.quiet or not 0 < line <= len(self.line_starts):
            return None
        pos = self.line_starts[line - 1] + len(line_text[:col].encode("utf-8", "replace"))
        for start, end, algos, why in self.quiet:
            if start <= pos < end and (algos is None or algorithm in algos):
                return why
        return None


def analyze(text: str, path: str, language: str) -> JsAnalysis | None:
    """Analyse a JS/TS file, or None when Tree-sitter isn't installed (or the file has nothing to find)."""
    if not _PREFILTER.search(text):  # first: checking for the parsers imports Tree-sitter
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
        self.out = JsAnalysis(line_starts=self.line_starts)
        self.seen: set[tuple[int, str]] = set()
        self.imports: dict[str, str] = {}          # local name -> qualified name ("crypto.createHash")
        self.decls: dict[str, tuple[Any, str]] = {}  # name -> (value node, ".key" for destructuring or "")
        self.declared: Counter[str] = Counter()     # declarations + assignments per name
        self.functions: set[str] = set()
        self._resolving: set[str] = set()

    # ------------------------------------------------------------------ helpers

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

    @staticmethod
    def args(call: Any) -> list[Any]:
        a = call.child_by_field_name("arguments")
        return [c for c in a.named_children if c.type != "comment"] if a is not None else []

    @staticmethod
    def string_value(node: Any) -> str | None:
        if node is None or node.type != "string":
            return None
        return "".join(c.text.decode("utf-8", "replace") if c.type == "string_fragment"
                       else c.text.decode("utf-8", "replace")[1:] for c in node.named_children)

    def key_name(self, key: Any) -> str | None:
        if key is None:
            return None
        if key.type in {"property_identifier", "identifier", "private_property_identifier"}:
            return self.text(key)
        return self.string_value(key)

    def note(self, arg: Any, value: Any) -> str:
        """`[ALG = 'md5']` when the value came from a name rather than a literal at the call."""
        if arg.type in {"string", "template_string", "number", "object", "array"}:
            return ""
        return f"{self.text(arg)[:60]} = {value!r}"[:120]

    # ------------------------------------------------------------------ name resolution

    @staticmethod
    def norm_module(module: str) -> str:
        m = module.strip()
        m = m.removeprefix("node:")
        m = re.sub(r"\.(?:c|m)?js$", "", m)
        if m.startswith("crypto-js/"):
            sub = m[len("crypto-js/"):]
            return "crypto-js." + _CRYPTOJS_SUBMODULES.get(sub, sub)
        if m == "crypto-browserify":
            return "crypto"
        return m

    @staticmethod
    def norm_qual(q: str) -> str:
        for prefix in ("globalThis.", "window.", "self.", "global."):
            if q.startswith(prefix):
                q = q[len(prefix):]
                break
        if q == "crypto.webcrypto" or q.startswith("crypto.webcrypto."):
            q = "crypto" + q[len("crypto.webcrypto"):]
        return q

    def module_of_call(self, node: Any) -> str | None:
        """`require("x")` or `import("x")` -> "x"."""
        if node.type != "call_expression":
            return None
        fn = node.child_by_field_name("function")
        if fn is None or self.text(fn) not in {"require", "import"}:
            return None
        args = self.args(node)
        value = self.string_value(args[0]) if args else None
        return self.norm_module(value) if value else None

    def qualname(self, node: Any, depth: int = 0) -> str | None:
        """The dotted name an expression refers to, through imports and aliases ("crypto.subtle.sign")."""
        if node is None or depth > _MAX_DEPTH:
            return None
        t = node.type
        if t in _TS_WRAPPERS:
            inner = node.named_children[0] if node.named_children else None
            return self.qualname(inner, depth + 1)
        if t == "identifier":
            name = self.text(node)
            if name in self.imports:
                return self.imports[name]
            if name in self.decls:
                if self.declared[name] != 1 or name in self._resolving:
                    return None
                value, suffix = self.decls[name]
                self._resolving.add(name)
                try:
                    base = self.qualname(value, depth + 1)
                finally:
                    self._resolving.discard(name)
                return self.norm_qual(base + suffix) if base else None
            if name in self.functions:
                return None
            return _GLOBALS.get(name) or (name if name in _KNOWN_GLOBALS else None)
        if t == "member_expression":
            base = self.qualname(node.child_by_field_name("object"), depth + 1)
            prop = node.child_by_field_name("property")
            return self.norm_qual(f"{base}.{self.text(prop)}") if base and prop is not None else None
        if t == "subscript_expression":
            base = self.qualname(node.child_by_field_name("object"), depth + 1)
            key = self.string_value(node.child_by_field_name("index"))
            return self.norm_qual(f"{base}.{key}") if base and key else None
        if t == "call_expression":
            return self.module_of_call(node)
        return None

    # ------------------------------------------------------------------ constant evaluation

    def value(self, node: Any, depth: int = 0) -> Any:
        """The constant value of an expression (str, int, list, dict, None) or _UNKNOWN."""
        if node is None or depth > _MAX_DEPTH:
            return _UNKNOWN
        t = node.type
        if t == "string":
            return self.string_value(node)
        if t == "template_string":
            if any(c.type == "template_substitution" for c in node.named_children):
                return _UNKNOWN
            return "".join(self.text(c) for c in node.named_children if c.type == "string_fragment")
        if t == "__enum__":
            return {k: self.value(v, depth + 1) for k, v in node.members.items()}
        if t == "number":
            raw = self.text(node).replace("_", "")
            try:
                return int(raw, 0) if not re.search(r"[.eE]", raw) or raw.lower().startswith("0x") else int(float(raw))
            except ValueError:
                return _UNKNOWN
        if t in {"true", "false"}:
            return t == "true"
        if t in {"null", "undefined"}:
            return None
        if t in _TS_WRAPPERS:
            return self.value(node.named_children[0], depth + 1) if node.named_children else _UNKNOWN
        if t == "identifier":
            name = self.text(node)
            if name == "undefined":
                return None
            if name in self.decls and self.declared[name] == 1 and name not in self._resolving:
                value, suffix = self.decls[name]
                self._resolving.add(name)
                try:
                    v = self.value(value, depth + 1)
                finally:
                    self._resolving.discard(name)
                return v.get(suffix[1:], _UNKNOWN) if suffix and isinstance(v, dict) else (_UNKNOWN if suffix else v)
            return _UNKNOWN
        if t in {"member_expression", "subscript_expression"}:
            obj = self.value(node.child_by_field_name("object"), depth + 1)
            if t == "member_expression":
                prop = node.child_by_field_name("property")
                key = self.text(prop) if prop is not None else None
            else:
                key = self.value(node.child_by_field_name("index"), depth + 1)
            if isinstance(obj, dict) and isinstance(key, str):
                return obj.get(key, _UNKNOWN)
            if isinstance(obj, list) and isinstance(key, int) and 0 <= key < len(obj):
                return obj[key]
            return _UNKNOWN
        if t == "array":
            return [self.value(c, depth + 1) for c in node.named_children if c.type != "comment"]
        if t == "object":
            out: dict[str, Any] = {}
            for c in node.named_children:
                if c.type == "pair":
                    k = self.key_name(c.child_by_field_name("key"))
                    if k is not None:
                        out[k] = self.value(c.child_by_field_name("value"), depth + 1)
                elif c.type == "shorthand_property_identifier":
                    out[self.text(c)] = self.value_of_name(self.text(c), depth + 1)
            return out
        if t == "binary_expression":
            op = node.child_by_field_name("operator")
            op = self.text(op) if op is not None else ""
            left = self.value(node.child_by_field_name("left"), depth + 1)
            if op in {"||", "??"}:
                if left is not _UNKNOWN and (left if op == "||" else left is not None):
                    return left
                return self.value(node.child_by_field_name("right"), depth + 1)
            right = self.value(node.child_by_field_name("right"), depth + 1)
            if op == "+" and isinstance(left, str) and isinstance(right, (str, int)):
                return left + str(right)
            return _UNKNOWN
        if t == "call_expression":  # Object.freeze({...}) / Object.freeze([...])
            fn = node.child_by_field_name("function")
            args = self.args(node)
            if fn is not None and self.text(fn) == "Object.freeze" and args:
                return self.value(args[0], depth + 1)
        return _UNKNOWN

    def value_of_name(self, name: str, depth: int) -> Any:
        if name in self.decls and self.declared[name] == 1 and not self.decls[name][1]:
            return self.value(self.decls[name][0], depth)
        return _UNKNOWN

    # ------------------------------------------------------------------ collection

    def run(self) -> JsAnalysis:
        calls, members, pairs, maths = [], [], [], []
        stack = [self.tree.root_node]
        while stack:
            node = stack.pop()
            t = node.type
            if t == "import_statement":
                self.on_import(node)
            elif t == "variable_declarator":
                self.on_declarator(node)
            elif t in {"assignment_expression", "augmented_assignment_expression"}:
                left = node.child_by_field_name("left")
                if left is not None and left.type == "identifier":
                    self.declared[self.text(left)] += 1
            elif t == "enum_declaration":
                self.on_enum(node)
            elif t in {"function_declaration", "generator_function_declaration", "class_declaration"}:
                name = node.child_by_field_name("name")
                if name is not None:
                    self.functions.add(self.text(name))
            elif t in {"call_expression", "new_expression"}:
                calls.append(node)
            elif t == "member_expression":
                members.append(node)
            elif t == "pair":
                pairs.append(node)
            elif t == "binary_expression":
                self.on_comparison(node)
            elif t == "switch_case":
                self.quiet_strings(node.child_by_field_name("value"), "a switch case label (compared against)")
            elif t == "literal_type":
                self.quiet(node, "a TypeScript type, not a runtime value")
                continue
            elif t == "throw_statement":  # throw "msg", throw `msg`, and throw makeError("msg", ...)
                for c in node.named_children:
                    for part in self.args(c) if c.type == "call_expression" else [c]:
                        self.quiet_strings(part, "an error message")
            elif t == "comment":
                continue
            stack.extend(node.children)

        for node in calls:
            self.on_call(node, maths)
        for node in members:
            parent = node.parent
            if parent is not None and (parent.type == "member_expression" or (
                    parent.type in {"call_expression", "new_expression"}
                    and parent.child_by_field_name("function" if parent.type == "call_expression" else "constructor") == node)):
                continue  # part of a longer chain, or the callee (handled with the call)
            q = self.qualname(node)
            if q:
                self.on_reference(q, node, node)
        for node in pairs:
            self.on_pair(node)
        for node in maths:
            self.on_random(node)
        self.out.hits.sort()
        return self.out

    def on_import(self, node: Any) -> None:
        source = node.child_by_field_name("source")
        for c in node.named_children:
            if c.type == "import_require_clause":
                ident = next((x for x in c.named_children if x.type == "identifier"), None)
                src = self.string_value(c.child_by_field_name("source"))
                if ident is not None and src:
                    self.imports[self.text(ident)] = self.norm_module(src)
            elif c.type == "import_clause":
                module = self.norm_module(self.string_value(source) or "")
                if not module:
                    continue
                for part in c.named_children:
                    if part.type == "identifier":
                        self.imports[self.text(part)] = module
                    elif part.type == "namespace_import":
                        ident = next((x for x in part.named_children if x.type == "identifier"), None)
                        if ident is not None:
                            self.imports[self.text(ident)] = module
                    elif part.type == "named_imports":
                        for spec in part.named_children:
                            if spec.type != "import_specifier":
                                continue
                            name = spec.child_by_field_name("name")
                            alias = spec.child_by_field_name("alias") or name
                            if name is not None:
                                self.imports[self.text(alias)] = self.norm_qual(
                                    f"{module}.{self.key_name(name)}")

    def on_declarator(self, node: Any) -> None:
        name, value = node.child_by_field_name("name"), node.child_by_field_name("value")
        if name is None:
            return
        if name.type == "identifier":
            n = self.text(name)
            self.declared[n] += 1
            if value is not None:
                self.decls[n] = (value, "")
        elif name.type == "object_pattern" and value is not None:
            for part in name.named_children:
                if part.type == "shorthand_property_identifier_pattern":
                    n = self.text(part)
                    self.declared[n] += 1
                    self.decls[n] = (value, "." + n)
                elif part.type == "pair_pattern":
                    key, target = part.child_by_field_name("key"), part.child_by_field_name("value")
                    k = self.key_name(key)
                    if target is not None and target.type == "identifier" and k:
                        n = self.text(target)
                        self.declared[n] += 1
                        self.decls[n] = (value, "." + k)

    def on_enum(self, node: Any) -> None:
        name, body = node.child_by_field_name("name"), node.child_by_field_name("body")
        if name is None or body is None:
            return
        # Recorded as a const object, so Alg.MD5 evaluates to its string value.
        members = {}
        for m in body.named_children:
            if m.type == "enum_assignment":
                k = self.key_name(m.child_by_field_name("name"))
                if k:
                    members[k] = m.child_by_field_name("value")
        n = self.text(name)
        self.declared[n] += 1
        self.decls[n] = (_EnumNode(members), "")

    # ------------------------------------------------------------------ quieting

    def on_comparison(self, node: Any) -> None:
        op = node.child_by_field_name("operator")
        if op is None or self.text(op) not in _COMPARE_OPS:
            return
        for side in ("left", "right"):
            child = node.child_by_field_name(side)
            if child is not None and child.type in {"string", "template_string"}:
                self.quiet_strings(child, "only compared against")

    def quiet_strings(self, node: Any, why: str) -> None:
        """Mark the string parts of a message expression (not code inside ${...} or nested calls)."""
        if node is None:
            return
        t = node.type
        if t == "string":
            self.quiet(node, why)
        elif t == "template_string":
            for c in node.named_children:
                if c.type == "string_fragment":
                    self.quiet(c, why)
        elif t == "binary_expression":
            self.quiet_strings(node.child_by_field_name("left"), why)
            self.quiet_strings(node.child_by_field_name("right"), why)
        elif t == "parenthesized_expression":
            for c in node.named_children:
                self.quiet_strings(c, why)
        elif t == "ternary_expression":
            self.quiet_strings(node.child_by_field_name("consequence"), why)
            self.quiet_strings(node.child_by_field_name("alternative"), why)

    # ------------------------------------------------------------------ calls and references

    def callee(self, node: Any) -> Any:
        return node.child_by_field_name("function" if node.type == "call_expression" else "constructor")

    @staticmethod
    def name_node(node: Any) -> Any:
        """Where a reference is reported: the method name of `a\n  .b.c`, so the line matches the regex's."""
        if node.type == "member_expression":
            prop = node.child_by_field_name("property")
            if prop is not None:
                return prop
        return node

    def on_call(self, node: Any, maths: list[Any]) -> None:
        fn = self.callee(node)
        if fn is None:
            return
        args = self.args(node)
        method = None
        if fn.type == "member_expression":
            prop = fn.child_by_field_name("property")
            method = self.text(prop) if prop is not None else None
            root = fn.child_by_field_name("object")
            while root is not None and root.type == "member_expression":
                root = root.child_by_field_name("object")
            root_name = self.text(root) if root is not None and root.type == "identifier" else ""
        else:
            root_name = ""
        name = method or (self.text(fn) if fn.type == "identifier" else "")

        # Messages, comparisons: what the regex finds in these strings is only a mention.
        if node.type == "new_expression" and _ERROR_CTOR.search(name or ""):
            for a in args:
                self.quiet_strings(a, "an error message")
        elif name.lower() in _LOG_CALLS or root_name.lower() in _LOG_OBJECTS:
            for a in args:
                self.quiet_strings(a, "a log message")
        elif method in _MEMBERSHIP:
            for a in args:
                if a.type in {"string", "template_string"}:
                    self.quiet_strings(a, "only compared against")

        q = self.qualname(fn)
        if not q:
            return
        if q == "Math.random":
            maths.append(node)
            return
        self.on_known_call(q, node, args)
        self.on_reference(q, fn, node)

    def on_reference(self, q: str, node: Any, shown: Any) -> None:
        for pattern, algo in _REFERENCES:
            if pattern.search(q):
                self.add(self.name_node(node), algo, "js.api", shown)
                return

    def first_arg_values(self, args: list[Any], index: int) -> tuple[Any, Any] | None:
        if len(args) <= index:
            return None
        v = self.value(args[index])
        return None if v is _UNKNOWN else (args[index], v)

    def on_known_call(self, q: str, node: Any, args: list[Any]) -> None:
        tail = q.rsplit(".", 1)[-1]
        if q == "crypto.createHash":
            got = self.first_arg_values(args, 0)
            if got and isinstance(got[1], str):
                arg, v = got
                for algo in hash_algos(v):
                    self.add(arg, algo, "js.crypto.createHash", node, self.note(arg, v))
                if re.fullmatch(r"sha-?(?:224|256|384|512)|sha3-\d+|sha512-\d+", v.lower()):
                    self.fast_hash_password(node, v)
        elif q in {"crypto.createCipheriv", "crypto.createDecipheriv", "crypto.createCipher",
                   "crypto.createDecipher", "node-forge.cipher.createCipher", "node-forge.cipher.createDecipher"}:
            got = self.first_arg_values(args, 0)
            if got and isinstance(got[1], str):
                for algo in cipher_algos(got[1]):
                    self.add(got[0], algo, "js.crypto.cipher", node, self.note(*got))
        elif q in {"crypto.generateKeyPair", "crypto.generateKeyPairSync"}:
            got = self.first_arg_values(args, 0)
            if got and isinstance(got[1], str):
                for algo in keypair_algos(got[1]):
                    self.add(got[0], algo, "js.crypto.generateKeyPair", node, self.note(*got))
        elif q in {"crypto.createSign", "crypto.createVerify", "crypto.sign", "crypto.verify"}:
            got = self.first_arg_values(args, 0)
            if got and isinstance(got[1], str):
                v = got[1].lower()
                sig = "ECDSA" if "ecdsa" in v else "DSA" if re.search(r"(?<!ec)dsa", v) else "RSA-Signature"
                # The signature family comes from the API (reported where the call is, like the regex);
                # a weak hash comes from the name passed in (reported on that argument's line).
                self.add(self.name_node(self.callee(node)), sig, "js.crypto.sign", node, self.note(*got))
                for algo in hash_algos(v):
                    self.add(got[0], algo, "js.crypto.sign", node, self.note(*got))
        elif q in {"crypto.pbkdf2", "crypto.pbkdf2Sync"}:
            got = self.first_arg_values(args, 2)
            if got and isinstance(got[1], int) and got[1] < MIN_KDF_ITERATIONS:
                self.add(got[0], "Weak-KDF", "js.crypto.pbkdf2", node, self.note(*got))
        elif q.startswith("crypto.subtle.") and tail in _SUBTLE_ALG_ARG:
            got = self.first_arg_values(args, _SUBTLE_ALG_ARG[tail])
            if got:
                arg, v = got
                for algo in webcrypto_algos(v):
                    self.add(self.evidence(arg, "name"), algo, "js.webcrypto", node, self.note(arg, v))
            if tail == "deriveKey" and len(args) > 2:  # the derived key's algorithm, e.g. AES-128
                derived = self.value(args[2])
                for algo in webcrypto_algos(derived) if derived is not _UNKNOWN else []:
                    self.add(self.evidence(args[2], "name"), algo, "js.webcrypto", node)
        elif q == "jsrsasign.KEYUTIL.generateKeypair":
            got = self.first_arg_values(args, 0)
            if got and isinstance(got[1], str):
                algo = {"RSA": "RSA", "EC": "ECDSA"}.get(got[1].upper())
                if algo:
                    self.add(got[0], algo, "js.jsrsasign", node, self.note(*got))
        root = q.split(".", 1)[0]
        if root in _JWT_MODULES:
            for arg in args:  # positional names: jose.importPKCS8(pem, "RS256"), jwt-simple encode(p, k, "RS256")
                v = self.value(arg)
                if isinstance(v, str):
                    for algo in jwt_algos(v):
                        self.add(arg, algo, "js.jwt", node, self.note(arg, v))

    def evidence(self, arg: Any, key: str) -> Any:
        """The `key:` pair's value inside an object literal argument (its line is where the choice is)."""
        if arg.type == "object":
            for c in arg.named_children:
                if c.type == "pair" and self.key_name(c.child_by_field_name("key")) == key:
                    return c.child_by_field_name("value")
        return arg

    def fast_hash_password(self, create: Any, name: str) -> None:
        """createHash("sha256").update(password): a fast hash used to store or check a password."""
        member = create.parent
        if member is None or member.type != "member_expression":
            return
        prop = member.child_by_field_name("property")
        update = member.parent
        if prop is None or self.text(prop) != "update" or update is None or update.type != "call_expression":
            return
        for a in self.args(update):
            for ident in _identifiers(a):
                n = self.text(ident)
                if PASSWORD_NAME.search(n) and not NOT_PASSWORD_NAME.search(n):
                    self.add(create, "Weak-KDF", "js.fast_hash_password", update, f"{name} of {n}")
                    return

    # ------------------------------------------------------------------ object options

    def on_pair(self, node: Any) -> None:
        key = self.key_name(node.child_by_field_name("key"))
        value_node = node.child_by_field_name("value")
        if not key or value_node is None:
            return
        if key in {"minVersion", "maxVersion", "secureProtocol", "ciphers"}:
            v = self.value(value_node)
            algos = tls_pair_algos(key, v)
            if algos is None:
                return
            for algo in algos:
                self.add(value_node, algo, "js.tls_option", node, self.note(value_node, v))
            if not algos:  # the whole `key: value` pair: a regex match may start at the key
                self.quiet(node, f"{key} {v!r} is fine", frozenset({"TLS-Legacy", "TLS-1.2"}))
        elif key in {"alg", "algorithm", "algorithms"}:
            v = self.value(value_node)
            if v is not _UNKNOWN:
                for algo in jwt_algos(v):
                    self.add(value_node, algo, "js.jwt", node, self.note(value_node, v))

    # ------------------------------------------------------------------ Math.random()

    def on_random(self, call: Any) -> None:
        found = self.random_sink(call)
        if found is None:
            return
        sink, where = found
        if _sensitive(sink):
            self.add(call, "Weak-PRNG", "js.random_secret", call, f"goes to {sink}")
        else:  # the whole `name = ...Math.random()...`: the regex's match may start at the name
            self.quiet(where, f"Math.random() goes to `{sink}`, which isn't named like a secret",
                       frozenset({"Weak-PRNG"}))

    def random_sink(self, call: Any) -> tuple[str, Any] | None:
        """Where a Math.random() value ends up: (the variable, property or function name, its node)."""
        node = call
        for _ in range(16):
            parent = node.parent
            if parent is None:
                return None
            t = parent.type
            if t in _WRAPPER_NODES:
                node = parent
                continue
            if t == "member_expression" and parent.child_by_field_name("object") == node:
                node = parent
                continue
            if t == "call_expression" and parent.child_by_field_name("function") == node:
                node = parent
                continue
            if t == "arguments":
                outer = parent.parent
                fn = outer.child_by_field_name("function") if outer is not None and outer.type == "call_expression" else None
                fname = self.text(fn).rsplit(".", 1)[-1] if fn is not None else ""
                if fname in _VALUE_WRAPPERS:
                    node = outer
                    continue
                return None
            name: str | None = None
            if t == "variable_declarator":
                target = parent.child_by_field_name("name")
                name = self.text(target) if target is not None and target.type == "identifier" else None
            elif t in {"assignment_expression", "augmented_assignment_expression"}:
                left = parent.child_by_field_name("left")  # all of it: session.id is a session's secret
                name = self.text(left) if left is not None else None
            elif t == "pair":
                name = self.key_name(parent.child_by_field_name("key"))
            elif t == "jsx_expression":
                attr = parent.parent
                if attr is not None and attr.type == "jsx_attribute" and attr.named_children:
                    return self.text(attr.named_children[0]), attr
            elif t == "return_statement" or (t == "arrow_function" and parent.child_by_field_name("body") == node):
                name = self.function_name(parent)
            return (name, parent) if name else None
        return None

    def function_name(self, node: Any) -> str | None:
        while node is not None:
            if node.type in {"function_declaration", "method_definition", "generator_function_declaration"}:
                name = node.child_by_field_name("name")
                return self.text(name) if name is not None else None
            if node.type in {"arrow_function", "function_expression", "function"}:
                parent = node.parent
                if parent is not None and parent.type == "variable_declarator":
                    name = parent.child_by_field_name("name")
                    return self.text(name) if name is not None else None
                if parent is not None and parent.type == "pair":
                    return self.key_name(parent.child_by_field_name("key"))
                return None
            node = node.parent
        return None


class _EnumNode:
    """Stands in for a value node: an enum evaluates to {member: value}."""

    type = "__enum__"

    def __init__(self, members: dict[str, Any]):
        self.members = members


def _identifiers(node: Any) -> list[Any]:
    out, stack = [], [node]
    while stack:
        n = stack.pop()
        if n.type in {"identifier", "property_identifier", "shorthand_property_identifier"}:
            out.append(n)
        stack.extend(n.named_children)
    return out
