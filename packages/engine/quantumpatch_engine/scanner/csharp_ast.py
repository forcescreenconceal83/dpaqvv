# free signals: https://194-242-56-10.sslip.io/m/gh
"""C# crypto detection on Tree-sitter syntax trees.

The regex rules still run on every `.cs` file. This adds what they can't see:

* **Using aliases, constants and per-method tracking.** `using H = System.Security.Cryptography.MD5;`,
  `using static ...;`, `const string ALG = "MD" + "5"`, `static readonly`, `??` defaults, verbatim
  and raw strings; plus per-method tracking for `SHA256.Create()` / `ComputeHash(password)`,
  `Aes.Create()` with `Mode = CipherMode.ECB` or `KeySize = 128` (including object initializers),
  and `new Random()` instances.
* **System.Security.Cryptography and .NET TLS APIs**: `MD5`, `SHA1`, `DES`, `TripleDES`, `RSA`,
  `ECDsa`, `ECDiffieHellman`, `DSA`, `HashAlgorithm.Create`, `SymmetricAlgorithm.Create`,
  `AsymmetricAlgorithm.Create`, `CryptoConfig.CreateFromName`, `ECCurve.NamedCurves.*`,
  `CngAlgorithm.*`, `Rfc2898DeriveBytes` (including 2-arg 1,000-iteration default and `Pbkdf2`),
  `PasswordDeriveBytes`, `KeyDerivation.Pbkdf2`, `SslProtocols` and `SecurityProtocolType`
  (quieting `Tls12 | Tls13`!).
* **Libraries**: `Microsoft.IdentityModel.Tokens.SecurityAlgorithms`, `JWT.Algorithms.*`,
  `Jose.JwsAlgorithm` / `JweAlgorithm` / `JweEncryption`, and BouncyCastle.NET digests, engines,
  signers, agreements and generators.
* **Weak PRNG into secrets** (`System.Random`, `Random.Shared` — never `RandomNumberGenerator`), and
  **HMACSHA1 / PBKDF2-SHA1 quieting**.

It also marks false positives as mentions: `using` directives, type annotations (`ECDsa?`,
`typeof(ECDsa)`, casts, generics), comparisons (`==`, `!=`, `.Equals`), `switch` statements and
expressions, logs/exceptions (preserving code inside `$"...{expr}"` interpolations), and
`[Obsolete]` / `[SuppressMessage]` attributes.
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
    r"Cryptography|MD5|SHA1|SHA256|SHA384|SHA512|DES|TripleDES|RC4|Blowfish|Aes|Rijndael|CipherMode|"
    r"RSA|ECDsa|ECDiffieHellman|ECDH|DSA|Ed25519|ECCurve|CngAlgorithm|HashAlgorithmName|"
    r"Rfc2898DeriveBytes|PasswordDeriveBytes|KeyDerivation|SslProtocols|SecurityProtocolType|"
    r"Random|SecurityAlgorithms|JwsAlgorithm|JweAlgorithm|JweEncryption|"
    r"RS(?:256|384|512)|PS(?:256|384|512)|ES(?:256|384|512)|EdDSA|BouncyCastle|Digest|Engine|"
    r"secp|P256|P384|P521|nistP|TLS|SSL|xmldsig|xmlenc|COSE|HashData|ComputeHash|KeySize",
    re.IGNORECASE,
)

_UNKNOWN = object()
_MAX_DEPTH = 8
_COMPARE_METHODS = {"Equals", "Contains", "StartsWith", "EndsWith", "IndexOf", "LastIndexOf"}
_LOG_OBJECTS = {"console", "debug", "trace", "log", "logger", "_logger", "serilog"}
_LOG_PREFIXES = ("Write", "Log")
_QUIET_ATTRS = {"Obsolete", "ObsoleteAttribute", "SuppressMessage", "SuppressMessageAttribute"}
_ERROR_CLASS_RE = re.compile(r"(?:Exception|Error)$")

# Known BCL / library simple class names (ignored if shadowed by a local type declaration).
_KNOWN_TYPES: dict[str, str] = {
    "MD5": "System.Security.Cryptography.MD5",
    "MD5CryptoServiceProvider": "System.Security.Cryptography.MD5CryptoServiceProvider",
    "MD5Cng": "System.Security.Cryptography.MD5Cng",
    "MD5Managed": "System.Security.Cryptography.MD5Managed",
    "HMACMD5": "System.Security.Cryptography.HMACMD5",
    "SHA1": "System.Security.Cryptography.SHA1",
    "SHA1CryptoServiceProvider": "System.Security.Cryptography.SHA1CryptoServiceProvider",
    "SHA1Managed": "System.Security.Cryptography.SHA1Managed",
    "SHA1Cng": "System.Security.Cryptography.SHA1Cng",
    "HMACSHA1": "System.Security.Cryptography.HMACSHA1",
    "SHA256": "System.Security.Cryptography.SHA256",
    "SHA256Managed": "System.Security.Cryptography.SHA256Managed",
    "SHA256CryptoServiceProvider": "System.Security.Cryptography.SHA256CryptoServiceProvider",
    "SHA384": "System.Security.Cryptography.SHA384",
    "SHA384Managed": "System.Security.Cryptography.SHA384Managed",
    "SHA512": "System.Security.Cryptography.SHA512",
    "SHA512Managed": "System.Security.Cryptography.SHA512Managed",
    "HashAlgorithm": "System.Security.Cryptography.HashAlgorithm",
    "HashAlgorithmName": "System.Security.Cryptography.HashAlgorithmName",
    "SymmetricAlgorithm": "System.Security.Cryptography.SymmetricAlgorithm",
    "AsymmetricAlgorithm": "System.Security.Cryptography.AsymmetricAlgorithm",
    "CryptoConfig": "System.Security.Cryptography.CryptoConfig",
    "DES": "System.Security.Cryptography.DES",
    "DESCryptoServiceProvider": "System.Security.Cryptography.DESCryptoServiceProvider",
    "TripleDES": "System.Security.Cryptography.TripleDES",
    "TripleDESCryptoServiceProvider": "System.Security.Cryptography.TripleDESCryptoServiceProvider",
    "TripleDESCng": "System.Security.Cryptography.TripleDESCng",
    "Aes": "System.Security.Cryptography.Aes",
    "AesManaged": "System.Security.Cryptography.AesManaged",
    "AesCryptoServiceProvider": "System.Security.Cryptography.AesCryptoServiceProvider",
    "AesCng": "System.Security.Cryptography.AesCng",
    "Rijndael": "System.Security.Cryptography.Rijndael",
    "RijndaelManaged": "System.Security.Cryptography.RijndaelManaged",
    "CipherMode": "System.Security.Cryptography.CipherMode",
    "RSA": "System.Security.Cryptography.RSA",
    "RSACryptoServiceProvider": "System.Security.Cryptography.RSACryptoServiceProvider",
    "RSACng": "System.Security.Cryptography.RSACng",
    "RSAManaged": "System.Security.Cryptography.RSAManaged",
    "ECDsa": "System.Security.Cryptography.ECDsa",
    "ECDsaCng": "System.Security.Cryptography.ECDsaCng",
    "ECDsaCryptoServiceProvider": "System.Security.Cryptography.ECDsaCryptoServiceProvider",
    "ECDiffieHellman": "System.Security.Cryptography.ECDiffieHellman",
    "ECDiffieHellmanCng": "System.Security.Cryptography.ECDiffieHellmanCng",
    "DSA": "System.Security.Cryptography.DSA",
    "DSACryptoServiceProvider": "System.Security.Cryptography.DSACryptoServiceProvider",
    "DSACng": "System.Security.Cryptography.DSACng",
    "ECCurve": "System.Security.Cryptography.ECCurve",
    "CngAlgorithm": "System.Security.Cryptography.CngAlgorithm",
    "Rfc2898DeriveBytes": "System.Security.Cryptography.Rfc2898DeriveBytes",
    "PasswordDeriveBytes": "System.Security.Cryptography.PasswordDeriveBytes",
    "KeyDerivation": "Microsoft.AspNetCore.Cryptography.KeyDerivation.KeyDerivation",
    "SslProtocols": "System.Security.Authentication.SslProtocols",
    "SecurityProtocolType": "System.Net.SecurityProtocolType",
    "Random": "System.Random",
    "RandomNumberGenerator": "System.Security.Cryptography.RandomNumberGenerator",
    "SecurityAlgorithms": "Microsoft.IdentityModel.Tokens.SecurityAlgorithms",
    "JwsAlgorithm": "Jose.JwsAlgorithm",
    "JweAlgorithm": "Jose.JweAlgorithm",
    "JweEncryption": "Jose.JweEncryption",
    # JWT.NET algorithms
    "RS256Algorithm": "JWT.Algorithms.RS256Algorithm",
    "RS384Algorithm": "JWT.Algorithms.RS384Algorithm",
    "RS512Algorithm": "JWT.Algorithms.RS512Algorithm",
    "ES256Algorithm": "JWT.Algorithms.ES256Algorithm",
    "ES384Algorithm": "JWT.Algorithms.ES384Algorithm",
    "ES512Algorithm": "JWT.Algorithms.ES512Algorithm",
    # BouncyCastle.NET
    "MD5Digest": "Org.BouncyCastle.Crypto.Digests.MD5Digest",
    "MD4Digest": "Org.BouncyCastle.Crypto.Digests.MD4Digest",
    "SHA1Digest": "Org.BouncyCastle.Crypto.Digests.SHA1Digest",
    "SHA224Digest": "Org.BouncyCastle.Crypto.Digests.SHA224Digest",
    "DesEngine": "Org.BouncyCastle.Crypto.Engines.DesEngine",
    "DesEdeEngine": "Org.BouncyCastle.Crypto.Engines.DesEdeEngine",
    "RC4Engine": "Org.BouncyCastle.Crypto.Engines.RC4Engine",
    "BlowfishEngine": "Org.BouncyCastle.Crypto.Engines.BlowfishEngine",
    "RsaEngine": "Org.BouncyCastle.Crypto.Engines.RsaEngine",
    "RsaKeyPairGenerator": "Org.BouncyCastle.Crypto.Generators.RsaKeyPairGenerator",
    "ECDsaSigner": "Org.BouncyCastle.Crypto.Signers.ECDsaSigner",
    "ECKeyPairGenerator": "Org.BouncyCastle.Crypto.Generators.ECKeyPairGenerator",
    "DsaSigner": "Org.BouncyCastle.Crypto.Signers.DsaSigner",
    "DsaKeyPairGenerator": "Org.BouncyCastle.Crypto.Generators.DsaKeyPairGenerator",
    "Ed25519Signer": "Org.BouncyCastle.Crypto.Signers.Ed25519Signer",
    "Ed25519KeyPairGenerator": "Org.BouncyCastle.Crypto.Generators.Ed25519KeyPairGenerator",
    "ECDHBasicAgreement": "Org.BouncyCastle.Crypto.Agreement.ECDHBasicAgreement",
    "X25519Agreement": "Org.BouncyCastle.Crypto.Agreement.X25519Agreement",
    "DHBasicAgreement": "Org.BouncyCastle.Crypto.Agreement.DHBasicAgreement",
    "DHKeyPairGenerator": "Org.BouncyCastle.Crypto.Generators.DHKeyPairGenerator",
}

_FAST_HASH_TYPES = {
    "System.Security.Cryptography.SHA256", "System.Security.Cryptography.SHA256Managed",
    "System.Security.Cryptography.SHA256CryptoServiceProvider",
    "System.Security.Cryptography.SHA384", "System.Security.Cryptography.SHA384Managed",
    "System.Security.Cryptography.SHA512", "System.Security.Cryptography.SHA512Managed",
}
_AES_TYPES = {
    "System.Security.Cryptography.Aes", "System.Security.Cryptography.AesManaged",
    "System.Security.Cryptography.AesCryptoServiceProvider", "System.Security.Cryptography.AesCng",
    "System.Security.Cryptography.Rijndael", "System.Security.Cryptography.RijndaelManaged",
}
_RAND_METHODS = {"Next", "NextInt64", "NextSingle", "NextDouble", "NextBytes"}
_VALUE_WRAPPERS = {"ToString", "Convert", "ToHexString", "ToBase64String", "ToUpper", "ToLower", "Format", "Substring"}
_WRAPPER_NODES = {"binary_expression", "parenthesized_expression", "cast_expression", "conditional_expression",
                  "interpolated_string_expression", "interpolation"}

# Direct FQN patterns -> algorithm
_REFERENCES: list[tuple[re.Pattern[str], str]] = [(re.compile(p), a) for p, a in [
    # Hashes
    (r"^System\.Security\.Cryptography\.MD5(?:\.(?:Create|HashData))?$", "MD5"),
    (r"^System\.Security\.Cryptography\.MD5(?:CryptoServiceProvider|Cng|Managed)$", "MD5"),
    (r"^System\.Security\.Cryptography\.HMACMD5$", "MD5"),
    (r"^System\.Security\.Cryptography\.HashAlgorithmName\.MD5$", "MD5"),
    (r"^System\.Security\.Cryptography\.SHA1(?:\.(?:Create|HashData))?$", "SHA-1"),
    (r"^System\.Security\.Cryptography\.SHA1(?:CryptoServiceProvider|Managed|Cng)$", "SHA-1"),
    (r"^System\.Security\.Cryptography\.HashAlgorithmName\.SHA1$", "SHA-1"),
    # Symmetric
    (r"^System\.Security\.Cryptography\.DES(?:\.Create)?$", "DES"),
    (r"^System\.Security\.Cryptography\.DESCryptoServiceProvider$", "DES"),
    (r"^System\.Security\.Cryptography\.TripleDES(?:\.Create)?$", "3DES"),
    (r"^System\.Security\.Cryptography\.TripleDES(?:CryptoServiceProvider|Cng)$", "3DES"),
    (r"^System\.Security\.Cryptography\.CipherMode\.ECB$", "AES-ECB"),
    # Asymmetric & curves
    (r"^System\.Security\.Cryptography\.RSA(?:\.Create)?$", "RSA"),
    (r"^System\.Security\.Cryptography\.RSA(?:CryptoServiceProvider|Cng|Managed)$", "RSA"),
    (r"^System\.Security\.Cryptography\.ECDsa(?:\.Create)?$", "ECDSA"),
    (r"^System\.Security\.Cryptography\.ECDsa(?:Cng|CryptoServiceProvider)$", "ECDSA"),
    (r"^System\.Security\.Cryptography\.ECCurve\.NamedCurves\.(?:nistP(?:256|384|521)|brainpoolP\d+[rt]1)$", "ECDSA"),
    (r"^System\.Security\.Cryptography\.CngAlgorithm\.ECDsaP(?:256|384|521)$", "ECDSA"),
    (r"^System\.Security\.Cryptography\.ECDiffieHellman(?:\.Create)?$", "ECDH"),
    (r"^System\.Security\.Cryptography\.ECDiffieHellmanCng$", "ECDH"),
    (r"^System\.Security\.Cryptography\.CngAlgorithm\.ECDiffieHellmanP(?:256|384|521)$", "ECDH"),
    (r"^System\.Security\.Cryptography\.DSA(?:\.Create)?$", "DSA"),
    (r"^System\.Security\.Cryptography\.DSA(?:CryptoServiceProvider|Cng)$", "DSA"),
    # PasswordDeriveBytes is always weak
    (r"^System\.Security\.Cryptography\.PasswordDeriveBytes$", "Weak-KDF"),
    # JWT.NET
    (r"^JWT\.Algorithms\.RS(?:256|384|512)Algorithm$", "JWT-RS256"),
    (r"^JWT\.Algorithms\.ES(?:256|384|512)Algorithm$", "JWT-ES256"),
    # BouncyCastle.NET
    (r"^Org\.BouncyCastle\.Crypto\.Digests\.MD[45]Digest$", "MD5"),
    (r"^Org\.BouncyCastle\.Crypto\.Digests\.SHA1Digest$", "SHA-1"),
    (r"^Org\.BouncyCastle\.Crypto\.Digests\.SHA224Digest$", "SHA-224"),
    (r"^Org\.BouncyCastle\.Crypto\.Engines\.DesEngine$", "DES"),
    (r"^Org\.BouncyCastle\.Crypto\.Engines\.DesEdeEngine$", "3DES"),
    (r"^Org\.BouncyCastle\.Crypto\.Engines\.RC4Engine$", "RC4"),
    (r"^Org\.BouncyCastle\.Crypto\.Engines\.BlowfishEngine$", "Blowfish"),
    (r"^Org\.BouncyCastle\.Crypto\.Engines\.RsaEngine$", "RSA"),
    (r"^Org\.BouncyCastle\.Crypto\.Generators\.RsaKeyPairGenerator$", "RSA"),
    (r"^Org\.BouncyCastle\.Crypto\.Signers\.ECDsaSigner$", "ECDSA"),
    (r"^Org\.BouncyCastle\.Crypto\.Generators\.ECKeyPairGenerator$", "ECDSA"),
    (r"^Org\.BouncyCastle\.Crypto\.Signers\.DsaSigner$", "DSA"),
    (r"^Org\.BouncyCastle\.Crypto\.Generators\.DsaKeyPairGenerator$", "DSA"),
    (r"^Org\.BouncyCastle\.Crypto\.Signers\.Ed25519Signer$", "Ed25519"),
    (r"^Org\.BouncyCastle\.Crypto\.Generators\.Ed25519KeyPairGenerator$", "Ed25519"),
    (r"^Org\.BouncyCastle\.Crypto\.Agreement\.ECDHBasicAgreement$", "ECDH"),
    (r"^Org\.BouncyCastle\.Crypto\.Agreement\.X25519Agreement$", "ECDH"),
    (r"^Org\.BouncyCastle\.Crypto\.Agreement\.DHBasicAgreement$", "DH"),
    (r"^Org\.BouncyCastle\.Crypto\.Generators\.DHKeyPairGenerator$", "DH"),
]]


# ----------------------------------------------------------------------------- classifiers

def cs_hash_algos(name: str) -> list[str]:
    n = name.strip().upper().replace("_", "-")
    if "MD5" in n or n in {"MD2", "MD4"}:
        return ["MD5"]
    if n in {"SHA", "SHA-1", "SHA1"}:
        return ["SHA-1"]
    if n in {"SHA-224", "SHA224"}:
        return ["SHA-224"]
    return []


def cs_cipher_algos(name: str) -> list[str]:
    n = name.strip().upper()
    if n in {"TRIPLEDES", "3DES", "DESEDE"}:
        return ["3DES"]
    if n == "DES":
        return ["DES"]
    if n in {"RC4", "ARCFOUR"}:
        return ["RC4"]
    if n == "BLOWFISH":
        return ["Blowfish"]
    return []


def cs_security_algos(const_name: str) -> list[str]:
    """Microsoft.IdentityModel.Tokens.SecurityAlgorithms constants."""
    u = const_name.strip().upper()
    if u.startswith(("RSASHA", "RSASSAPSS")):
        return ["JWT-RS256"]
    if u.startswith("ECDSASHA"):
        return ["JWT-ES256"]
    if u.startswith(("RSAPKCS1", "RSAOAEP")):
        return ["RSA"]
    if "SHA1" in u and "HMAC" not in u:
        return ["SHA-1"]
    if u.startswith("AES128"):
        return ["AES-128"]
    return []


def cs_jose_algos(type_name: str, member: str) -> list[str]:
    """Jose.JwsAlgorithm, Jose.JweAlgorithm, Jose.JweEncryption enum members."""
    u = member.strip().upper()
    if type_name == "JwsAlgorithm":
        if re.fullmatch(r"(?:RS|PS)(?:256|384|512)", u):
            return ["JWT-RS256"]
        if re.fullmatch(r"ES(?:256|384|512)", u):
            return ["JWT-ES256"]
    elif type_name == "JweAlgorithm":
        if u.startswith("RSA"):
            return ["RSA"]
        if u.startswith("ECDH_ES"):
            return ["ECDH"]
    elif type_name == "JweEncryption":
        if u.startswith("A128"):
            return ["AES-128"]
    return []


def cs_tls_algos(member: str) -> list[str]:
    if member in {"Ssl2", "Ssl3", "Tls", "Tls11"}:
        return ["TLS-Legacy"]
    if member == "Tls12":
        return ["TLS-1.2"]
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
class CSharpAnalysis:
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


def analyze(text: str, path: str, language: str) -> CSharpAnalysis | None:
    """Analyse a C# file, or None when Tree-sitter isn't installed or nothing matches."""
    if not _PREFILTER.search(text):
        return None
    if not parsers.available("csharp"):
        return None
    source = text.encode("utf-8", "replace")
    tree = parsers.parse("csharp", source)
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
        self.out = CSharpAnalysis(line_starts=self.line_starts)
        self.seen: set[tuple[int, str]] = set()

        self.aliases: dict[str, str] = {}          # using alias -> FQN
        self.static_usings: set[str] = set()       # using static FQN
        self.local_types: set[str] = set()
        self.decls: dict[tuple[int, str], Any] = {}
        self.declared: Counter[tuple[int, str]] = Counter()
        self.var_types: dict[tuple[int, str], str] = {}
        self.quiet_nodes: set[int] = set()         # start_byte of safe HashAlgorithmName.SHA1 / Tls12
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
        if t in {"string_literal", "verbatim_string_literal", "raw_string_literal"}:
            self.quiet(node, why, algos)
        elif t == "interpolated_string_expression":
            for c in node.named_children:
                if c.type == "string_content":
                    self.quiet(c, why, algos)
        elif t in {"binary_expression", "parenthesized_expression", "argument", "attribute_argument",
                   "constant_pattern", "cast_expression"}:
            for c in node.named_children:
                self.quiet_strings(c, why, algos)

    def string_value(self, node: Any) -> str | None:
        if node is None:
            return None
        if node.type == "string_literal":
            parts = []
            for c in node.named_children:
                if c.type == "string_literal_content":
                    parts.append(self.text(c))
                elif c.type == "escape_sequence":
                    raw = self.text(c)
                    parts.append({"\\n": "\n", "\\t": "\t", "\\r": "\r", '\\"': '"', "\\\\": "\\"}.get(raw, raw))
            return "".join(parts)
        if node.type == "verbatim_string_literal":
            raw = self.text(node)
            if raw.startswith('@"') and raw.endswith('"'):
                return raw[2:-1].replace('""', '"')
        if node.type == "raw_string_literal":
            raw = self.text(node).strip('"')
            return raw
        return None

    def note(self, arg: Any, value: Any) -> str:
        if arg is None or arg.type in {"string_literal", "verbatim_string_literal", "integer_literal"}:
            return ""
        return f"{self.text(arg)[:60]} = {value!r}"[:120]

    def _scope_id(self, node: Any) -> int:
        cur = node
        while cur is not None:
            if cur.type in {"method_declaration", "constructor_declaration", "local_function_statement",
                            "property_declaration", "accessor_declaration"}:
                return cur.start_byte
            cur = cur.parent
        return 0

    def _dotted(self, node: Any) -> list[str] | None:
        if node is None:
            return None
        t = node.type
        if t in {"parenthesized_expression", "nullable_type"}:
            return self._dotted(node.named_children[0]) if node.named_children else None
        if t == "identifier":
            return [self.text(node)]
        if t == "member_access_expression":
            expr = self._dotted(node.child_by_field_name("expression"))
            name = node.child_by_field_name("name")
            return [*expr, self.text(name)] if expr and name is not None else None
        if t == "qualified_name":
            q = self._dotted(node.child_by_field_name("qualifier"))
            n = node.child_by_field_name("name")
            return [*q, self.text(n)] if q and n is not None else None
        if t == "generic_name":
            return [self.text(node.named_children[0])] if node.named_children else None
        return None

    def _resolve(self, node: Any, parts: list[str] | None) -> str | None:
        if not parts:
            return None
        first, rest = parts[0], parts[1:]
        if first in self.local_types:
            return None
        if first in self.aliases:
            return ".".join([self.aliases[first], *rest])
        # Already FQN?
        if len(parts) >= 2 and first in {"System", "Microsoft", "Org", "JWT", "Jose"}:
            return ".".join(parts)
        known = _KNOWN_TYPES.get(first)
        if known:
            return ".".join([known, *rest])
        if len(parts) == 1:
            for su in self.static_usings:
                if su.endswith(("SslProtocols", "SecurityProtocolType", "SecurityAlgorithms", "CipherMode")):
                    return f"{su}.{first}"
        return None

    def _lookup_var_type(self, node: Any, name: str) -> str | None:
        scope = self._scope_id(node)
        return self.var_types.get((scope, name)) or self.var_types.get((0, name))

    def _call_args(self, node: Any) -> list[Any]:
        al = node.child_by_field_name("arguments")
        if al is None:
            return []
        return [c.named_children[-1] if c.type == "argument" and c.named_children else c
                for c in al.named_children if c.type != "comment"]

    def _arg_name(self, arg_wrapper: Any) -> str | None:
        if arg_wrapper.type == "argument":
            nc = arg_wrapper.child_by_field_name("name")
            if nc is not None:
                return self.text(nc)
        return None

    def _raw_args(self, node: Any) -> list[Any]:
        al = node.child_by_field_name("arguments")
        return [c for c in al.named_children if c.type == "argument"] if al is not None else []

    def value(self, node: Any, depth: int = 0) -> Any:
        if node is None or depth > _MAX_DEPTH:
            return _UNKNOWN
        t = node.type
        if t == "argument":
            return self.value(node.named_children[-1], depth + 1) if node.named_children else _UNKNOWN
        if t in {"string_literal", "verbatim_string_literal", "raw_string_literal"}:
            v = self.string_value(node)
            return _UNKNOWN if v is None else v
        if t == "integer_literal":
            raw = self.text(node).replace("_", "").rstrip("lLuU")
            try:
                return int(raw, 0)
            except ValueError:
                return _UNKNOWN
        if t == "parenthesized_expression":
            return self.value(node.named_children[0], depth + 1) if node.named_children else _UNKNOWN
        if t == "identifier":
            name = self.text(node)
            scope = self._scope_id(node)
            for key in ((scope, name), (0, name)):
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
            if op_txt == "??":
                return left if left is not _UNKNOWN and left is not None else self.value(
                    node.child_by_field_name("right"), depth + 1
                )
            right = self.value(node.child_by_field_name("right"), depth + 1)
            if op_txt == "+" and isinstance(left, str) and isinstance(right, (str, int)):
                return left + str(right)
            if op_txt == "+" and isinstance(left, int) and isinstance(right, int):
                return left + right
        return _UNKNOWN

    # ------------------------------------------------------------------ collection

    def run(self) -> CSharpAnalysis:
        invocations: list[Any] = []
        creations: list[Any] = []
        members: list[Any] = []
        assigns: list[Any] = []
        self._walk(self.tree.root_node, invocations, creations, members, assigns)

        # Second pass: resolve var types from initializers (`var sha = SHA256.Create()`, `var rng = new Random()`)
        for (scope, name), val in list(self.decls.items()):
            if self.declared[(scope, name)] > 1:
                continue
            if val.type == "object_creation_expression":
                fqn = self._resolve(val, self._dotted(val.child_by_field_name("type")))
                if fqn:
                    self.var_types[(scope, name)] = fqn
            elif val.type == "invocation_expression":
                fn = val.child_by_field_name("function")
                fqn = self._resolve(val, self._dotted(fn))
                if fqn and fqn.endswith(".Create"):
                    base = fqn[:-len(".Create")]
                    if base in _FAST_HASH_TYPES or base in _AES_TYPES:
                        self.var_types[(scope, name)] = base

        # Pre-pass: quiet safe HMACSHA1 / PBKDF2 SHA1 / `Tls12 | Tls13`
        for node in invocations:
            self._mark_safe_args(node)
        for node in creations:
            self._mark_safe_args(node)

        for node in invocations:
            self._on_invocation(node)
        for node in creations:
            self._on_creation(node)
        for node in members:
            self._on_member(node)
        for node in assigns:
            self._on_assignment(node)

        self.out.hits.sort()
        return self.out

    def _walk(self, node: Any, invs: list[Any], creas: list[Any], mems: list[Any], assigns: list[Any]) -> None:
        t = node.type
        if t == "comment":
            return
        if t == "using_directive":
            self._on_using(node)
            return
        if t in {"class_declaration", "struct_declaration", "interface_declaration",
                 "record_declaration", "enum_declaration"}:
            n = node.child_by_field_name("name")
            if n is not None:
                self.local_types.add(self.text(n))
        elif t == "variable_declaration":
            tnode = node.child_by_field_name("type")
            if tnode is not None and tnode.type != "implicit_type":
                self.quiet(tnode, "a C# type, not a crypto call")
            self._on_var_decl(node)
        elif t == "parameter":
            tnode = node.child_by_field_name("type")
            if tnode is not None:
                self.quiet(tnode, "a parameter type, not a crypto call")
        elif t == "method_declaration":
            ret = node.child_by_field_name("returns")
            if ret is not None:
                self.quiet(ret, "a return type, not a crypto call")
        elif t == "property_declaration":
            tnode = node.child_by_field_name("type")
            if tnode is not None:
                self.quiet(tnode, "a property type, not a crypto call")
        elif t == "cast_expression":
            tnode = node.child_by_field_name("type")
            if tnode is not None:
                self.quiet(tnode, "a cast type, not a crypto call")
        elif t == "typeof_expression":
            self.quiet(node, "a typeof() expression, not a crypto call")
            return
        elif t == "declaration_pattern":
            tnode = node.child_by_field_name("type")
            if tnode is not None:
                self.quiet(tnode, "a pattern type, not a crypto call")
        elif t == "type_argument_list":
            self.quiet(node, "a type reference, not a crypto call")
            return
        elif t == "base_list":  # base types are types; C# 12 primary-constructor base arguments are code
            for c in node.named_children:
                if c.type == "argument_list":
                    self._walk(c, invs, creas, mems, assigns)
                else:
                    self.quiet(c, "a type reference, not a crypto call")
            return
        elif t == "attribute":
            aname = node.child_by_field_name("name")
            aargs = next((c for c in node.named_children if c.type == "attribute_argument_list"), None)
            if aname is not None and aargs is not None and self.text(aname).rsplit(".", 1)[-1] in _QUIET_ATTRS:
                for c in aargs.named_children:
                    self.quiet_strings(c, "an attribute message")
            return
        elif t in {"throw_statement", "throw_expression"}:
            for c in node.named_children:
                if c.type == "object_creation_expression":
                    for a in self._call_args(c):
                        self.quiet_strings(a, "an exception message")
                else:
                    self.quiet_strings(c, "an exception message")
        elif t == "constant_pattern":
            self.quiet_strings(node, "a switch/pattern label (compared against)")
        elif t == "binary_expression":
            op = node.child_by_field_name("operator")
            op_txt = self.text(op) if op is not None else ""
            if op_txt in {"==", "!="}:
                for side in ("left", "right"):
                    child = node.child_by_field_name(side)
                    if child is not None and child.type in {"string_literal", "verbatim_string_literal", "raw_string_literal"}:
                        self.quiet_strings(child, "only compared against")
            elif op_txt == "|":
                self._check_tls_bitwise_or(node)
        elif t == "assignment_expression":
            assigns.append(node)
            left = node.child_by_field_name("left")
            if left is not None and left.type == "identifier":
                self.declared[(self._scope_id(node), self.text(left))] += 1
        elif t == "invocation_expression":
            invs.append(node)
        elif t == "object_creation_expression":
            creas.append(node)
        elif t == "member_access_expression":
            mems.append(node)

        for c in node.children:
            self._walk(c, invs, creas, mems, assigns)

    def _on_using(self, node: Any) -> None:
        self.quiet(node, "a using directive, not a crypto call")
        name_node = node.child_by_field_name("name")
        target = next((c for c in node.named_children if c != name_node and c.type in {"qualified_name", "identifier"}), None)
        if target is None:
            return
        fqn = self.text(target)
        if name_node is not None:
            self.aliases[self.text(name_node)] = fqn
        elif any(not c.is_named and self.text(c) == "static" for c in node.children):
            self.static_usings.add(fqn)

    def _on_var_decl(self, node: Any) -> None:
        scope = self._scope_id(node)
        tnode = node.child_by_field_name("type")
        type_fqn = None
        if tnode is not None and tnode.type != "implicit_type":
            type_fqn = self._resolve(node, self._dotted(tnode))
        for decl in node.named_children:
            if decl.type != "variable_declarator":
                continue
            nnode = decl.child_by_field_name("name")
            if nnode is None:
                continue
            name = self.text(nnode)
            self.declared[(scope, name)] += 1
            if type_fqn:
                self.var_types[(scope, name)] = type_fqn
            val = next((c for c in decl.named_children if c != nnode), None)
            if val is not None:
                self.decls[(scope, name)] = val

    # ------------------------------------------------------------------ safe combos

    def _check_tls_bitwise_or(self, node: Any) -> None:
        parts = self._flatten_or(node)
        names = {p.rsplit(".", 1)[-1] for p in parts if p}
        if "Tls12" in names and "Tls13" in names:
            for m in self._collect_or_nodes(node):
                if self.text(m).rsplit(".", 1)[-1] == "Tls12":
                    self.quiet_nodes.add(m.start_byte)
                    self.quiet(m, "Tls12 combined with Tls13 allows TLS 1.3", frozenset({"TLS-1.2"}))

    def _flatten_or(self, node: Any) -> list[str]:
        if node.type == "binary_expression":
            op = node.child_by_field_name("operator")
            if op is not None and self.text(op) == "|":
                return self._flatten_or(node.child_by_field_name("left")) + self._flatten_or(node.child_by_field_name("right"))
        if node.type == "member_access_expression":
            return [self.text(node)]
        if node.type == "identifier":
            return [self.text(node)]
        return []

    def _collect_or_nodes(self, node: Any) -> list[Any]:
        if node.type == "binary_expression":
            op = node.child_by_field_name("operator")
            if op is not None and self.text(op) == "|":
                return self._collect_or_nodes(node.child_by_field_name("left")) + self._collect_or_nodes(node.child_by_field_name("right"))
        return [node]

    def _mark_safe_args(self, node: Any) -> None:
        if node.type == "object_creation_expression":
            fqn = self._resolve(node, self._dotted(node.child_by_field_name("type")))
            if fqn == "System.Security.Cryptography.Rfc2898DeriveBytes":
                for a in self._call_args(node):
                    if self.text(a).endswith("HashAlgorithmName.SHA1"):
                        self.quiet_nodes.add(a.start_byte)
                        self.quiet(a, "SHA-1 inside PBKDF2 is still secure", frozenset({"SHA-1"}))
        elif node.type == "invocation_expression":
            fqn = self._resolve(node, self._dotted(node.child_by_field_name("function")))
            if fqn in {"System.Security.Cryptography.Rfc2898DeriveBytes.Pbkdf2",
                       "Microsoft.AspNetCore.Cryptography.KeyDerivation.KeyDerivation.Pbkdf2"}:
                for a in self._call_args(node):
                    if self.text(a).endswith(("HashAlgorithmName.SHA1", "KeyDerivationPrf.HMACSHA1")):
                        self.quiet_nodes.add(a.start_byte)
                        self.quiet(a, "SHA-1 inside PBKDF2 is still secure", frozenset({"SHA-1"}))

    # ------------------------------------------------------------------ invocations / creations / members

    def _on_invocation(self, node: Any) -> None:
        fn = node.child_by_field_name("function")
        if fn is None:
            return
        args = self._call_args(node)
        parts = self._dotted(fn)
        mname = parts[-1] if parts else (
            self.text(fn.child_by_field_name("name"))
            if fn.type == "member_access_expression" and fn.child_by_field_name("name") is not None
            else ""
        )
        recv = ".".join(parts[:-1]) if parts and len(parts) > 1 else ""

        # Quieting: string comparisons, logs
        if mname in _COMPARE_METHODS:
            for a in args:
                self.quiet_strings(a, "only compared against")
            if fn.type == "member_access_expression":
                obj = fn.child_by_field_name("expression")
                if obj is not None and obj.type in {"string_literal", "verbatim_string_literal"}:
                    self.quiet_strings(obj, "only compared against")
            return
        if recv.lower() in _LOG_OBJECTS and mname.startswith(_LOG_PREFIXES):
            for a in args:
                self.quiet_strings(a, "a log message")
            return

        # Instance calls on tracked local variables (`sha.ComputeHash(password)`, `rng.Next()`)
        if parts and len(parts) == 2:
            vtype = self._lookup_var_type(node, parts[0])
            if vtype in _FAST_HASH_TYPES and mname == "ComputeHash" and args and _is_password_expr(self.text(args[0])):
                self.add(node, "Weak-KDF", "cs.fast_hash_password", node, f"{parts[0]}.ComputeHash(password)")
                return
            if vtype == "System.Random" and mname in _RAND_METHODS:
                self._check_prng_sink(node)
                return

        # `Random.Shared.Next()`
        if parts and len(parts) == 3 and parts[0] == "Random" and parts[1] == "Shared" and mname in _RAND_METHODS:
            self._check_prng_sink(node)
            return
        # `new Random().Next()`, `new Random().NextBytes(salt)`
        if mname in _RAND_METHODS and fn.type == "member_access_expression":
            obj = fn.child_by_field_name("expression")
            if obj is not None and obj.type == "object_creation_expression":
                tnode = obj.child_by_field_name("type")
                if tnode is not None and self.text(tnode) in {"Random", "System.Random"}:
                    self._check_prng_sink(node)
                    return

        # Chained `SHA256.Create().ComputeHash(password)`
        if mname == "ComputeHash" and fn.type == "member_access_expression" and args and _is_password_expr(self.text(args[0])):
            obj = fn.child_by_field_name("expression")
            if obj is not None and obj.type == "invocation_expression":
                ofqn = self._resolve(obj, self._dotted(obj.child_by_field_name("function")))
                if ofqn and ofqn.endswith(".Create") and ofqn[:-len(".Create")] in _FAST_HASH_TYPES:
                    self.add(node, "Weak-KDF", "cs.fast_hash_password", node, "fast hash of password")
                    return

        fqn = self._resolve(node, parts)
        if not fqn:
            return

        # Static SHA256/384/512.HashData(password)
        if fqn in {f"{t}.HashData" for t in _FAST_HASH_TYPES} and args and _is_password_expr(self.text(args[0])):
            self.add(node, "Weak-KDF", "cs.fast_hash_password", node, f"{fqn} of password")
            return

        # HashAlgorithm.Create("MD5") / CryptoConfig.CreateFromName("SHA1")
        if fqn in {"System.Security.Cryptography.HashAlgorithm.Create",
                   "System.Security.Cryptography.CryptoConfig.CreateFromName",
                   "System.Security.Cryptography.SymmetricAlgorithm.Create",
                   "System.Security.Cryptography.AsymmetricAlgorithm.Create"} and args:
            v = self.value(args[0])
            if isinstance(v, str):
                algos = cs_hash_algos(v) + cs_cipher_algos(v)
                if v.strip().upper() == "RSA":
                    algos.append("RSA")
                elif v.strip().upper() in {"DSA"}:
                    algos.append("DSA")
                elif v.strip().upper() in {"ECDSA"}:
                    algos.append("ECDSA")
                for algo in dict.fromkeys(algos):
                    self.add(args[0], algo, "cs.factory", node, self.note(args[0], v))
            return

        # Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, ...)
        if fqn == "System.Security.Cryptography.Rfc2898DeriveBytes.Pbkdf2" and len(args) >= 3:
            it = self.value(args[2])
            if isinstance(it, int):
                if it < MIN_KDF_ITERATIONS:
                    self.add(args[2], "Weak-KDF", "cs.pbkdf2", node, self.note(args[2], it))
                else:
                    self.quiet(node, f"Pbkdf2 uses {it} iterations", frozenset({"Weak-KDF"}))
            return

        # KeyDerivation.Pbkdf2(password, salt, prf, iterationCount, numBytesRequested)
        if fqn == "Microsoft.AspNetCore.Cryptography.KeyDerivation.KeyDerivation.Pbkdf2":
            it_node = None
            for raw in self._raw_args(node):
                if self._arg_name(raw) == "iterationCount":
                    it_node = raw.named_children[-1] if raw.named_children else None
                    break
            if it_node is None and len(args) >= 4:
                it_node = args[3]
            if it_node is not None:
                it = self.value(it_node)
                if isinstance(it, int):
                    if it < MIN_KDF_ITERATIONS:
                        self.add(it_node, "Weak-KDF", "cs.pbkdf2", node, self.note(it_node, it))
                    else:
                        self.quiet(node, f"Pbkdf2 uses {it} iterations", frozenset({"Weak-KDF"}))
            return

        self._on_reference(fqn, node)

    def _on_creation(self, node: Any) -> None:
        tnode = node.child_by_field_name("type")
        parts = self._dotted(tnode)
        mname = parts[-1] if parts else ""
        args = self._call_args(node)

        if _ERROR_CLASS_RE.search(mname):
            for a in args:
                self.quiet_strings(a, "an exception message")
            return

        fqn = self._resolve(node, parts)
        if not fqn:
            return

        if fqn == "System.Security.Cryptography.Rfc2898DeriveBytes":
            if len(args) == 2:
                self.add(node, "Weak-KDF", "cs.pbkdf2", node, "2-arg constructor defaults to 1000 iterations")
            elif len(args) >= 3:
                it = self.value(args[2])
                if isinstance(it, int):
                    if it < MIN_KDF_ITERATIONS:
                        self.add(args[2], "Weak-KDF", "cs.pbkdf2", node, self.note(args[2], it))
                    else:
                        self.quiet(node, f"Rfc2898DeriveBytes uses {it} iterations", frozenset({"Weak-KDF"}))
            return

        # Object initializer on Aes/Rijndael: `new AesManaged { Mode = CipherMode.ECB, KeySize = 128 }`
        if fqn in _AES_TYPES:
            init = node.child_by_field_name("initializer")
            if init is not None:
                for child in init.named_children:
                    if child.type == "assignment_expression":
                        left = child.child_by_field_name("left")
                        right = child.child_by_field_name("right")
                        if left is not None and self.text(left) == "KeySize" and self.value(right) == 128:
                            self.add(right, "AES-128", "cs.aes_key_size", child, "KeySize = 128")
            return

        self._on_reference(fqn, node)

    def _on_member(self, node: Any) -> None:
        parent = node.parent
        if parent is not None and parent.type == "invocation_expression" and parent.child_by_field_name("function") == node:
            return
        if parent is not None and parent.type == "member_access_expression" and parent.child_by_field_name("expression") == node:
            return
        if node.start_byte in self.quiet_nodes:
            return
        parts = self._dotted(node)
        fqn = self._resolve(node, parts)
        if not fqn:
            return

        if fqn.startswith("Microsoft.IdentityModel.Tokens.SecurityAlgorithms."):
            for algo in cs_security_algos(fqn.rsplit(".", 1)[-1]):
                self.add(node, algo, "cs.security_algorithms", node)
            return
        if fqn.startswith(("Jose.JwsAlgorithm.", "Jose.JweAlgorithm.", "Jose.JweEncryption.")):
            _, tname, member = fqn.rsplit(".", 2)
            for algo in cs_jose_algos(tname, member):
                self.add(node, algo, "cs.jose", node)
            return
        if fqn.startswith(("System.Security.Authentication.SslProtocols.", "System.Net.SecurityProtocolType.")):
            member = fqn.rsplit(".", 1)[-1]
            for algo in cs_tls_algos(member):
                self.add(node, algo, "cs.tls", node)
            return

        self._on_reference(fqn, node)

    def _on_assignment(self, node: Any) -> None:
        left = node.child_by_field_name("left")
        right = node.child_by_field_name("right")
        if left is None or right is None or left.type != "member_access_expression":
            return
        parts = self._dotted(left)
        if parts and len(parts) == 2 and parts[1] == "KeySize":
            if self._lookup_var_type(node, parts[0]) in _AES_TYPES and self.value(right) == 128:
                self.add(right, "AES-128", "cs.aes_key_size", node, f"{parts[0]}.KeySize = 128")

    def _on_reference(self, fqn: str, node: Any) -> None:
        for pattern, algo in _REFERENCES:
            if pattern.search(fqn):
                self.add(node, algo, "cs.api", node)
                return

    # ------------------------------------------------------------------ PRNG sink tracking

    def _check_prng_sink(self, call: Any) -> None:
        fn = call.child_by_field_name("function")
        args = self._call_args(call)
        if fn is not None and self.text(fn).endswith("NextBytes") and args:
            sink = self.text(args[0]).rsplit(".", 1)[-1]  # rng.NextBytes(key) fills key
            fills = True
        else:
            sink, fills = self._prng_sink(call), False
        # A buffer filled with random bytes and named `key` is a key (a bare `key` elsewhere is usually a map key).
        if sink and (_sensitive(sink) or (fills and sink.strip("_").lower() in {"key", "keys"})):
            self.add(call, "Weak-PRNG", "cs.random_secret", call, f"goes to {sink}")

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
            if t == "member_access_expression" and parent.child_by_field_name("expression") == node:
                name_node = parent.child_by_field_name("name")
                if name_node is not None and self.text(name_node) in _VALUE_WRAPPERS:
                    node = parent
                    continue
                return None
            if t == "invocation_expression":
                fn = parent.child_by_field_name("function")
                if fn == node:
                    node = parent
                    continue
                fname = self.text(fn).rsplit(".", 1)[-1] if fn is not None else ""
                if fname in _VALUE_WRAPPERS:
                    node = parent
                    continue
                return None
            if t == "argument":
                node = parent
                continue
            if t == "argument_list":
                outer = parent.parent
                if outer is not None and outer.type == "invocation_expression":
                    fn = outer.child_by_field_name("function")
                    fname = self.text(fn).rsplit(".", 1)[-1] if fn is not None else ""
                    if fname in _VALUE_WRAPPERS:
                        node = outer
                        continue
                return None
            if t == "variable_declarator":
                n = parent.child_by_field_name("name")
                return self.text(n) if n is not None else None
            if t == "assignment_expression":
                left = parent.child_by_field_name("left")
                return self.text(left) if left is not None else None
            if t == "return_statement":
                return self._enclosing_method_name(parent)
            return None
        return None

    def _enclosing_method_name(self, node: Any) -> str | None:
        cur = node
        while cur is not None:
            if cur.type == "method_declaration":
                n = cur.child_by_field_name("name")
                return self.text(n) if n is not None else None
            cur = cur.parent
        return None
