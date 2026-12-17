"""Signature protocols across a repository (Go): where tokens or messages are signed, where they are verified,
and whether the verification keys are published for others.

A protocol whose signing and verifying both live in this repository, with no published keys, can migrate inside
one pull request (Tier 2b): verification accepts the old and the new algorithm, and the new signing waits behind
a switch. Published keys (JWKS, `.well-known`, public-key routes) mean someone outside verifies too (Tier 2c).

Recognised: golang-jwt (`jwt.NewWithClaims` / `jwt.New` with a signing method, directly or through a package-level
alias such as `var SigningMethod = &jwt.SigningMethodEd25519{}`; `jwt.Parse` / `ParseWithClaims` with the method
asserted in the key function or listed in `WithValidMethods`), lestrrat-go/jwx (`jwt.Sign` / `jws.Sign` and
`jwt.Parse` / `jws.Verify` with `jwa.<ALG>` or a key set), and the standard library's `ed25519`, `ecdsa` and `rsa`
Sign / Verify functions. Test files never count as a signing or verifying end.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from quantumpatch_engine.scanner.comments import CommentMap

# Finding algorithm names (the scanner's) for each signature family.
FAMILY_ALGORITHM = {"EdDSA": "Ed25519", "RSA": "RSA", "ECDSA": "ECDSA"}

_JWT_IMPORT = re.compile(r'^\s*(?:import\s+)?(\w+\s+)?"github\.com/(?:golang-jwt/jwt|dgrijalva/jwt-go|form3tech-oss/jwt-go)'
                         r'(?:/v\d+)?"', re.MULTILINE)
_JWX_IMPORT = re.compile(r'"github\.com/lestrrat-go/jwx(?:/v\d+)?/(jwt|jws|jwa)"')
_METHOD = re.compile(r"\bSigningMethod(EdDSA|Ed25519|RS(?:256|384|512)|ES(?:256|384|512)|PS(?:256|384|512)|RSA|ECDSA|RSAPSS)\b")
_ALIAS_DEF = re.compile(r"^\s*(?:var\s+)?(\w+)\s*(?:[\w.*]+\s*)?=\s*&?\s*\w+\.SigningMethod(\w+)", re.MULTILINE)
_PACKAGE = re.compile(r"^package\s+(\w+)", re.MULTILINE)
_VALID_METHODS = re.compile(r'WithValidMethods\(\s*\[\]string\{([^}]*)\}')
_JWA = re.compile(r"\bjwa\.(EdDSA|Ed25519|RS(?:256|384|512)|ES(?:256|384|512)|PS(?:256|384|512))\b")
_RAW = [
    (re.compile(r"\bed25519\.Sign\("), "sign", "EdDSA"),
    (re.compile(r"\bed25519\.Verify(?:WithOptions)?\("), "verify", "EdDSA"),
    (re.compile(r"\becdsa\.Sign(?:ASN1)?\("), "sign", "ECDSA"),
    (re.compile(r"\becdsa\.Verify(?:ASN1)?\("), "verify", "ECDSA"),
    (re.compile(r"\brsa\.Sign(?:PKCS1v15|PSS)\("), "sign", "RSA"),
    (re.compile(r"\brsa\.Verify(?:PKCS1v15|PSS)\("), "verify", "RSA"),
]
# Routes or settings that hand verification keys to someone else: a URL path to a key set or public key, an OIDC
# discovery field, or a route registration whose path or handler names one. A JSON field called "public_key" alone
# is not publishing (apps store their own keys that way).
_KEY_WORDS = r"(?:jwks(?:\.json)?|openid-configuration|public[-_]?keys?)"
_PUBLISHED_PATH = re.compile(rf'''["'`][^"'`\n]*/(?:\.well-known/)?{_KEY_WORDS}\b[^"'`\n]*["'`]|jwks_uri''', re.IGNORECASE)
_ROUTE_CALL = re.compile(r"\.(?:GET|Get|HEAD|Any|Handle|HandleFunc|Handler|Path|Route|Group)\(\s*[\"'`][^\"'`\n]*[\"'`]\s*,")
_ROUTE_KEY = re.compile(rf"{_KEY_WORDS}|Jwks|JWKS|PublicKey", re.IGNORECASE)
# Certificates are stored and handed to others: signatures in them are Tier 2c.
_CERT_CODE = re.compile(r"\bx509\.(?:CreateCertificate|ParseCertificate|Certificate\b)")
_CERT_DIR = re.compile(r"(?:^|/)(?:cert|certs|pki|ca)/")
_EXPIRY = re.compile(r"\bExpiresAt\b|\bWithExpiration\(|\bSetExpiration\(|[\"']exp[\"']|jwt\.ExpirationKey")
_EXPIRY_WINDOW = 20
_SKIP_DIRS = {"vendor", "node_modules", "testdata", ".git", "third_party"}
_KEYFUNC_WINDOW = 25   # lines after a Parse call where the key function says which method it accepts


def _family(method: str) -> str:
    m = method.upper()
    if m in {"EDDSA", "ED25519"}:
        return "EdDSA"
    if m.startswith(("RS", "PS")) or m in {"RSA", "RSAPSS"}:
        return "RSA"
    if m.startswith("ES") or m == "ECDSA":
        return "ECDSA"
    return ""


@dataclass(frozen=True)
class Site:
    file: str
    line: int
    role: str          # "sign" | "verify" | "method" (a signing-method alias definition)
    kind: str          # "jwt" | "raw"
    family: str        # "EdDSA" | "RSA" | "ECDSA" | "*" (a verifier that accepts what its key set says)
    text: str

    def to_dict(self) -> dict[str, object]:
        return {"file": self.file, "line": self.line, "role": self.role, "kind": self.kind, "family": self.family,
                "text": self.text}


@dataclass
class Protocol:
    """One signing scheme: a kind (JWT or raw signatures) and an algorithm family."""

    kind: str
    family: str
    signs: list[Site] = field(default_factory=list)
    verifies: list[Site] = field(default_factory=list)
    methods: list[Site] = field(default_factory=list)

    @property
    def id(self) -> str:
        return f"{self.kind}:{self.family}"

    @property
    def in_repo(self) -> bool:
        """Signed here and verified here by code that names this algorithm. A verifier that takes whatever a key set
        says (often someone else's tokens, e.g. Sign in with Apple) doesn't prove the other end is ours."""
        return bool(self.signs) and any(v.family == self.family for v in self.verifies)

    certificates: list[str] = field(default_factory=list)   # site files that build or parse certificates
    expiring: list[Site] = field(default_factory=list)      # signing sites that set an expiry

    @property
    def short_lived(self) -> bool:
        """Every signing site gives what it signs an expiry (so old signatures stop mattering)."""
        return bool(self.signs) and all(s in self.expiring for s in self.signs)

    @property
    def files(self) -> set[str]:
        return {s.file for s in (*self.signs, *self.verifies, *self.methods)}

    def to_dict(self) -> dict[str, object]:
        return {"id": self.id, "kind": self.kind, "family": self.family, "algorithm": FAMILY_ALGORITHM[self.family],
                "signs": [s.to_dict() for s in self.signs], "verifies": [s.to_dict() for s in self.verifies],
                "methods": [s.to_dict() for s in self.methods], "in_repo": self.in_repo,
                "short_lived": self.short_lived, "certificates": self.certificates}


@dataclass
class ProtocolMap:
    protocols: dict[str, Protocol] = field(default_factory=dict)
    published: list[Site] = field(default_factory=list)       # role "published": keys handed to others
    tested_dirs: set[str] = field(default_factory=set)        # directories with Go tests

    def for_finding(self, file_path: str, line: int, algorithm: str) -> Protocol | None:
        """The protocol a finding belongs to: one of its sites, or the same algorithm in one of its files."""
        for p in self.protocols.values():
            if FAMILY_ALGORITHM[p.family] != algorithm:
                continue
            if file_path in p.files:
                return p
        return None

    def untested(self, protocol: Protocol) -> list[str]:
        """Directories with verifying code but no Go tests (the verifier is what a 2b change alters live)."""
        dirs = sorted({os.path.dirname(s.file) or "." for s in protocol.verifies})
        return [d for d in dirs if d not in self.tested_dirs]

    def to_dict(self) -> dict[str, object]:
        return {"protocols": [p.to_dict() for p in self.protocols.values()],
                "published": [s.to_dict() for s in self.published]}


def _masked_lines(text: str) -> list[str]:
    """Go source with comments blanked out (strings kept), line by line."""
    cm = CommentMap(text, "go")
    out = []
    for no, line in enumerate(text.splitlines(), start=1):
        for start, end in sorted(cm.spans(no), reverse=True):
            line = line[:start] + " " * (end - start) + line[end:]
        out.append(line)
    return out


def _go_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS and not d.startswith("."))
        for fn in sorted(filenames):
            if fn.endswith(".go"):
                yield Path(dirpath) / fn


def analyze_protocols(root: str | Path, is_test: Callable[[str], bool] | None = None) -> ProtocolMap:
    """Every signature protocol in the repository's Go code, and any published verification keys."""
    root = Path(root)
    pm = ProtocolMap()
    files: list[tuple[str, list[str], str, str]] = []     # (rel, masked lines, package, jwt import name)
    aliases: dict[tuple[str, str], str] = {}              # (package, name) -> family
    for path in _go_files(root):
        rel = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if rel.endswith("_test.go") or (is_test is not None and is_test(rel)):
            pm.tested_dirs.add(os.path.dirname(rel) or ".")
            continue
        lines = _masked_lines(text)
        masked = "\n".join(lines)
        pkg_m = _PACKAGE.search(masked)
        pkg = pkg_m.group(1) if pkg_m else ""
        jwt_name = ""
        for m in _JWT_IMPORT.finditer(masked):
            jwt_name = (m.group(1) or "jwt").strip()
        if _JWX_IMPORT.search(masked):
            jwt_name = jwt_name or "jwt"
        for m in _ALIAS_DEF.finditer(masked):
            fam = _family(m.group(2))
            if fam:
                aliases[(pkg, m.group(1))] = fam
                line = masked.count("\n", 0, m.start(2)) + 1
                pm_site = Site(rel, line, "method", "jwt", fam, lines[line - 1].strip()[:160])
                pm.protocols.setdefault(f"jwt:{fam}", Protocol("jwt", fam)).methods.append(pm_site)
        for no, line in enumerate(lines, start=1):
            if _PUBLISHED_PATH.search(line) or (_ROUTE_CALL.search(line) and _ROUTE_KEY.search(line)):
                pm.published.append(Site(rel, no, "published", "", "", line.strip()[:160]))
        files.append((rel, lines, pkg, jwt_name))

    for rel, lines, pkg, jwt_name in files:
        for no, line in enumerate(lines, start=1):
            for site in _sites(rel, no, line, lines, pkg, jwt_name, aliases):
                p = pm.protocols.setdefault(f"{site.kind}:{site.family}", Protocol(site.kind, site.family)) \
                    if site.family != "*" else None
                if p is not None:
                    (p.signs if site.role == "sign" else p.verifies).append(site)
                else:   # a key-set verifier checks whatever its keys are: count it for every JWT family
                    for q in [q for q in pm.protocols.values() if q.kind == "jwt"]:
                        q.verifies.append(site)
    pm.protocols = {k: v for k, v in pm.protocols.items() if v.signs or v.verifies}
    by_file = {rel: lines for rel, lines, _, _ in files}
    for p in pm.protocols.values():
        for f in sorted(p.files):
            text = "\n".join(by_file.get(f, []))
            if _CERT_CODE.search(text) or _CERT_DIR.search(f):
                p.certificates.append(f)
        for site in p.signs:
            lines = by_file.get(site.file, [])
            window = "\n".join(lines[max(0, site.line - 1 - _EXPIRY_WINDOW):site.line + _EXPIRY_WINDOW])
            if _EXPIRY.search(window):
                p.expiring.append(site)
    return pm


def _method_family(expr: str, pkg: str, aliases: dict[tuple[str, str], str]) -> str:
    m = _METHOD.search(expr)
    if m:
        return _family(m.group(1))
    m = re.match(r"\s*&?\s*(?:(\w+)\.)?(\w+)", expr)
    if m:
        return aliases.get((m.group(1) or pkg, m.group(2)), "")
    return ""


def _sites(rel: str, no: int, line: str, lines: list[str], pkg: str, jwt_name: str,
           aliases: dict[tuple[str, str], str]) -> list[Site]:
    out: list[Site] = []
    text = line.strip()[:160]
    for rx, role, fam in _RAW:
        if rx.search(line):
            out.append(Site(rel, no, role, "raw", fam, text))
    if not jwt_name:
        return out
    j = re.escape(jwt_name)
    m = re.search(rf"\b{j}\.(?:NewWithClaims|New)\(\s*([^,)]+)", line)
    if m:
        fam = _method_family(m.group(1), pkg, aliases)
        if fam:
            out.append(Site(rel, no, "sign", "jwt", fam, text))
    if re.search(r"\b(?:jwt|jws)\.Sign\(", line):
        window = " ".join(lines[no - 1:no + 3])
        a = _JWA.search(window)
        if a:
            out.append(Site(rel, no, "sign", "jwt", _family(a.group(1)), text))
    if re.search(rf"\b(?:{j}\.Parse(?:WithClaims)?|jws\.Verify|\w+\.Parse(?:WithClaims)?)\(", line) and \
            re.search(rf"\b(?:{j}|jws|[Pp]arser)\b", line):
        window = "\n".join(lines[no - 1:no - 1 + _KEYFUNC_WINDOW])
        fams = {_family(x) for x in _METHOD.findall(window)} - {""}
        vm = _VALID_METHODS.search(window)
        if vm:
            fams |= {_family(x.strip(' "')) for x in vm.group(1).split(",")} - {""}
        fams |= {_family(x) for x in _JWA.findall(window)} - {""}
        if fams:
            out += [Site(rel, no, "verify", "jwt", f, text) for f in sorted(fams)]
        elif "WithKeySet" in window or "keyfunc" in window.lower() or "func(" in window:
            out.append(Site(rel, no, "verify", "jwt", "*", text))
    return out
