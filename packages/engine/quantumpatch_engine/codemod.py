# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Deterministic codemods: fixed, rule-based rewrites for Tier-1 findings (no AI, $0, same result every time).

A codemod only changes the finding's own line, only when the swap is safe in context, and checks
its own work: afterwards the finding must be gone, no other finding may appear, and Python must
still parse. Anything else is declined with a reason, so the caller can hand it to the AI
remediator or a reviewer:

- hashes used on passwords need a password hash (Argon2id/bcrypt), not SHA-256, including a hash
  helper whose callers elsewhere in the repository pass it a password (when given `repo_root`);
- protocols that require MD5 (Content-MD5 headers, ETags, `.md5` checksum files) can't change alone;
- ciphers, AES key sizes and KDF costs change key sizes or stored data: they need a migration;
- Python's ssl.PROTOCOL_* constants: the right fix depends on whether the code is a client or a server;
- Go hashes that use a fixed-size `[16]byte`/`[20]byte` type, custom/dot import aliases, or a
  shadowed `sha256` identifier (simple `md5`/`sha1` `.New()` and `.Sum(...)` rewrite cleanly and
  update the Go `import` block automatically).

Codemods assume the hash or setting isn't compared with stored values (a database column of MD5
digests, say). Re-running the tests of the project, and later the stateful-data classifier, cover that.
"""

from __future__ import annotations

import ast
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from quantumpatch_engine.scanner import parsers
from quantumpatch_engine.scanner.comments import CommentMap
from quantumpatch_engine.scanner.engine import (
    _read_text,
    detect_language,
    is_test_path,
    iter_source_files,
    scan_text,
)
from quantumpatch_engine.scanner.layout import detect_test_layout
from quantumpatch_engine.scanner.rules import PASSWORD_NAME
from quantumpatch_engine.stateful import PLANS, classify_data_impact


@dataclass(frozen=True)
class CodemodResult:
    applied: bool
    content: str          # the rewritten file, or the original when not applied
    rule: str = ""        # the rule(s) that applied, e.g. "py.hashlib"
    summary: str = ""     # what changed, for logs and PR text
    reason: str = ""      # why it was declined
    # When declined because existing data or another system depends on the algorithm (Tier-2c): the steps
    # to migrate instead (rehash on login, dual-write, dual-read...). See stateful.classify_data_impact.
    migration_plan: str = ""


@dataclass(frozen=True)
class _Rule:
    rule_id: str
    algorithms: frozenset[str]
    languages: frozenset[str]
    pattern: re.Pattern[str]
    replace: str | Callable[[re.Match[str]], str]
    summary: str
    python_import: str = ""   # e.g. "import secrets", added once at the top of a Python file


def _rule(rule_id: str, algorithms: set[str], languages: set[str], pattern: str,
          replace: str | Callable[[re.Match[str]], str], summary: str, python_import: str = "",
          flags: int = 0) -> _Rule:
    return _Rule(rule_id, frozenset(algorithms), frozenset(languages), re.compile(pattern, flags), replace,
                 summary, python_import)


HASHES = {"MD5", "SHA-1"}
JS = {"javascript", "typescript"}
JVM = {"java", "kotlin"}


def _ssl_protocols(m: re.Match[str]) -> str:
    """nginx `ssl_protocols ...;`: drop SSL 2/3 and TLS 1.0/1.1, keep TLS 1.2 and 1.3."""
    return f"{m.group(1)}TLSv1.2 TLSv1.3{m.group(3)}"


def _tf_min_tls_replace(m: re.Match[str]) -> str:
    if m.group(1).lstrip().startswith("minimum_protocol_version"):  # CloudFront takes policy names only
        return f"{m.group(1)}TLSv1.2_2021{m.group(3)}"
    return _tf_min_tls_value(m)


def _tf_min_tls_value(m: re.Match[str]) -> str:
    """Upgrade a legacy Terraform TLS minimum version to the matching 1.2+ floor."""
    prefix, val, quote = m.group(1), m.group(2), m.group(3)
    u = val.upper()
    if u.endswith(("_2016", "_2018", "_2019")):
        new_val = "TLSv1.2_2021"
    elif u.startswith("POLICY-MIN-TLS-1-0"):
        new_val = "Policy-Min-TLS-1-2-2019-07"
    elif u in {"TLS_1_0", "TLS_1_1"}:
        new_val = "TLS_1_2"
    elif u in {"TLS1_0", "TLS1_1"}:
        new_val = "TLS1_2"
    elif u in {"TLS10", "TLS11"}:
        new_val = "TLS12"
    elif u in {"1.0", "1.1"}:  # Azure numeric versions
        new_val = "1.2"
    else:
        new_val = "TLSv1.2"
    return f"{prefix}{new_val}{quote}"


def _k8s_tls_min_replace(m: re.Match[str]) -> str:
    new_val = "VersionTLS12" if m.group(2).lower().startswith("version") else "TLSV1_2"
    return f"{m.group(1)}{new_val}{m.group(3)}"


def _k8s_tls_max_replace(m: re.Match[str]) -> str:
    new_val = "VersionTLS13" if m.group(2).lower().startswith("version") else "TLSV1_3"
    return f"{m.group(1)}{new_val}{m.group(3)}"


RULES: list[_Rule] = [
    # ---- MD5 / SHA-1 -> SHA-256 (same API, longer digest)
    _rule("py.hashlib", HASHES, {"python"}, r"\bhashlib\.(?:md5|sha1)\b", "hashlib.sha256", "hashlib -> sha256"),
    _rule("py.hashlib_new", HASHES, {"python"}, r"""\bhashlib\.new\(\s*(['"])(?:md5|sha-?1)\1""",
          lambda m: f"hashlib.new({m.group(1)}sha256{m.group(1)}", "hashlib.new -> sha256", flags=re.IGNORECASE),
    _rule("js.createHash", HASHES, JS, r"""\bcreateHash\(\s*(['"`])(?:md5|sha-?1)\1\s*\)""",
          lambda m: f"createHash({m.group(1)}sha256{m.group(1)})", "createHash -> sha256", flags=re.IGNORECASE),
    _rule("js.cryptojs", HASHES, JS, r"\bCryptoJS\.(?:MD5|SHA1)\b", "CryptoJS.SHA256", "CryptoJS -> SHA256"),
    _rule("java.messagedigest", HASHES, JVM, r"""\bMessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"\s*\)""",
          'MessageDigest.getInstance("SHA-256")', "MessageDigest -> SHA-256", flags=re.IGNORECASE),
    _rule("java.digestutils", HASHES, JVM, r"\bDigestUtils\.(?:md5|sha1|sha)(Hex)?\(",
          lambda m: f"DigestUtils.sha256{m.group(1) or ''}(", "DigestUtils -> sha256"),
    _rule("cs.create", HASHES, {"csharp"}, r"\b(?:MD5|SHA1)\.Create\(\)", "SHA256.Create()", "-> SHA256.Create()"),
    _rule("cs.hashdata", HASHES, {"csharp"}, r"\b(?:MD5|SHA1)\.HashData\(", "SHA256.HashData(", "-> SHA256.HashData()"),
    _rule("php.hash", HASHES, {"php"}, r"\b(?:md5|sha1)(_file)?\(",
          lambda m: f"hash{m.group(1) or ''}('sha256', ", "-> hash('sha256', ...)"),
    _rule("rb.digest", HASHES, {"ruby"}, r"\bDigest::(?:MD5|SHA1)\b", "Digest::SHA256", "Digest -> SHA256"),
    _rule("go.hash_new", HASHES, {"go"}, r"\b(?:md5|sha1)\.New\(\s*\)", "sha256.New()",
          "md5/sha1.New -> sha256.New"),
    _rule("go.hash_sum", HASHES, {"go"}, r"\b(?:md5|sha1)\.Sum\(", "sha256.Sum256(",
          "md5/sha1.Sum -> sha256.Sum256"),
    # ---- legacy TLS: raise the floor to 1.2 (1.3-only could lock out older clients)
    _rule("conf.ssl_protocols", {"TLS-Legacy", "TLS-1.2"}, {"nginx", "config"},
          r"(\bssl_protocols\s+)([^;\n]*)(;)", _ssl_protocols, "ssl_protocols -> TLSv1.2 TLSv1.3"),
    _rule("js.minVersion", {"TLS-Legacy"}, JS, r"""\bminVersion(\s*:\s*)(['"])TLSv1(?:\.1)?\2""",
          lambda m: f"minVersion{m.group(1)}{m.group(2)}TLSv1.2{m.group(2)}", "minVersion -> TLSv1.2"),
    _rule("js.secureProtocol", {"TLS-Legacy"}, JS,
          r"""\bsecureProtocol(\s*:\s*)(['"])(?:TLSv1|TLSv1_1|SSLv3|SSLv23)_method\2""",
          lambda m: f"minVersion{m.group(1)}{m.group(2)}TLSv1.2{m.group(2)}", "secureProtocol -> minVersion TLSv1.2"),
    _rule("go.tls_version", {"TLS-Legacy"}, {"go"}, r"\btls\.(?:VersionSSL30|VersionTLS1[01])\b", "tls.VersionTLS12",
          "tls.VersionSSL30/TLS10/TLS11 -> VersionTLS12"),
    _rule("java.tls_string", {"TLS-Legacy"}, JVM, r'"TLSv1(?:\.1)?"', '"TLSv1.2"', '"TLSv1" -> "TLSv1.2"'),
    _rule("cs.tls", {"TLS-Legacy"}, {"csharp"},
          r"\b(SslProtocols|SecurityProtocolType)\.(?:Ssl[23]|Tls|Tls11)\b",
          lambda m: f"{m.group(1)}.Tls12 | {m.group(1)}.Tls13", "SslProtocols/SecurityProtocolType -> Tls12 | Tls13"),
    _rule("py.tls_version", {"TLS-Legacy"}, {"python"}, r"\bssl\.TLSVersion\.(?:SSLv3|TLSv1|TLSv1_1)\b",
          "ssl.TLSVersion.TLSv1_2", "TLSVersion -> TLSv1_2"),
    _rule("c.tls_version", {"TLS-Legacy"}, {"c", "cpp"}, r"\b(?:SSL3_VERSION|TLS1_VERSION|TLS1_1_VERSION)\b",
          "TLS1_2_VERSION", "OpenSSL legacy TLS version -> TLS1_2_VERSION"),
    _rule("tf.tls_policy", {"TLS-Legacy"}, {"terraform"},
          r"\bELBSecurityPolicy-(?:2015-\d+|2016-08|TLS-1-[01]|FS-2018-06|FS-1-1)[-\w]*\b",
          "ELBSecurityPolicy-TLS13-1-2-2021-06", "ELB ssl_policy -> ELBSecurityPolicy-TLS13-1-2-2021-06"),
    _rule("tf.tls_policy_12", {"TLS-1.2"}, {"terraform"},
          r"\bELBSecurityPolicy-(?:TLS-1-2|FS-1-2)[-\w]*\b",
          "ELBSecurityPolicy-TLS13-1-2-2021-06", "ELB TLS 1.2 policy -> ELBSecurityPolicy-TLS13-1-2-2021-06"),
    _rule("tf.min_tls", {"TLS-Legacy", "TLS-1.2"}, {"terraform"},
          r"""(\b(?:minimum_protocol_version|min_tls_version|minimum_tls_version|security_policy|tls_security_policy)\s*=\s*")([^"]+)(")""",
          _tf_min_tls_replace, "Terraform TLS version -> TLS 1.2+"),
    _rule("k8s.tls_min", {"TLS-Legacy"}, {"yaml"},
          r"""(\b(?:minVersion|minProtocolVersion)\s*:\s*['"]?)(VersionTLS1[01]|TLSV1_[01])(['"]?)""",
          _k8s_tls_min_replace, "Kubernetes TLS minVersion -> TLS 1.2"),
    _rule("k8s.tls_max", {"TLS-1.2"}, {"yaml"},
          r"""(\b(?:maxVersion|maxProtocolVersion)\s*:\s*['"]?)(VersionTLS12|TLSV1_2)(['"]?)""",
          _k8s_tls_max_replace, "Kubernetes TLS maxVersion -> TLS 1.3"),
    _rule("k8s.ssl_protocols", {"TLS-Legacy", "TLS-1.2"}, {"yaml"},
          r"""((?:nginx\.ingress\.kubernetes\.io/)?ssl-protocols\s*:\s*['"]?)([^'"#\n]*[^'"#\s])(['"]?)""",
          lambda m: f"{m.group(1)}TLSv1.2 TLSv1.3{m.group(3)}", "Kubernetes ssl-protocols -> TLSv1.2 TLSv1.3"),
    # ---- TLS 1.2 as the ceiling: allow 1.3
    _rule("js.maxVersion", {"TLS-1.2"}, JS, r"""\bmaxVersion(\s*:\s*)(['"])TLSv1\.2\2""",
          lambda m: f"maxVersion{m.group(1)}{m.group(2)}TLSv1.3{m.group(2)}", "maxVersion -> TLSv1.3"),
    _rule("go.max_tls12", {"TLS-1.2"}, {"go"}, r"\b(MaxVersion:\s*)tls\.VersionTLS12\b",
          lambda m: f"{m.group(1)}tls.VersionTLS13", "MaxVersion -> VersionTLS13"),
    _rule("c.max_tls12", {"TLS-1.2"}, {"c", "cpp"},
          r"\b(SSL(?:_CTX)?_set_max_proto_version\([^,\n]+,\s*)TLS1_2_VERSION\b",
          lambda m: f"{m.group(1)}TLS1_3_VERSION", "SSL_CTX_set_max_proto_version -> TLS1_3_VERSION"),
    # ---- weak randomness -> CSPRNG (same methods)
    _rule("py.random", {"Weak-PRNG"}, {"python"},
          r"\brandom\.(random|randint|randrange|choice|choices|sample|getrandbits|uniform|shuffle)\(",
          lambda m: f"secrets.SystemRandom().{m.group(1)}(", "random -> secrets.SystemRandom()",
          python_import="import secrets"),
    _rule("java.random", {"Weak-PRNG"}, {"java"}, r"\bnew\s+(?:java\.util\.)?Random\(\s*\)",
          "new java.security.SecureRandom()", "new Random() -> SecureRandom"),
]

# Algorithms no codemod handles, and why.
_CIPHER = "replacing a cipher changes key and IV sizes and the ciphertext format: needs a migration"
NEEDS_MIGRATION = {
    "DES": _CIPHER, "3DES": _CIPHER, "RC4": _CIPHER, "Blowfish": _CIPHER,
    "AES-ECB": "moving to an authenticated mode needs a nonce and a tag, and changes the ciphertext format",
    "AES-128": "AES-256 needs a 32-byte key, so key generation and stored ciphertext must change too",
    "Weak-KDF": "changing the password hash or its cost invalidates stored hashes: needs a migration",
}
_PASSWORD_WINDOW = 3   # lines around the finding checked for password names
_INTEROP = re.compile(r"content-md5|\betag\b|x-amz-|md5sum|\.md5(?=['\"`])", re.IGNORECASE)  # .md5 = a file name

# A function definition, to find the helper a flagged hash lives in.
_FUNC_DEF = re.compile(
    r"^\s*(?:export\s+)?(?:async\s+)?(?:def|function)\s+(\w+)\s*\("                           # def f( / function f(
    r"|^\s*func\s+(?:\([^)]*\)\s*)?(\w+)\s*\("                                                # Go func f( / func (s *S) f(
    r"|^\s*(?:export\s+)?(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*(?::[^=]+)?=>|\w+\s*=>)"  # const f = (..) =>
    r"|^(?!\s*(?:return|new|throw|else)\b)\s*[\w<>\[\],\s]+\s+(\w+)\s*\([^;]*\)\s*(?:throws [\w., ]+)?\{\s*$"  # Java/C#
)
_CALLER_LANGS = {"python": {"python"}, "javascript": {"javascript", "typescript"},
                 "typescript": {"javascript", "typescript"}, "java": JVM, "kotlin": JVM,
                 "go": {"go"}, "csharp": {"csharp"}, "c": {"c", "cpp"}, "cpp": {"c", "cpp"},
                 "php": {"php"}, "ruby": {"ruby"}}


def _enclosing_function(lines: list[str], line_no: int) -> str | None:
    """Name of the function the (1-based) line is in or defines, looking up to 30 lines up."""
    target_indent = len(lines[line_no - 1]) - len(lines[line_no - 1].lstrip())
    for idx in range(line_no - 1, max(-1, line_no - 31), -1):
        text = lines[idx]
        m = _FUNC_DEF.match(text)
        if m and (idx == line_no - 1 or len(text) - len(text.lstrip()) < target_indent):
            name = next(g for g in m.groups() if g)
            return None if name in {"if", "for", "while", "switch", "catch", "return"} else name
    return None


def _password_caller(repo_root: Path, language: str, func: str) -> str | None:
    """"path:line" of a call to `func` that passes a password-named value (product code before tests)."""
    call = re.compile(rf"\b{re.escape(func)}\s*\(([^\n]*)")
    layout = detect_test_layout(repo_root)
    files = sorted(iter_source_files(repo_root),
                   key=lambda f: is_test_path(f[0].relative_to(repo_root).as_posix(), layout))
    for path, lang in files:
        if lang not in _CALLER_LANGS.get(language, {language}):
            continue
        text = _read_text(path)
        if not text or func not in text:
            continue
        rel = path.relative_to(repo_root).as_posix()
        for no, line in enumerate(text.splitlines(), start=1):
            for m in call.finditer(line):
                if any(PASSWORD_NAME.search(w) for w in re.findall(r"[A-Za-z_]\w*", m.group(1))):
                    return f"{rel}:{no}"
    return None


def _decline(content: str, reason: str, plan: str = "") -> CodemodResult:
    return CodemodResult(False, content, reason=reason, migration_plan=plan)


def _hits(content: str, file_path: str, language: str) -> list:
    """Hits in code (comments and mentions don't count)."""
    return [c for c in scan_text(file_path, content, language, include_mentions=False) if not c.in_comment]


def _code_counts(content: str, file_path: str, language: str) -> Counter[tuple[str, str]]:
    """Hits counted by (algorithm, line code). Unlike fingerprints, these don't change when an
    identical line elsewhere is fixed or lines are inserted above."""
    lines = content.splitlines()
    return Counter((c.algorithm, " ".join(lines[c.line_start - 1].split())) for c in _hits(content, file_path, language))


_GO_FIXED_DIGEST = re.compile(r"\[(?:16|20)\]\s*byte\b")
_GO_SINGLE_IMPORT = re.compile(r"""^([ \t]*import[ \t]+)(?:(\.|[A-Za-z_]\w*)[ \t]+)?(["`])([^"`]+)\3([ \t]*(?://[^\r\n]*)?)(\r?\n|$)""")
_GO_GROUP_SPEC = re.compile(r"""^([ \t]*)(?:(\.|[A-Za-z_]\w*)[ \t]+)?(["`])([^"`]+)\3([ \t]*(?://[^\r\n]*)?)(\r?\n|$)""")
_GO_STRING_LIT = re.compile(r'"(?:\\.|[^"\\])*"|`[^`]*`')
_GO_SHA256_SHADOW = re.compile(  # a local named sha256: x := / var / const / func sha256( / a parameter `sha256 T`
    r"(?:\bsha256\s*(?:,\s*\w+\s*)?:=|\bvar\s+sha256\b|\bconst\s+sha256\b|\bfunc\s+(?:\([^)]*\)\s*)?sha256\s*\("
    r"|[(,]\s*sha256\s+[\w*\[])"
)
_GO_SUM_CALL = re.compile(r"\b(?:md5|sha1)\.Sum\(")
_GO_HEX_FORMAT = re.compile(r"""\b\w*printf\(\s*(?:\w+\s*,\s*)?"[^"]*%[xX]""", re.IGNORECASE)


def _go_code_lines(content: str) -> list[str]:
    """Each line with comments and string contents blanked, columns unchanged (so spans still line up)."""
    comments = CommentMap(content, "go")
    out = []
    for idx, line in enumerate(content.splitlines(), start=1):
        chars = list(line)
        for s, e in comments.spans(idx):
            for i in range(s, min(e, len(chars))):
                chars[i] = " "
        code = "".join(chars)
        out.append(_GO_STRING_LIT.sub(lambda m: m.group(0)[0] + " " * (len(m.group(0)) - 2) + m.group(0)[-1], code))
    return out


def _go_sum_result_unsafe(flagged: str, rest: list[str] | None = None) -> bool:
    """md5.Sum returns [16]byte, sha256.Sum256 [32]byte: only a sliced result (`[:]`), one formatted with %x,
    or one bound with := (type inferred) whose later uses in `rest` (the function's remaining code lines)
    are all sliced or %x-formatted doesn't care about the size."""
    def size_free(line: str, start: int, end: int) -> bool:
        """This use of the digest doesn't depend on its size: sliced, discarded (`_ = x`) or printed with %x."""
        return (line[end:].lstrip().startswith("[:]") or re.search(r"(?:^|[;{]\s*)_\s*=\s*$", line[:start]) is not None
                or _GO_HEX_FORMAT.search(line) is not None)

    bound = re.search(r"\b(\w+)\s*:=\s*(?:md5|sha1)\.Sum\((?:[^()]|\([^()]*\))*\)", flagged)
    if bound and rest is not None:
        name = re.compile(rf"\b{re.escape(bound.group(1))}\b")
        later = [flagged[bound.end():], *rest]
        for i, line in enumerate(later):
            if i and re.match(r"\s*func\b", line):
                break
            if any(not size_free(line, m.start(), m.end()) for m in name.finditer(line)):
                return True
        return False
    for m in _GO_SUM_CALL.finditer(flagged):
        depth, i = 0, m.end() - 1
        while i < len(flagged):
            depth += {"(": 1, ")": -1}.get(flagged[i], 0)
            if depth == 0:
                break
            i += 1
        if size_free(flagged, m.start(), i + 1):
            continue
        return True
    return False


def _go_import_entries(content: str) -> tuple[list[dict], set[int]]:
    """Locate every import spec line in a Go file and return (entries, import_line_indices)."""
    lines = content.splitlines(keepends=True)
    entries: list[dict] = []
    import_lines: set[int] = set()
    in_group = False
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not in_group:
            if stripped.startswith("import") and "(" in stripped and ")" not in stripped:
                in_group = True
                import_lines.add(idx)
                continue
            m = _GO_SINGLE_IMPORT.match(line)
            if m:
                import_lines.add(idx)
                entries.append({
                    "idx": idx, "grouped": False, "prefix": m.group(1),
                    "alias": m.group(2) or "", "quote": m.group(3),
                    "pkg": m.group(4), "comment": m.group(5), "eol": m.group(6),
                })
        else:
            import_lines.add(idx)
            if stripped.startswith(")"):
                in_group = False
                continue
            m = _GO_GROUP_SPEC.match(line)
            if m:
                entries.append({
                    "idx": idx, "grouped": True, "prefix": m.group(1),
                    "alias": m.group(2) or "", "quote": m.group(3),
                    "pkg": m.group(4), "comment": m.group(5), "eol": m.group(6),
                })
    return entries, import_lines


def _go_hash_decline_reason(content: str, flagged: str, last: int = 0) -> str | None:
    if _GO_FIXED_DIGEST.search(flagged) or _go_sum_result_unsafe(flagged, _go_code_lines(content)[last:]):
        return ("md5.Sum / sha1.Sum return a [16]/[20]byte array and sha256.Sum256 a [32]byte one: the types "
                "that hold the result must change too")
    entries, import_lines = _go_import_entries(content)
    for e in entries:
        if e["pkg"] in {"crypto/md5", "crypto/sha1"} and e["alias"]:
            return f"Go file uses a custom or dot import alias ({e['alias']}) for {e['pkg']}"
        if e["pkg"] == "crypto/sha256" and e["alias"] not in {"", "sha256"}:
            return f"crypto/sha256 is already imported under alias {e['alias']}"
    for idx, code in enumerate(_go_code_lines(content)):
        if idx not in import_lines and _GO_SHA256_SHADOW.search(code):
            return "sha256 is already bound as a local identifier in this file"
    return None


def _go_pkg_still_used(content: str, short_name: str, import_lines: set[int]) -> bool:
    pat = re.compile(rf"\b{re.escape(short_name)}\s*\.")
    return any(idx not in import_lines and pat.search(code) for idx, code in enumerate(_go_code_lines(content)))


def _go_imports_consistent(content: str) -> bool:
    """After a hash swap: every crypto package used is imported, and none of md5/sha1/sha256 is imported unused.
    Read with Tree-sitter (any import layout); without the parser, the line-based reader decides."""
    tree = parsers.parse("go", content.encode("utf-8", "replace")) if parsers.available("go") else None
    if tree is None:
        entries, _ = _go_import_entries(content)
        imported = {e["pkg"] for e in entries if not e["alias"]}
    else:
        imported, stack = set(), [tree.root_node]
        while stack:
            node = stack.pop()
            if node.type == "import_spec" and node.child_by_field_name("name") is None:
                path = node.child_by_field_name("path")
                if path is not None:
                    imported.add(path.text.decode("utf-8", "replace").strip('"`'))
            stack.extend(node.children)
    code = "\n".join(_go_code_lines(content))
    for pkg in ("crypto/md5", "crypto/sha1", "crypto/sha256"):
        used = bool(re.search(rf"\b{pkg.rsplit('/', 1)[-1]}\s*\.", code))
        if used != (pkg in imported):
            return False
    return True


def _update_go_imports(content: str, old_pkg: str, new_pkg: str) -> str:
    """Update Go imports after swapping `old_pkg` calls to `new_pkg` (handles all 4 cases)."""
    entries, import_lines = _go_import_entries(content)
    old_entry = next((e for e in entries if e["pkg"] == old_pkg), None)
    if old_entry is None:
        return content
    has_new = any(e["pkg"] == new_pkg for e in entries)
    old_short = old_pkg.rsplit("/", 1)[-1]
    still_used = _go_pkg_still_used(content, old_short, import_lines)
    eol = "\r\n" if "\r\n" in content else "\n"
    lines = content.splitlines(keepends=True)
    idx = old_entry["idx"]
    q = old_entry["quote"]
    end = old_entry["eol"] or eol

    if not still_used and not has_new:
        lines[idx] = f'{old_entry["prefix"]}{q}{new_pkg}{q}{old_entry["comment"]}{old_entry["eol"]}'
    elif not still_used and has_new:
        del lines[idx]
    elif still_used and not has_new:
        added = f'{old_entry["prefix"]}{q}{new_pkg}{q}{end}'
        if not old_entry["eol"]:
            lines[idx] += eol
        lines.insert(idx + 1, added)
    # still_used and has_new -> leave imports unchanged
    return "".join(lines)


def _add_python_import(content: str, statement: str) -> str:
    """Add `statement` after the module docstring and `from __future__` imports, unless present."""
    module = statement.split()[-1]
    if re.search(rf"^\s*(?:import\s+{module}\b|from\s+{module}\s+import\b)", content, re.MULTILINE):
        return content
    tree = ast.parse(content)
    after = 0
    for node in tree.body:
        is_doc = isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
        if (is_doc and after == 0) or (isinstance(node, ast.ImportFrom) and node.module == "__future__"):
            after = node.end_lineno or node.lineno
        else:
            break
    lines = content.splitlines(keepends=True)
    while after == 0 and lines and lines[0].startswith("#!") or (after < 2 and after < len(lines)
                                                                and re.match(r"#.*coding[:=]", lines[after])):
        after += 1
    eol = "\r\n" if "\r\n" in content else "\n"
    return "".join(lines[:after]) + statement + eol + "".join(lines[after:])


def codemod_fix(content: str, *, algorithm: str, language: str | None, line_start: int,
                line_end: int | None = None, file_path: str = "snippet", fingerprint: str = "",
                repo_root: str | Path | None = None) -> CodemodResult:
    """Rewrite one finding with a deterministic rule, or decline with a reason (content unchanged).

    The finding is located by `fingerprint` when given (it survives earlier fixes shifting lines),
    else by `line_start`. With `repo_root`, a hash inside a helper function is only rewritten when
    no caller in the repository passes it a password.
    """
    language = language or detect_language(Path(file_path)) or "unknown"
    if algorithm in NEEDS_MIGRATION:
        return _decline(content, NEEDS_MIGRATION[algorithm])

    hits = [c for c in _hits(content, file_path, language) if c.algorithm == algorithm]
    target = next((c for c in hits if fingerprint and c.fingerprint == fingerprint), None)
    target = target or next((c for c in hits if c.line_start == line_start), None)
    if target is None:
        return _decline(content, f"no {algorithm} finding at line {line_start} (the file changed?)")

    lines = content.splitlines(keepends=True)
    first = target.line_start
    last = min(len(lines), first + max(0, (line_end or line_start) - line_start))
    flagged = "".join(lines[first - 1:last])
    window = "".join(lines[max(0, first - 1 - _PASSWORD_WINDOW):last + _PASSWORD_WINDOW])

    if language == "go" and algorithm in HASHES:
        reason = _go_hash_decline_reason(content, flagged, last)
        if reason:
            return _decline(content, reason)
    if language == "csharp" and algorithm in HASHES:
        near = "".join(lines[max(0, first - 6):last + 5])
        if re.search(r"\b(?:MD5|SHA1)\s+\w+\s*=|\busing\s+(?:var\s+)?(?:MD5|SHA1)\s+\w+", flagged):
            return _decline(content, "the variable is declared as MD5/SHA1: its type must change to SHA256 too")
        if re.search(r"\bHashData\s*\([^()]*(?:\([^()]*\)[^()]*)*,", flagged):
            return _decline(content, "HashData writes into a caller's buffer: SHA-256 needs 32 bytes, not 16/20")
        if re.search(r"\bGuid\s*\(|\bstackalloc\b|\bSpan<byte>|\[\s*(?:16|20)\s*\]|HashSizeIn(?:Bytes|Bits)", near):
            return _decline(content, "the digest size is fixed nearby (Guid, a 16/20-byte buffer): SHA-256 is 32 bytes")
    if language in {"c", "cpp"} and algorithm in HASHES:
        return _decline(content, "C/C++ digests write into caller-sized buffers (16/20 bytes vs 32 for SHA-256): "
                                 "changing the hash without resizing buffers would overflow")
    if language == "python" and "PROTOCOL_" in flagged:
        return _decline(content, "ssl.PROTOCOL_* becomes PROTOCOL_TLS_CLIENT or PROTOCOL_TLS_SERVER depending on "
                                 "whether this is a client or a server")
    if algorithm in HASHES and any(PASSWORD_NAME.search(w) for w in re.findall(r"[A-Za-z_]\w*", window)):
        return _decline(content, "a password is hashed here: use Argon2id or bcrypt, not a faster hash",
                        PLANS["password"])
    if algorithm == "MD5" and _INTEROP.search(window):
        return _decline(content, "a protocol or file format here expects MD5 (Content-MD5, ETag, .md5 files)",
                        PLANS["external"])
    if algorithm in HASHES and repo_root is not None:
        func = _enclosing_function(content.splitlines(), first)
        caller = _password_caller(Path(repo_root), language, func) if func else None
        if caller:
            return _decline(content, f"{func}() is called with a password at {caller}: use Argon2id or bcrypt "
                                     "and migrate the stored hashes", PLANS["password"])
    impact = classify_data_impact(content, algorithm=algorithm, language=language, line_start=first, line_end=last,
                                  file_path=file_path, repo_root=repo_root)
    if impact.blocks_auto_fix:
        return _decline(content, f"existing data depends on {algorithm} here: {impact.reason} (Tier-2c, "
                                 "migrate instead of swapping)", impact.plan)

    comments = CommentMap(content, language)
    rules = [r for r in RULES if algorithm in r.algorithms and language in r.languages]
    if algorithm in {"TLS-Legacy", "TLS-1.2"}:
        for rule in rules:
            for idx in range(first - 1, last):
                for m in rule.pattern.finditer(lines[idx]):
                    before, after = lines[idx][:m.start()], lines[idx][m.end():]
                    if (re.search(r"(?:\bcase\s+[\w.:]*|(?:[=!<>]=|(?<![<>=-])[<>])\s*|~\s*|\bis\s+)$", before)
                            or re.match(r"\s*(?:[=!<>]=|<(?![<=])|>(?![>=]))", after)):
                        return _decline(content, "the TLS version here is compared or matched (==, case, ~), not "
                                                 "configured: changing it would change the logic")
    new_lines = list(lines)
    used: list[_Rule] = []
    for idx in range(first - 1, last):
        text = new_lines[idx]
        for rule in rules:
            def sub(m: re.Match[str], rule: _Rule = rule, lineno: int = idx + 1) -> str:
                if comments.in_comment(lineno, m.start()):
                    return m.group(0)
                return rule.replace if isinstance(rule.replace, str) else rule.replace(m)
            changed = rule.pattern.sub(sub, text)
            if changed != text:
                text = changed
                used.append(rule)
        new_lines[idx] = text
    if not used:
        return _decline(content, f"no codemod rule for this {algorithm} use in {language}")

    rewritten = "".join(new_lines)  # same line numbers as `content`
    patched = rewritten
    for statement in sorted({r.python_import for r in used if r.python_import}):
        patched = _add_python_import(patched, statement)
    if language == "go" and algorithm in HASHES:
        for old_short in ("md5", "sha1"):
            if re.search(rf"\b{old_short}\.(?:New|Sum)\(", flagged) and not re.search(
                rf"\b{old_short}\.(?:New|Sum)\(", "".join(new_lines[first - 1:last])
            ):
                patched = _update_go_imports(patched, f"crypto/{old_short}", "crypto/sha256")
        if not _go_imports_consistent(patched):
            return _decline(content, "couldn't update the imports for this file's import layout: change them by hand")

    # Check our own work: still valid syntax, the finding is gone, and nothing new appeared.
    if language == "python":
        try:
            ast.parse(patched)
        except SyntaxError as exc:
            return _decline(content, f"the rewrite would not parse ({exc.msg})")
    elif language == "go" and re.search(r"^\s*package\s+\w+", patched, re.MULTILINE) and parsers.available("go"):
        tree = parsers.parse("go", patched.encode("utf-8", "replace"))
        if tree is not None and tree.root_node.has_error:
            return _decline(content, "the rewrite would not parse as valid Go")
    span = range(first, last + 1)

    def split(text: str) -> tuple[set[str], Counter[tuple[int, str]]]:
        hits = _hits(text, file_path, language)
        on_line = {c.algorithm for c in hits if c.line_start in span}
        return on_line, Counter((c.line_start, c.algorithm) for c in hits if c.line_start not in span)

    before_line, before_rest = split(content)
    after_line, after_rest = split(rewritten)
    if algorithm in after_line:
        return _decline(content, "the rewrite did not remove the finding")
    if after_line - before_line or after_rest != before_rest:
        return _decline(content, "the rewrite introduced a new finding")
    if patched != rewritten and _code_counts(patched, file_path, language) != _code_counts(rewritten, file_path, language):
        return _decline(content, "adding the import changed what the scanner finds")

    return CodemodResult(True, patched, rule=", ".join(dict.fromkeys(r.rule_id for r in used)),
                         summary="; ".join(dict.fromkeys(r.summary for r in used)))


def apply_deterministic_tier1_fix(original_content: str, algorithm: str, *, language: str | None = None,
                                  file_path: str = "snippet", line_start: int | None = None,
                                  line_end: int | None = None, fingerprint: str = "",
                                  repo_root: str | Path | None = None) -> str:
    """Codemod one finding (given `line_start` or `fingerprint`) or, for older callers, every
    `algorithm` finding in the file that a codemod can safely fix. Returns the content, unchanged
    if nothing was safe to rewrite.
    """
    if line_start is not None or fingerprint:
        return codemod_fix(original_content, algorithm=algorithm, language=language, line_start=line_start or 0,
                           line_end=line_end, file_path=file_path, fingerprint=fingerprint,
                           repo_root=repo_root).content

    lang = language or (detect_language(Path(file_path)) if file_path != "snippet" else None)
    lang = lang or _guess_language(original_content)
    if lang is None:
        return original_content
    content, declined = original_content, set()
    while True:
        hits = [c for c in _hits(content, file_path, lang)
                if c.algorithm == algorithm and c.fingerprint not in declined]
        if not hits:
            return content
        result = codemod_fix(content, algorithm=algorithm, language=lang, line_start=hits[0].line_start,
                             file_path=file_path, fingerprint=hits[0].fingerprint, repo_root=repo_root)
        if result.applied:
            content = result.content
        else:
            declined.add(hits[0].fingerprint)


def _guess_language(text: str) -> str | None:
    """For callers that pass neither a language nor a path: Python if it parses, JS if it looks like JS."""
    try:
        ast.parse(text)
        return "python"
    except (SyntaxError, ValueError):
        pass
    if re.search(r"\brequire\(|^\s*import .+ from |\b(?:const|let)\s+\w+\s*=|=>", text, re.MULTILINE):
        return "javascript"
    return None


__all__ = ["RULES", "CodemodResult", "apply_deterministic_tier1_fix", "codemod_fix"]
