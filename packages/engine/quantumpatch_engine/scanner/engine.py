# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Deterministic crypto scanner: Python AST, Tree-sitter for JS/TS, Java/Kotlin, Go, C# and C/C++ when installed, regex for everything."""

from __future__ import annotations

import ast
import hashlib
import logging
import os
import re
import time
from collections import Counter, defaultdict
from pathlib import Path

from pydantic import BaseModel, Field

from quantumpatch_engine import stateful
from quantumpatch_engine.scanner import (
    c_ast,
    configs,
    csharp_ast,
    go_ast,
    js_ast,
    jvm_ast,
)
from quantumpatch_engine.scanner.comments import CommentMap
from quantumpatch_engine.scanner.protocols import analyze_protocols
from quantumpatch_engine.scanner.hybrid import find_kex_settings
from quantumpatch_engine.scanner.keys import find_keys
from quantumpatch_engine.scanner.layout import TestLayout, detect_test_layout
from quantumpatch_engine.scanner.rules import (
    ALGOS,
    MENTION_RULES,
    NOT_PASSWORD_NAME,
    PASSWORD_NAME,
    PY_ATTRS,
    PY_CALLS,
    PY_FAST_HASHES,
    PY_HASHLIB_NEW,
    PY_RANDOM_FUNCS,
    PY_WEAK_HASHERS,
    REGEX_RULES,
    SENSITIVE_NAME,
)
from quantumpatch_engine.schemas import Finding, FixTier, Severity

_log = logging.getLogger(__name__)

EXT_LANG = {
    ".py": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript", ".java": "java", ".kt": "kotlin", ".go": "go", ".cs": "csharp",
    ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hh": "cpp", ".hpp": "cpp", ".hxx": "cpp",
    ".php": "php", ".rb": "ruby", ".yml": "yaml", ".yaml": "yaml", ".json": "json", ".xml": "xml",
    ".properties": "properties", ".conf": "nginx", ".cnf": "config", ".toml": "toml", ".ini": "ini",
    ".cfg": "ini", ".env": "env", ".tf": "terraform", ".tfvars": "terraform", ".hcl": "terraform",
    ".pem": "pem", ".key": "pem", ".crt": "pem", ".cer": "pem", ".pub": "pem",
    ".csr": "pem",
}
NAME_LANG = {"Dockerfile": "dockerfile", ".env": "env", "nginx.conf": "nginx", "authorized_keys": "pem",
             "id_rsa": "pem", "id_dsa": "pem", "id_ecdsa": "pem", "id_ed25519": "pem"}
SKIP_DIRS = {
    ".git", "node_modules", "vendor", "venv", ".venv", "env", "dist", "build", "__pycache__",
    "site-packages", ".tox", "coverage", "bower_components", ".next", "target", ".idea", ".vscode",
}
SKIP_SUFFIXES = (".min.js", ".map", "-lock.json", ".lock", ".bundle.js")
MAX_FILE_BYTES = 512 * 1024
# Folders whose code doesn't ship: tests, fixtures, examples and documentation.
TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "testing", "fixtures", "fixture", "mocks",
             "__mocks__", "examples", "example", "samples", "sample", "e2e", "testdata", "docs", "doc",
             # Gradle / Android source sets and Cypress (tool conventions)
             "androidtest", "integrationtest", "testfixtures", "cypress",
             # joined spellings of test helpers and fixtures
             "testutil", "testutils", "testhelpers", "testresources", "testfiles", "testassets"}
# Folder names built on "test": test_resources, test-data, test_utils, integration_tests, e2e-tests,
# api-fixtures. A bare "*_test" suffix is left out on purpose: "ab_test" can be product code.
TEST_DIR_RE = re.compile(r"^tests?[_-]\w[\w-]*$|^\w[\w-]*[_-](?:tests|specs|testing|fixtures)$")
# API descriptions (OpenAPI / Swagger / AsyncAPI) document the values an API takes; the server code is
# what uses them. A top-level version key marks one.
_API_DOC_YAML = re.compile(r"^(?:openapi|swagger|asyncapi)\s*:\s*['\"]?\d", re.MULTILINE)
_API_DOC_JSON = re.compile(r'^\s*\{[^{}]{0,2000}?"(?:openapi|swagger|asyncapi)"\s*:\s*"\d')
TEST_FILE_RE = re.compile(
    r"(^test[_-].*|.*_test\.\w+$|.*\.(test|spec)\.\w+$|^conftest\.py$|.*Tests?\.(?:java|kt|cs|c|cc|cpp|cxx|h|hpp)$|.*Spec\.kt$)"
)


def compute_fingerprint(file_path: str, algorithm: str, line_text: str, occurrence: int = 0) -> str:
    """A finding's identity across commits: the file, the algorithm and the line's code, not its number.

    Code moving up or down keeps the fingerprint; editing the line itself changes it. Indentation and
    runs of spaces don't count. `occurrence` counts earlier hits in the same file with the same algorithm and line text,
    so identical lines stay distinct.
    """
    path = file_path.replace("\\", "/").lstrip("./").lower()
    code = " ".join(line_text.split())
    raw = "\0".join((path, algorithm.strip().upper(), code, str(occurrence)))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]


def is_api_description(text: str, language: str) -> bool:
    """An OpenAPI / Swagger / AsyncAPI document: its algorithm names are documentation (examples, enums)."""
    if language == "yaml":
        return bool(_API_DOC_YAML.search(text))
    if language == "json":
        return bool(_API_DOC_JSON.match(text))
    return False


def is_test_path(rel: str, layout: TestLayout | None = None) -> bool:
    """tests/x.py, test_x.py, x_test.go, x.spec.js -> True; key_tester.py -> False. With the repo's
    `layout` (detect_test_layout), also the folders and files its own test setup runs."""
    parts = rel.split("/")
    if any(d.lower() in TEST_DIRS or TEST_DIR_RE.match(d.lower()) for d in parts[:-1]) \
            or TEST_FILE_RE.match(parts[-1]):
        return True
    return bool(layout and layout.contains(rel))


class Candidate(BaseModel):
    """One deterministic scanner hit (pre-AI). Convert with .to_finding(scan_id)."""

    id: str
    file_path: str                      # POSIX path relative to repo root
    line_start: int
    line_end: int
    language: str
    algorithm: str
    category: str
    rule_id: str
    detector: str                       # "ast" | "key" (parsed key/certificate) | "regex" | "mention"
    confidence: float
    matched_text: str
    code_snippet: str                   # +-3 lines of context
    snippet_start_line: int
    in_comment: bool = False
    in_test_file: bool = False
    # In a comment, in a test file, or only a mention of the name. In the benchmark 601 of 602 such hits
    # were noise, so consumers hide these by default; they stay in the results for a full inventory.
    likely_noise: bool = False
    # Stable identity across commits (see compute_fingerprint); use it to match suppressions and
    # to recognise the same finding in a later scan.
    fingerprint: str = ""
    fix_tier: str
    # Would swapping the algorithm break data that already exists (see stateful.py)? "stored" or "external"
    # moves a Tier-1 finding to Tier-2c (review, with a migration plan); "none" is safe; "" is unknown.
    data_impact: str = ""
    data_impact_reason: str = ""
    data_impact_plan: str = ""
    # Tier-2 kind (tier2.py): "config" (2a) | "in_repo" (2b) | "cross_boundary" (2c) | "", why, and for
    # 2a the preconditions for an automatic pull request ({id, label, status, detail, unlock}).
    tier2_class: str = ""
    tier2_reason: str = ""
    tier2_preconditions: list[dict] = Field(default_factory=list)
    recommended_target: str
    standard_ref: str
    severity: str
    vulnerability_score: float
    quantum_threat: str
    rank_score: float = 0.0

    def to_finding(self, scan_id: str, **overrides) -> Finding:
        data = dict(
            id=self.id, scan_id=scan_id, file_path=self.file_path, line_start=self.line_start,
            line_end=self.line_end, language=self.language, algorithm=self.algorithm,
            standard_ref=self.standard_ref, severity=Severity(self.severity),
            vulnerability_score=self.vulnerability_score, code_snippet=self.code_snippet,
            fix_tier=FixTier(self.fix_tier), recommended_target=self.recommended_target,
            fingerprint=self.fingerprint, data_impact=self.data_impact,
            data_impact_reason=self.data_impact_reason, data_impact_plan=self.data_impact_plan,
            tier2_class=self.tier2_class, tier2_reason=self.tier2_reason,
            tier2_preconditions=list(self.tier2_preconditions),
        )
        data.update(overrides)
        return Finding(**data)


class ScanResult(BaseModel):
    candidates: list[Candidate] = Field(default_factory=list)   # top-N, ranked
    all_candidates: list[Candidate] = Field(default_factory=list)
    total_candidates: int = 0
    files_scanned: int = 0
    # Folders ("tap/") and files the repo's own test setup runs, with the reason (see scanner/layout.py).
    test_paths: dict[str, str] = Field(default_factory=dict)
    languages: dict[str, int] = Field(default_factory=dict)
    algorithms: dict[str, int] = Field(default_factory=dict)
    duration_ms: int = 0


# ------------------------------------------------------------------------- helpers

def detect_language(path: Path) -> str | None:
    if path.name in NAME_LANG:
        return NAME_LANG[path.name]
    if path.name.startswith(".env"):
        return "env"
    return EXT_LANG.get(path.suffix.lower())


def _snippet(lines: list[str], start: int, end: int, ctx: int = 3) -> tuple[str, int]:
    lo = max(1, start - ctx)
    hi = min(len(lines), end + ctx)
    return "\n".join(lines[lo - 1:hi]), lo


def _make_candidate(rel: str, language: str, lines: list[str], line_start: int, line_end: int,
                    algorithm: str, rule_id: str, detector: str, confidence: float,
                    matched: str, in_comment: bool = False, layout: TestLayout | None = None) -> Candidate | None:
    info = ALGOS.get(algorithm)
    if info is None:
        return None
    in_test = is_test_path(rel, layout)
    snippet, snip_start = _snippet(lines, line_start, line_end)
    rank = info.vulnerability * confidence * (0.4 if in_comment else 1.0) * (0.7 if in_test else 1.0)
    cid = hashlib.sha256(f"{rel}:{line_start}:{algorithm}".encode()).hexdigest()[:12]
    return Candidate(
        id=cid, file_path=rel, line_start=line_start, line_end=line_end, language=language,
        algorithm=algorithm, category=info.category, rule_id=rule_id, detector=detector,
        confidence=round(confidence, 2), matched_text=matched.strip()[:200], code_snippet=snippet,
        snippet_start_line=snip_start, in_comment=in_comment, in_test_file=in_test,
        likely_noise=in_comment or in_test or detector == "mention",
        fix_tier=info.fix_tier, recommended_target=info.recommended_target,
        standard_ref=info.standard_ref, severity=info.severity,
        vulnerability_score=info.vulnerability, quantum_threat=info.quantum_threat,
        rank_score=round(rank, 3),
    )


# ---------------------------------------------------------------------- python AST

def _dotted(node: ast.AST) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _assigned_names(node: ast.AST) -> list[str]:
    targets = []
    if isinstance(node, ast.Assign):
        targets = node.targets
    elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
        targets = [node.target]
    names = []
    for t in targets:
        for sub in ast.walk(t):
            if isinstance(sub, ast.Name):
                names.append(sub.id)
            elif isinstance(sub, ast.Attribute):
                names.append(sub.attr)
    return names


def scan_python_ast(source: str) -> list[tuple[int, int, str, str, str]] | None:
    """Return [(line_start, line_end, algorithm, rule_id, matched)] or None if unparsable."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    hits: list[tuple[int, int, str, str, str]] = []

    def add(node: ast.AST, algo: str, rule: str, text: str) -> None:
        if algo:
            hits.append((node.lineno, getattr(node, "end_lineno", node.lineno) or node.lineno, algo, rule, text))

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _dotted(node.func)
            if not name:
                continue
            for suffix, algo in PY_CALLS.items():
                if algo and (name == suffix or name.endswith("." + suffix)):
                    add(node, algo, f"py.call.{suffix}", name + "(...)")
                    break
            if name == "hashlib.new" and node.args:
                arg = node.args[0]
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                    algo = PY_HASHLIB_NEW.get(arg.value.lower())
                    if algo:
                        add(node, algo, "py.hashlib.new", f"hashlib.new({arg.value!r})")
            # jwt.encode(..., algorithm="RS256") / jwt.decode(..., algorithms=["ES256"])
            if name.split(".")[-1] in {"encode", "decode"} and "jwt" in name.lower():
                for kw in node.keywords:
                    if kw.arg in {"algorithm", "algorithms"}:
                        for sub in ast.walk(kw.value):
                            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                                v = sub.value.upper()
                                if v[:2] in {"RS", "PS"}:
                                    add(node, "JWT-RS256", "py.jwt", f"{name}(algorithm={sub.value!r})")
                                elif v[:2] == "ES":
                                    add(node, "JWT-ES256", "py.jwt", f"{name}(algorithm={sub.value!r})")
        elif isinstance(node, ast.Attribute) and node.attr in PY_ATTRS:
            add(node, PY_ATTRS[node.attr], f"py.attr.{node.attr}", _dotted(node))
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            for hasher, algo in PY_WEAK_HASHERS.items():
                if node.value.endswith(hasher):
                    add(node, algo, "py.django_hasher", node.value)
        # Weak randomness that ends up in a secret: assigned to it, returned from a function named
        # like one (generate_api_key), or stored under a key named like one. (Keyword arguments such as
        # reset_token=random.randint(...) are caught by the prng.py_random regex rule.)
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            names = _assigned_names(node)
            secret = next((n for n in names if SENSITIVE_NAME.search(n)), None)
            fname = _random_call(node.value) if secret else None
            if fname:
                add(node, "Weak-PRNG", "py.random_secret", f"{secret} = {fname}(...)")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and SENSITIVE_NAME.search(node.name):
            for ret in _own_returns(node):
                fname = _random_call(ret.value)
                if fname:
                    add(ret, "Weak-PRNG", "py.random_secret", f"{node.name}() returns {fname}(...)")
        elif isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values, strict=True):
                if isinstance(k, ast.Constant) and isinstance(k.value, str) and SENSITIVE_NAME.search(k.value):
                    fname = _random_call(v)
                    if fname:
                        add(v, "Weak-PRNG", "py.random_secret", f"{k.value!r}: {fname}(...)")
        if isinstance(node, ast.Call):
            # A fast hash over a password: hashlib.sha256(password.encode()), hashlib.new("sha256", pw)
            name = _dotted(node.func)
            fast = name.split(".")[-1] in PY_FAST_HASHES
            if name in {"hashlib.new", "new"} and node.args and isinstance(node.args[0], ast.Constant):
                fast = str(node.args[0].value).lower().replace("-", "_") in PY_FAST_HASHES
            pw = _password_name(node.args) if fast else None
            if pw:
                add(node, "Weak-KDF", "py.fast_hash_password", f"{name}({pw}...)")
    return hits


def _random_call(value: ast.AST | None) -> str | None:
    """Name of a `random.*` call inside `value` (the `random` module, not SystemRandom/secrets)."""
    if value is None:
        return None
    for sub in ast.walk(value):
        if isinstance(sub, ast.Call):
            fname = _dotted(sub.func)
            if fname.startswith("random.") and fname.split(".")[-1] in PY_RANDOM_FUNCS:
                return fname
    return None


def _own_returns(func: ast.AST) -> list[ast.Return]:
    """Return statements of this function, not of functions nested inside it."""
    out, stack = [], list(ast.iter_child_nodes(func))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            continue
        if isinstance(node, ast.Return) and node.value is not None:
            out.append(node)
        stack.extend(ast.iter_child_nodes(node))
    return out


def _password_name(args: list[ast.AST]) -> str | None:
    """The first name like `password`/`user.pwd` used in these arguments."""
    for arg in args:
        for sub in ast.walk(arg):
            name = sub.id if isinstance(sub, ast.Name) else sub.attr if isinstance(sub, ast.Attribute) else None
            if name and PASSWORD_NAME.search(name) and not NOT_PASSWORD_NAME.search(name):
                return name
    return None


# --------------------------------------------------------------------------- engine

# C#/Java/Kotlin `public const string Rs256 = "RS256";`, `Md5("md5"),`: one entry of a typed table naming algorithms
# (generated API enums, serializers), not a use. A constant named differently (`ALG = "RS256"`) stays a finding, and
# so does JavaScript's `const ecdhEs = 'ECDH-ES'` (there, a library's own list of what it implements).
_CONST_TABLE_LANGS = {"csharp", "java", "kotlin"}
_SELF_NAMED_CONST = re.compile(
    r"""^\s*(?:[\w<>\[\]?.]+\s+)*(\w+)\s*(?:=\s*|\(\s*)(["'])([^"'\\]{2,40})\2\s*\)?\s*[;,]?\s*$""")


def _self_named_constant(line: str) -> bool:
    m = _SELF_NAMED_CONST.match(line)
    if not m:
        return False
    def norm(s: str) -> str:
        return re.sub(r"[^a-z0-9]", "", s.lower())
    return norm(m.group(1)) == norm(m.group(3)) != ""


_ANALYZERS = (
    ({"javascript", "typescript"}, js_ast.analyze), ({"java", "kotlin"}, jvm_ast.analyze), ({"go"}, go_ast.analyze),
    ({"csharp"}, csharp_ast.analyze), ({"c", "cpp"}, c_ast.analyze),
    ({"nginx", "config", "terraform", "yaml"}, configs.analyze),
)


def _structured_analysis(text: str, rel_path: str, language: str):
    """The syntax-tree / config-parser analysis for this language, or None. A file an analyzer can't
    handle (a bug, absurd nesting) falls back to the regex rules instead of failing the whole scan."""
    for languages, analyze in _ANALYZERS:
        if language in languages:
            try:
                return analyze(text, rel_path, language)
            except (Exception, RecursionError) as exc:  # noqa: BLE001 - any analyzer failure: regex fallback
                _log.warning("structured analysis of %s failed (%s: %s); using the regex rules", rel_path,
                             type(exc).__name__, exc)
                return None
    return None


def scan_text(rel_path: str, text: str, language: str | None = None,
              include_mentions: bool = True, test_layout: TestLayout | None = None) -> list[Candidate]:
    """Scan a single file's text (also used by the verifier's re-scan). Pass the repo's `test_layout`
    (detect_test_layout) so tests outside the usual folder names are marked too."""
    language = language or detect_language(Path(rel_path)) or "unknown"
    lines = text.splitlines()
    found: dict[tuple[int, str], Candidate] = {}

    if language == "python":
        for ls, le, algo, rule, matched in scan_python_ast(text) or []:
            c = _make_candidate(rel_path, language, lines, ls, le, algo, rule, "ast", 0.95, matched, layout=test_layout)
            if c:
                found[(ls, algo)] = c

    # Optional Tree-sitter syntax tree (JS/TS, Java/Kotlin, Go, C#, C/C++) and structured config
    # parsers (nginx, Terraform HCL, Kubernetes/Helm YAML): their hits, and safe/non-crypto mentions.
    ast_analysis = _structured_analysis(text, rel_path, language)
    if ast_analysis:
        for ls, le, algo, rule, matched in ast_analysis.hits:
            conf = 0.85 if rule.endswith(".random_secret") else 0.95
            c = _make_candidate(rel_path, language, lines, ls, le, algo, rule, "ast", conf, matched, layout=test_layout)
            if c:
                found[(ls, algo)] = c

    # Keys and certificates: parse what's inside the PEM block / SSH key, in any file type.
    comments: CommentMap | None = None  # built only when needed
    for hit in find_keys(text):
        if comments is None:
            comments = CommentMap(text, language)
        c = _make_candidate(rel_path, language, lines, hit.line, hit.line, hit.algorithm, "key.parsed", "key",
                            0.95, hit.detail, comments.in_comment(hit.line, hit.col), layout=test_layout)
        if c:
            found[(hit.line, hit.algorithm)] = c

    # TLS key-exchange group lists that pin classical groups only (switching off the post-quantum default).
    pq_lines: set[int] = set()
    for kex in find_kex_settings(text, language, rel_path):
        if not kex.pins_classical:
            found.pop((kex.line, "ECDH"), None)   # a list with ML-KEM isn't a finding, whatever flagged it
            pq_lines.update(range(kex.line, kex.end_line + 1))
            continue
        c = _make_candidate(rel_path, language, lines, kex.line, kex.end_line, "ECDH", "tls.kex_classical_groups",
                            "ast", 0.9, f"{kex.kind} key exchange groups: {':'.join(kex.groups)}", layout=test_layout)
        if c:
            found[(kex.line, "ECDH")] = c

    hit_lines = {k[0] for k in found}
    passes = [(REGEX_RULES, "regex")] + ([(MENTION_RULES, "mention")] if include_mentions else [])
    for rules, detector in passes:
        # whole-file prefilter: only run per-line matching for rules that hit somewhere in the file
        active = [r for r in rules
                  if (not r.languages or language in r.languages)
                  and (not r.requires or any(t in text for t in r.requires)) and r.pattern.search(text)]
        if not active:
            continue
        if comments is None:
            comments = CommentMap(text, language)
        for idx, line in enumerate(lines, start=1):
            if len(line) > 2000:  # minified / data blobs
                continue
            for rule in active:
                if (idx, rule.algorithm) in found or (rule.algorithm == "ECDH" and idx in pq_lines):
                    continue
                # a stronger detector already claimed this line (AST/regex beat mentions)
                if idx in hit_lines and (detector == "mention" or (
                        language == "python" and rule.algorithm not in {"JWT-RS256", "JWT-ES256"})):
                    continue
                if rule.unless and rule.unless.search(line):
                    continue
                # Prefer a match in code over one in a comment on the same line, and one the syntax tree
                # sees as a use over one in a message, a comparison or a type.
                matches = [m for m in rule.pattern.finditer(line)
                           if not rule.check or rule.check(line, m, language)]
                if not matches:
                    continue

                def quiet(m: re.Match[str], rule=rule, idx=idx, line=line) -> str | None:
                    return ast_analysis.quiet_reason(idx, m.start(), line, rule.algorithm) if ast_analysis else None

                m = next((m for m in matches if not comments.in_comment(idx, m.start()) and not quiet(m)),
                         next((m for m in matches if not comments.in_comment(idx, m.start())), matches[0]))
                hit_detector, confidence = detector, rule.confidence
                if detector == "regex" and (quiet(m) or (language in _CONST_TABLE_LANGS and _self_named_constant(line))):
                    hit_detector, confidence = "mention", 0.3
                c = _make_candidate(rel_path, language, lines, idx, idx, rule.algorithm, rule.rule_id,
                                    hit_detector, confidence, m.group(0), comments.in_comment(idx, m.start()),
                                    layout=test_layout)
                if c:
                    found[(idx, rule.algorithm)] = c
        hit_lines = {k[0] for k in found}
    ordered = sorted(found.values(), key=lambda c: (c.line_start, c.algorithm))
    api_doc = is_api_description(text, language)
    seen: Counter[tuple[str, str]] = Counter()
    for c in ordered:
        if api_doc:
            c.likely_noise = True
        line_text = lines[c.line_start - 1] if 0 < c.line_start <= len(lines) else ""
        key = (c.algorithm, " ".join(line_text.split()))
        c.fingerprint = compute_fingerprint(rel_path, c.algorithm, line_text, seen[key])
        seen[key] += 1
        _set_data_impact(c, text)
        _set_tier2(c, text)
    return ordered


def _set_tier2(c: Candidate, text: str, repo_root: Path | None = None, policy: object | None = None,
               protocols: object | None = None) -> None:
    """Classify a Tier-2 finding (2a / 2b / 2c) and, for 2a, check its preconditions."""
    if c.likely_noise or c.fix_tier != "tier_2_review":
        return
    from quantumpatch_engine.tier2 import assess_tier2  # tier2 imports policy, which imports the schemas

    a = assess_tier2(text, algorithm=c.algorithm, language=c.language, line_start=c.line_start, line_end=c.line_end,
                     file_path=c.file_path, detector=c.detector, data_impact=c.data_impact, repo_root=repo_root,
                     policy=policy, protocols=protocols)  # type: ignore[arg-type]
    c.tier2_class, c.tier2_reason = a.tier2_class, a.reason
    c.tier2_preconditions = [p.to_dict() for p in a.preconditions]


def _set_data_impact(c: Candidate, text: str, repo_root: Path | None = None, memo: dict | None = None) -> None:
    """Classify a Tier-1 finding's data impact; one that would break stored or external data becomes Tier-2c."""
    if c.likely_noise or c.fix_tier != "tier_1_auto":
        return
    impact = stateful._classify(text, algorithm=c.algorithm, line_start=c.line_start, line_end=c.line_end,
                                file_path=c.file_path, repo_root=repo_root, memo=memo)
    c.data_impact, c.data_impact_reason, c.data_impact_plan = impact.kind, impact.reason, impact.plan
    if impact.blocks_auto_fix:
        c.fix_tier = "tier_2_review"


def iter_source_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            p = Path(dirpath) / fn
            if fn.endswith(SKIP_SUFFIXES) or p.is_symlink():
                continue
            lang = detect_language(p)
            if lang is None:
                continue
            try:
                if p.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            yield p, lang


def _read_text(p: Path) -> str | None:
    try:
        data = p.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")


def scan_repo_detailed(root: str | Path, max_candidates: int = 15, per_algorithm_cap: int = 4) -> ScanResult:
    """Walk the repo, scan every supported file, rank, and keep the top-N diverse candidates.

    Hits that aren't likely noise always rank above those that are, so the top-N only includes
    likely noise when there aren't enough other hits.
    """
    t0 = time.perf_counter()
    root = Path(root).resolve()
    all_cands: list[Candidate] = []
    langs: Counter[str] = Counter()
    files = 0
    layout = detect_test_layout(root)
    memo: dict = {}
    try:  # the repository's own quantumpatch.yaml decides whether Tier-2 pull requests are allowed
        from quantumpatch_engine.policy import load_policy

        policy = load_policy(root)
    except (OSError, ValueError):
        policy = None
    try:  # who signs and who verifies, across the repository (Tier 2b vs 2c)
        protocols = analyze_protocols(root, layout.contains)
    except (OSError, ValueError, RecursionError):
        protocols = None
    for p, lang in iter_source_files(root):
        text = _read_text(p)
        if text is None:
            continue
        files += 1
        langs[lang] += 1
        found = scan_text(p.relative_to(root).as_posix(), text, lang, test_layout=layout)
        # A helper's impact depends on its callers: look across the repository when the file alone can't tell.
        for c in found:
            if c.fix_tier == "tier_1_auto" and not c.likely_noise and not c.data_impact:
                _set_data_impact(c, text, root, memo)
            if c.fix_tier == "tier_2_review" and not c.likely_noise:
                _set_tier2(c, text, root, policy, protocols)   # go.mod, the policy and other files decide
        all_cands.extend(found)

    # Finding ids are unique per workspace: salt with root path so rescanning never collides.
    salt = root.as_posix()
    all_cands = [
        c.model_copy(update={"id": hashlib.sha256(f"{salt}:{c.id}".encode()).hexdigest()[:12]})
        for c in all_cands
    ]

    ranked = sorted(all_cands, key=lambda c: (c.likely_noise, -c.rank_score, c.file_path, c.line_start))
    top: list[Candidate] = []
    per_algo: defaultdict[str, int] = defaultdict(int)
    for c in ranked:
        if per_algo[c.algorithm] >= per_algorithm_cap:
            continue
        top.append(c)
        per_algo[c.algorithm] += 1
        if len(top) >= max_candidates:
            break
    if len(top) < max_candidates:  # backfill if diversity cap was too strict
        chosen = {c.id for c in top}
        top.extend([c for c in ranked if c.id not in chosen][: max_candidates - len(top)])

    return ScanResult(
        candidates=top,
        all_candidates=ranked,
        total_candidates=len(all_cands),
        files_scanned=files,
        test_paths=layout.reasons(),
        languages=dict(langs),
        algorithms=dict(Counter(c.algorithm for c in all_cands)),
        duration_ms=int((time.perf_counter() - t0) * 1000),
    )


def _context_hint(c: Candidate) -> str:
    hints = [f"{c.detector} detector, confidence {c.confidence}", f"category {c.category}",
             f"quantum threat: {c.quantum_threat}"]
    if c.in_comment:
        hints.append("match is inside a comment")
    if c.in_test_file:
        hints.append("file looks like a test/example/demo")
    if c.detector == "mention":
        hints.append("keyword mention only - likely false positive unless used in code")
    return "; ".join(hints)


def scan_repo(repo_local_path: str | Path, max_candidates: int | None = 15) -> list[dict]:
    """Return list of candidate dicts (Candidate keys + context_hint + total_candidates), top-N ranked.

    `max_candidates=None` returns every hit, ranked (likely noise last).
    """
    result = scan_repo_detailed(repo_local_path, 15 if max_candidates is None else max_candidates)
    out = []
    for c in (result.all_candidates if max_candidates is None else result.candidates):
        d = c.model_dump()
        d["context_hint"] = _context_hint(c)
        d["total_candidates"] = result.total_candidates
        out.append(d)
    return out
