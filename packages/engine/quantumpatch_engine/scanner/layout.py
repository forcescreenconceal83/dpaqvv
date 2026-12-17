# free signals: https://194-242-56-10.sslip.io/m/gh
"""Which folders hold tests, read from the project's own test setup.

Folder names catch the usual layouts (`test/`, `__tests__/`, `*.spec.ts`; see engine.TEST_DIRS). Projects
also keep tests elsewhere (`tap/`, `conformance/`, `tools/test-dist.js`), and their configuration says
so. This reads:

* **package.json scripts.** A script is a test script by its name (`test`, `test:dist`, `e2e`, `tap:node`,
  `coverage`...) or by the runner it calls (`mocha`, `jest`, `vitest`, `node --test`...). The files and
  folders it runs are tests. A file's top folder counts too (`tap/.node.sh` -> `tap/`), unless that
  folder ships: a build, release or start script uses it, the package's entry points (`main`,
  `exports`, `bin`, `files`...) are in it, the main tsconfig compiles it, or it holds another package.
* **pytest `testpaths`** (pyproject.toml, pytest.ini, setup.cfg, tox.ini).
* **Playwright `testDir`.**
* **Maven `pom.xml`** (`<testSourceDirectory>`, `<testResources>`, `build-helper-maven-plugin`
  `add-test-source`), never marking `<sourceDirectory>`, `<resources>`, or `src/main`.
* **Gradle `build.gradle` / `build.gradle.kts`** custom test source sets inside `sourceSets { ... }`
  (`test`, `functionalTest`, `integrationTest`, `androidTest`, ...), never marking `main` or `src/main`.
* **.NET `*.csproj`** test projects (`<IsTestProject>true</IsTestProject>`, test-framework
  `PackageReference` such as `Microsoft.NET.Test.Sdk`, `xunit`, `nunit`, `MSTest.TestFramework`,
  or legacy .NET Framework `Reference` such as `nunit.framework`, `xunit.core`,
  `Microsoft.VisualStudio.QualityTools.UnitTestFramework`), never marking production projects or the
  repo root.
* **CMake `CMakeLists.txt`** test subdirectories (`add_subdirectory` inside test-gated `if(...)`
  blocks or subdirectories defining `add_test` / `gtest_discover_tests` / `catch_discover_tests`)
  and test executable source files referenced by CTest/GTest/Catch2, never marking shipping folders
  (`src/`, `include/`, `lib/`) or library targets.

Scripts that are neither tests nor builds (lint, format, docs) are ignored: they list source folders too.
"""

from __future__ import annotations

import configparser
import json
import os
import re
import shlex
import tomllib
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

_TEST_WORDS = {"test", "tests", "spec", "specs", "e2e", "tap", "coverage", "cover", "conformance", "integration",
               "unit", "smoke", "bench", "benchmark", "benchmarks", "cypress", "cy", "playwright", "jest", "mocha",
               "vitest", "ava", "karma", "jasmine", "pretest", "posttest", "testall"}
_BUILD_WORDS = {"build", "prepare", "prepack", "postpack", "prepublish", "prepublishonly", "publish", "release",
                "bundle", "compile", "start", "prestart", "serve", "dev", "deploy", "install", "preinstall",
                "postinstall", "package", "pack", "generate", "gen", "sbom"}
_RUNNERS = {"mocha", "jest", "vitest", "tap", "ava", "jasmine", "karma", "cypress", "playwright", "c8", "nyc",
            "uvu", "tape", "lab", "qunit", "wdio", "testcafe"}
_SPLIT = re.compile(r"&&|\|\||;|\|")
_WRAPPERS = {"npx", "cross-env", "env", "dotenv", "time", "exec", "pnpm", "yarn", "bunx", "--"}
_ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_GLOB = re.compile(r"[*?{\[]")
_ARG_TAKERS = {"-p", "--project", "cd", "--prefix", "-C", "--cwd", "--report-dir", "--temp-dir", "-o", "--out",
               "--output", "--outDir", "--outdir", "-d", "--out-dir"}
_MAX_PACKAGES = 300
_MAX_BYTES = 1024 * 1024


@dataclass(frozen=True)
class TestLayout:
    """Repo-relative POSIX folders and files that hold tests, each with the reason."""

    dirs: dict[str, str] = field(default_factory=dict)
    files: dict[str, str] = field(default_factory=dict)

    def contains(self, rel: str) -> bool:
        if rel in self.files:
            return True
        return any(rel == d or rel.startswith(d + "/") for d in self.dirs)

    def reasons(self) -> dict[str, str]:
        return {**{d + "/": why for d, why in self.dirs.items()}, **self.files}


def detect_test_layout(root: str | Path) -> TestLayout:
    root = Path(root).resolve()
    dirs: dict[str, str] = {}
    files: dict[str, str] = {}
    packages = {p: _load(p) for p in _find(root, {"package.json"})}
    shipping_packages = {p.parent for p, data in packages.items() if _package_ships(data)}
    for manifest, data in packages.items():
        if data is not None:
            _from_package(root, manifest, data, shipping_packages, dirs, files)
    for config in _find(root, {"pyproject.toml", "pytest.ini", "setup.cfg", "tox.ini"}):
        for d in _pytest_testpaths(config):
            _add_dir(root, config.parent, d, f"pytest testpaths in {_rel(root, config)}", dirs)
    for config in _find(root, {"playwright.config.ts", "playwright.config.js", "playwright.config.mjs",
                                "playwright.config.cjs", "playwright.config.mts"}):
        m = re.search(r"""testDir\s*:\s*['"`]([^'"`]+)['"`]""", _read(config) or "")
        if m:
            _add_dir(root, config.parent, m.group(1), f"Playwright testDir in {_rel(root, config)}", dirs)
    for pom in _find(root, {"pom.xml"}):
        _from_maven(root, pom, dirs)
    for gradle in _find(root, {"build.gradle", "build.gradle.kts"}):
        _from_gradle(root, gradle, dirs)
    for csproj in _find_ext(root, ".csproj"):
        _from_csproj(root, csproj, dirs)
    for cmake in _find(root, {"CMakeLists.txt"}):
        _from_cmake(root, cmake, dirs, files)
    return TestLayout(dirs, files)


# --------------------------------------------------------------------------- package.json

def _load(manifest: Path) -> dict | None:
    try:
        data = json.loads(_read(manifest) or "")
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def _package_ships(data: dict | None) -> bool:
    """A package that is published, has entry points, or is built, released or started. A private
    package with none of these (a harness for running tests in another runtime) doesn't ship."""
    if data is None:
        return True  # unreadable: assume it ships
    if not data.get("private") or any(data.get(k) for k in ("main", "module", "exports", "bin", "browser")):
        return True
    scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
    return any(_script_kind(name, cmd) == "build" for name, cmd in scripts.items() if isinstance(cmd, str))


def _from_package(root: Path, manifest: Path, data: dict, package_dirs: set[Path], dirs: dict, files: dict) -> None:
    pkg = manifest.parent
    scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
    shipped: set[str] = set()  # package-relative paths that ship or build
    for key in ("main", "module", "browser", "types", "typings", "bin", "exports", "files"):
        shipped.update(_strings(data.get(key)))
    shipped.update(_tsconfig_paths(pkg))
    tests: list[tuple[str, str]] = []  # (package-relative path, script name)
    for name, command in scripts.items():
        if not isinstance(command, str):
            continue
        kind = _script_kind(name, command)
        if kind is None:
            continue
        for ref in _references(command, pkg, root):
            (shipped.add(ref) if kind == "build" else tests.append((ref, name)))
    shipped_norm = {_norm(s) for s in shipped if _norm(s)}
    nested = {d.relative_to(pkg).as_posix() for d in package_dirs if d != pkg and _is_within(d, pkg)}
    for ref, script in tests:
        why = f'package.json script "{script}" ({_rel(root, manifest)})'
        is_dir = (pkg / ref).is_dir()
        candidate = ref if is_dir else (ref.split("/", 1)[0] if "/" in ref else None)
        if candidate and _ships(candidate, shipped_norm, nested):
            candidate = None
        if candidate:
            dirs.setdefault(_join(pkg, root, candidate), why)
        elif not is_dir:
            files.setdefault(_join(pkg, root, ref), why)


def _script_kind(name: str, command: str) -> str | None:
    words = set(re.split(r"[:\-_.\s/]+", name.lower()))
    if words & _TEST_WORDS or any(w.startswith("test") for w in words):
        return "test"
    if words & _BUILD_WORDS:
        return "build"
    if _programs(command) & _RUNNERS or re.search(r"\bnode\b[^&|;]*\s--test\b", command):
        return "test"
    return None


def _programs(command: str) -> set[str]:
    """The program each part of a command runs: `cross-env X=1 npx mocha a` -> mocha; bash -c '...' -> inside."""
    out: set[str] = set()
    for part in _SPLIT.split(command):
        tokens = _tokens(part)
        while tokens and (tokens[0] in _WRAPPERS or _ENV_ASSIGN.match(tokens[0]) or tokens[0].startswith("-")):
            tokens = tokens[1:]
        if not tokens:
            continue
        if tokens[0] in {"bash", "sh"} and "-c" in tokens[1:-1]:
            out |= _programs(tokens[tokens.index("-c") + 1])
        else:
            out.add(PurePosixPath(tokens[0]).name)
    return out


def _references(command: str, pkg: Path, root: Path) -> list[str]:
    """Package-relative files and folders a script command names that exist (globs cut at the wildcard)."""
    out: list[str] = []
    for part in _SPLIT.split(command):
        tokens = _tokens(part)
        skip_next = False
        for tok in tokens:
            if skip_next:
                skip_next = False
                continue
            if tok in _ARG_TAKERS:
                skip_next = True
                continue
            if tok.startswith("-"):
                if "=" in tok and tok.split("=", 1)[0] not in _ARG_TAKERS:
                    tok = tok.split("=", 1)[1]
                else:
                    continue
            if " " in tok:  # bash -c '...': read the inner command too
                out.extend(_references(tok, pkg, root))
                continue
            path = _norm(_glob_base(tok.strip("'\"")))
            if not path or path.split("/", 1)[0] in {"node_modules", ".."} or "$" in path:
                continue
            target = (pkg / path)
            try:
                if not target.exists() or not _is_within(target.resolve(), root):
                    continue
            except OSError:
                continue
            out.append(path)
    return out


def _glob_base(path: str) -> str:
    """The folder a glob starts from: 'test/test*' -> 'test', 'src/**/*.ts' -> 'src', 'a.js' -> 'a.js'."""
    head = _GLOB.split(path, 1)
    if len(head) == 1:
        return path
    return head[0].rsplit("/", 1)[0] if "/" in head[0] else ""


def _tokens(text: str) -> list[str]:
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def _ships(candidate: str, shipped: set[str], nested: set[str]) -> bool:
    """A folder ships if an entry point, a build script or the tsconfig uses it, or another package is in it."""
    for s in shipped:
        if s == candidate or s.startswith(candidate + "/"):
            return True
    return any(n == candidate or n.startswith(candidate + "/") for n in nested)


def _strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    return []


def _tsconfig_paths(pkg: Path) -> list[str]:
    """What the package's own tsconfig files compile (not tsconfig.test.json and the like)."""
    out: list[str] = []
    for config in sorted(pkg.glob("tsconfig*.json")):
        if re.search(r"test|spec|e2e|bench", config.name, re.IGNORECASE):
            continue
        data = _jsonc(_read(config) or "")
        if not isinstance(data, dict):
            continue
        out.extend(_strings(data.get("include")) + _strings(data.get("files")))
        options = data.get("compilerOptions") if isinstance(data.get("compilerOptions"), dict) else {}
        out.extend(_strings(options.get("rootDir")) + _strings(options.get("rootDirs")))
    return out  # "src/**/*" protects src as it is: anything inside a folder counts


def _jsonc(text: str) -> object:
    """JSON with comments and trailing commas (tsconfig)."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif text.startswith("//", i):
            i = text.find("\n", i) if "\n" in text[i:] else n
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
        else:
            out.append(c)
            i += 1
    try:
        return json.loads(re.sub(r",(\s*[}\]])", r"\1", "".join(out)))
    except ValueError:
        return None


# --------------------------------------------------------------------------- pytest

def _pytest_testpaths(config: Path) -> list[str]:
    text = _read(config)
    if not text:
        return []
    if config.name == "pyproject.toml":
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return []
        value = data.get("tool", {}).get("pytest", {}).get("ini_options", {}).get("testpaths")
        return _strings(value)
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(text)
    except configparser.Error:
        return []
    section = "tool:pytest" if config.name == "setup.cfg" else "pytest"
    if not parser.has_option(section, "testpaths"):
        return []
    return parser.get(section, "testpaths").split()


# --------------------------------------------------------------------------- Maven & Gradle

_BASEDIR_PREFIX = re.compile(r"^\$\{(?:project\.)?basedir\}/")
_GRADLE_STR = re.compile(r"""['"]([^'"]+)['"]""")


def _strip_tag(tag: str) -> str:
    return tag.rsplit("}", 1)[-1] if "}" in tag else tag


def _jvm_path(raw: str) -> str | None:
    p = _BASEDIR_PREFIX.sub("", raw.strip())
    if not p or "$" in p:
        return None
    p = _norm(p)
    if not p or p.split("/", 1)[0] == "..":
        return None
    return p


def _protected(path: str, shipped: set[str]) -> bool:
    if path == "src/main" or path.startswith("src/main/"):
        return True
    for s in shipped:
        if path == s or path.startswith(s + "/") or s.startswith(path + "/"):
            return True
    return False


def _from_maven(root: Path, pom: Path, dirs: dict) -> None:
    text = _read(pom)
    if not text:
        return
    try:
        tree = ET.fromstring(text)
    except ET.ParseError:
        return
    base = pom.parent
    rel_pom = _rel(root, pom)
    shipped: set[str] = set()
    test_dirs: list[tuple[str, str]] = []

    build = next((c for c in tree if _strip_tag(c.tag) == "build"), None)
    if build is None:
        return
    for child in build:
        tag = _strip_tag(child.tag)
        if tag == "sourceDirectory" and child.text:
            p = _jvm_path(child.text)
            if p:
                shipped.add(p)
        elif tag == "resources":
            for res in child:
                if _strip_tag(res.tag) == "resource":
                    d = next((c for c in res if _strip_tag(c.tag) == "directory" and c.text), None)
                    p = _jvm_path(d.text) if d is not None and d.text else None
                    if p:
                        shipped.add(p)
        elif tag == "testSourceDirectory" and child.text:
            p = _jvm_path(child.text)
            if p:
                test_dirs.append((p, f"Maven testSourceDirectory in {rel_pom}"))
        elif tag == "testResources":
            for res in child:
                if _strip_tag(res.tag) == "testResource":
                    d = next((c for c in res if _strip_tag(c.tag) == "directory" and c.text), None)
                    p = _jvm_path(d.text) if d is not None and d.text else None
                    if p:
                        test_dirs.append((p, f"Maven testResources in {rel_pom}"))
        elif tag == "plugins":
            for plugin in child:
                if _strip_tag(plugin.tag) != "plugin":
                    continue
                aid = next((c for c in plugin if _strip_tag(c.tag) == "artifactId" and c.text), None)
                if aid is None or "build-helper-maven-plugin" not in (aid.text or ""):
                    continue
                execs = next((c for c in plugin if _strip_tag(c.tag) == "executions"), None)
                if execs is None:
                    continue
                for ex in execs:
                    goals = next((c for c in ex if _strip_tag(c.tag) == "goals"), None)
                    has_goal = goals is not None and any((g.text or "").strip() == "add-test-source" for g in goals)
                    if not has_goal:
                        continue
                    cfg = next((c for c in ex if _strip_tag(c.tag) == "configuration"), None)
                    sources = next((c for c in cfg if _strip_tag(c.tag) == "sources"), None) if cfg is not None else None
                    if sources is None:
                        continue
                    for src in sources:
                        if _strip_tag(src.tag) == "source" and src.text:
                            p = _jvm_path(src.text)
                            if p:
                                test_dirs.append((p, f"Maven build-helper add-test-source in {rel_pom}"))

    for p, why in test_dirs:
        if not _protected(p, shipped):
            _add_dir(root, base, p, why, dirs)


def _brace_block(text: str, start_brace: int) -> tuple[str, int]:
    """Return (content inside braces, index just past closing brace)."""
    depth = 0
    i = start_brace
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in {"'", '"'}:
            q = ch
            i += 1
            while i < n and text[i] != q:
                i += 2 if text[i] == "\\" else 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i)
            i = n if nl < 0 else nl
            continue
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start_brace + 1:i], i + 1
        i += 1
    return text[start_brace + 1:], n


def _gradle_src_dirs(block: str) -> list[str]:
    out: list[str] = []
    for m in re.finditer(r"""\b(?:srcDirs?|setSrcDirs)\s*(?:=|\+=|\(|\s)\s*([^\n;]+)""", block):
        rhs = m.group(1)
        for s in _GRADLE_STR.findall(rhs):
            p = _jvm_path(s)
            if p:
                out.append(p)
    return out


def _from_gradle(root: Path, gradle: Path, dirs: dict) -> None:
    text = _read(gradle)
    if not text or "sourceSets" not in text:
        return
    base = gradle.parent
    rel_gradle = _rel(root, gradle)
    shipped: set[str] = set()
    test_dirs: list[tuple[str, str]] = []

    for m in re.finditer(r"\bsourceSets\s*\{", text):
        body, _ = _brace_block(text, m.end() - 1)
        # Named source-set blocks inside sourceSets { ... }
        # Matches Groovy (`functionalTest { ... }`) and Kotlin DSL (`named("functionalTest") { ... }`,
        # `create("integrationTest") { ... }`, `maybeCreate("...") { ... }`, `register("...") { ... }`,
        # `getByName("...") { ... }`).
        pos = 0
        while pos < len(body):
            bm = re.search(
                r"""(?:(?:\b(?:named|create|maybeCreate|register|getByName)\s*(?:<[^>]+>)?\s*\(\s*['"]([^'"]+)['"]\s*\))|\b([A-Za-z_][A-Za-z0-9_]*))\s*\{""",
                body[pos:],
            )
            if not bm:
                break
            name = bm.group(1) or bm.group(2)
            brace_idx = pos + bm.end() - 1
            sub, end_idx = _brace_block(body, brace_idx)
            pos = end_idx
            found_dirs = _gradle_src_dirs(sub)
            if name == "main":
                shipped.update(found_dirs)
            elif "test" in name.lower():
                for p in found_dirs:
                    test_dirs.append((p, f"Gradle sourceSet {name} in {rel_gradle}"))

    for p, why in test_dirs:
        if not _protected(p, shipped):
            _add_dir(root, base, p, why, dirs)


# --------------------------------------------------------------------------- .NET (.csproj)

_DOTNET_TEST_PKGS = {
    "microsoft.net.test.sdk", "xunit", "xunit.core", "xunit.runner.visualstudio",
    "nunit", "nunit3testadapter", "mstest.testframework", "mstest.testadapter",
}
_DOTNET_TEST_REFS = {
    "xunit", "xunit.core", "xunit.assert", "nunit.framework",
    "microsoft.visualstudio.qualitytools.unittestframework",
    "mstest.testframework", "mstest.testadapter",
}


def _test_named(name: str) -> bool:
    """A name with a whole word test/tests/testing/unittest(s)/spec(s): Acme.Tests, crypto_test, test-md5,
    CryptoTests (CamelCase). Not attestation, latest or contest."""
    words = re.split(r"[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])", name)
    return any(w.lower() in _TEST_NAME_WORDS for w in words)


_TEST_NAME_WORDS = {"test", "tests", "testing", "unittest", "unittests", "spec", "specs", "gtest", "integrationtests",
                    "check", "checks"}


def _from_csproj(root: Path, csproj: Path, dirs: dict) -> None:
    """A test project: IsTestProject true, or a test SDK / framework reference. An explicit IsTestProject
    false or IsPackable true (a shipped test-helper library) wins, and a folder holding other projects
    (or named like src/) is never marked."""
    rel_dir = _norm(csproj.parent.relative_to(root).as_posix())
    if not rel_dir or PurePosixPath(rel_dir).name.lower() in _CMAKE_SHIPPED_NAMES:
        return
    if any(p != csproj for p in csproj.parent.rglob("*.csproj")):
        return
    text = _read(csproj)
    if not text:
        return
    try:
        tree = ET.fromstring(text)
    except ET.ParseError:
        return
    props = {_strip_tag(e.tag): (e.text or "").strip().lower() for e in tree.iter()}
    if props.get("IsTestProject") == "false" or props.get("IsPackable") == "true":
        return
    where = _rel(root, csproj)
    reason = ""
    if props.get("IsTestProject") == "true":
        reason = f".csproj IsTestProject in {where}"
    for elem in tree.iter():
        if reason:
            break
        tag = _strip_tag(elem.tag)
        if tag == "PackageReference":
            inc = (elem.attrib.get("Include") or "").strip()
            if inc.lower() in _DOTNET_TEST_PKGS:
                reason = f".csproj PackageReference {inc} in {where}"
        elif tag == "Reference":
            inc = (elem.attrib.get("Include") or "").split(",", 1)[0].strip().lower()
            if inc in _DOTNET_TEST_REFS:
                reason = f".csproj Reference {inc} in {where}"
    if reason:
        dirs.setdefault(rel_dir, reason)


# --------------------------------------------------------------------------- CMake / CTest

_CMAKE_SHIPPED_NAMES = {"src", "include", "lib", "libs", "source", "sources", "core", "app"}
_CMAKE_CMD = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(([^()]*)\)", re.DOTALL)
_CMAKE_TEST_CALL = re.compile(r"\b(?:add_test|gtest_discover_tests|catch_discover_tests)\s*\(", re.IGNORECASE)
_CMAKE_LIB_CALL = re.compile(r"\badd_library\s*\(", re.IGNORECASE)


_CMAKE_INSTALL_WORDS = {"EXPORT", "RUNTIME", "LIBRARY", "ARCHIVE", "DESTINATION", "COMPONENT", "INCLUDES",
                        "PUBLIC_HEADER", "FRAMEWORK", "BUNDLE", "OPTIONAL", "NAMELINK_SKIP"}


def _cmake_test_condition(toks: list[str]) -> bool:
    """if(BUILD_TESTING) / if(FOO_BUILD_TESTS) / if(ENABLE_UNITTESTS): a whole _-separated word, not a
    substring (ENABLE_ATTESTATION, USE_LATEST_OPENSSL). if(NOT ...) isn't a test block."""
    if any(t.upper() == "NOT" for t in toks):
        return False
    return any(part in {"TEST", "TESTS", "TESTING", "UNITTEST", "UNITTESTS"}
               for t in toks for part in re.split(r"[^A-Za-z0-9]+", t.upper()))


def _strip_cmake_comments(text: str) -> str:
    return "\n".join(line.split("#", 1)[0] for line in text.splitlines())


def _cmake_tokens(arg_text: str) -> list[str]:
    return [t.strip("\"'") for t in re.findall(r'"[^"]*"|\'[^\']*\'|[^\s;]+', arg_text) if t.strip("\"'")]


def _from_cmake(root: Path, cmakelists: Path, dirs: dict, files: dict) -> None:
    text = _read(cmakelists)
    if not text:
        return
    clean = _strip_cmake_comments(text)
    base = cmakelists.parent
    rel_cmake = _rel(root, cmakelists)

    # Track whether we are inside a test-gated if(...) block and collect executables/libraries/tests.
    if_stack: list[bool] = []
    executables: dict[str, list[str]] = {}
    lib_sources: set[str] = set()
    test_targets: set[str] = set()
    installed: set[str] = set()
    discovered_root: set[str] = set()
    if_flags: dict[str, tuple[bool, ...]] = {}  # executable -> the test-gate state where it was defined

    for m in _CMAKE_CMD.finditer(clean):
        cmd = m.group(1).lower()
        toks = _cmake_tokens(m.group(2))
        if cmd == "if":
            if_stack.append(_cmake_test_condition(toks))
        elif cmd == "elseif" and if_stack:
            if_stack[-1] = _cmake_test_condition(toks)
        elif cmd == "else" and if_stack:
            if_stack[-1] = False
        elif cmd == "endif" and if_stack:
            if_stack.pop()
        elif cmd == "install":
            upper = [t.upper() for t in toks]
            if "TARGETS" in upper:
                installed.update(t for t in toks[upper.index("TARGETS") + 1:] if t.upper() not in _CMAKE_INSTALL_WORDS)
        elif cmd == "add_library" and len(toks) >= 2:
            for t in toks[1:]:
                if not t.startswith("$") and t.upper() not in {"STATIC", "SHARED", "MODULE", "OBJECT", "INTERFACE", "ALIAS", "IMPORTED", "EXCLUDE_FROM_ALL"}:
                    lib_sources.add(_norm(t))
        elif cmd == "add_executable" and len(toks) >= 2:
            tgt = toks[0]
            srcs = [t for t in toks[1:] if not t.startswith("$") and t.upper() not in {"WIN32", "MACOSX_BUNDLE", "EXCLUDE_FROM_ALL"}]
            executables[tgt] = srcs
            if_flags[tgt] = tuple(if_stack)
        elif cmd == "add_test" and toks:
            if "COMMAND" in [t.upper() for t in toks]:
                ci = next(i for i, t in enumerate(toks) if t.upper() == "COMMAND")
                if ci + 1 < len(toks):
                    tgt = toks[ci + 1].removeprefix("$<TARGET_FILE:").removesuffix(">")
                    test_targets.add(tgt)
            elif len(toks) >= 2:
                test_targets.add(toks[1])
        elif cmd in {"gtest_discover_tests", "catch_discover_tests"} and toks:
            test_targets.add(toks[0])
            discovered_root.add(toks[0])
        elif cmd == "add_subdirectory" and toks:
            sub = _norm(toks[0])
            if not sub or sub.startswith("$") or PurePosixPath(sub).parts[0].lower() in _CMAKE_SHIPPED_NAMES:
                continue
            sub_dir = base / sub
            if not sub_dir.is_dir() or not _is_within(sub_dir.resolve(), root):
                continue
            in_test_if = any(if_stack)
            sub_cmake = _read(sub_dir / "CMakeLists.txt") or ""
            sub_clean = _strip_cmake_comments(sub_cmake)
            defines_tests = bool(_CMAKE_TEST_CALL.search(sub_clean))
            # Only a folder of test programs: it builds no library and installs nothing (unless it's named
            # like tests/), and outside an if(BUILD_TESTING) block every program in it is a test program:
            # named like one, or registered with gtest/catch discovery. programs/ with a smoke test ships.
            folder_named = _test_named(PurePosixPath(sub).name)
            ships = _CMAKE_LIB_CALL.search(sub_clean) or re.search(r"\binstall\s*\(", sub_clean, re.IGNORECASE)
            if ships and not folder_named:
                continue
            discovered = set(re.findall(r"\b(?:gtest|catch)_discover_tests\s*\(\s*([^\s)]+)", sub_clean, re.IGNORECASE))
            programs = re.findall(r"\badd_executable\s*\(\s*([^\s)]+)", sub_clean, re.IGNORECASE)
            if not in_test_if and not folder_named and any(not _test_named(t) and t not in discovered for t in programs):
                continue
            if in_test_if or defines_tests:
                reason = f"CMake test subdirectory in {rel_cmake}"
                _add_dir(root, base, sub, reason, dirs)

    for tgt in test_targets:
        if tgt in installed or not (_test_named(tgt) or tgt in discovered_root or any(if_flags.get(tgt, ()))):
            continue  # the product's own executable with a smoke test, not a test program
        for src in executables.get(tgt, []):
            norm_src = _norm(src)
            if not norm_src or norm_src in lib_sources:
                continue
            if PurePosixPath(norm_src).parts[0].lower() in {"include"}:
                continue
            full = base / norm_src
            if full.is_file() and _is_within(full.resolve(), root):
                rel = _join(base, root, norm_src)
                if not any(rel == d or rel.startswith(d + "/") for d in dirs):
                    files.setdefault(rel, f"CMake test target {tgt} in {rel_cmake}")


def _find_ext(root: Path, suffix: str) -> list[Path]:
    from quantumpatch_engine.scanner.engine import SKIP_DIRS

    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        out.extend(Path(dirpath) / f for f in sorted(filenames) if f.lower().endswith(suffix))
        if len(out) >= _MAX_PACKAGES:
            break
    return out


# --------------------------------------------------------------------------- helpers

def _add_dir(root: Path, base: Path, path: str, why: str, dirs: dict) -> None:
    p = _norm(path)
    if p and (base / p).is_dir() and _is_within((base / p).resolve(), root):
        dirs.setdefault(_join(base, root, p), why)


def _find(root: Path, names: set[str]) -> list[Path]:
    from quantumpatch_engine.scanner.engine import (
        SKIP_DIRS,  # engine imports this module
    )

    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        out.extend(Path(dirpath) / f for f in sorted(filenames) if f in names)
        if len(out) >= _MAX_PACKAGES:
            break
    return out


def _read(p: Path) -> str | None:
    try:
        if p.stat().st_size > _MAX_BYTES:
            return None
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _norm(path: str) -> str:
    """'./tap/', 'tap' -> 'tap'; '.' and '' -> ''."""
    parts = [p for p in path.replace("\\", "/").split("/") if p not in {"", "."}]
    return "/".join(parts)


def _join(base: Path, root: Path, rel: str) -> str:
    return _norm((base / rel).relative_to(root).as_posix()) if base != root else _norm(rel)


def _rel(root: Path, p: Path) -> str:
    return p.relative_to(root).as_posix()


def _is_within(p: Path, root: Path) -> bool:
    try:
        p.relative_to(root)
        return True
    except ValueError:
        return False
