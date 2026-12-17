"""Test folders read from a project's own test setup (scanner/layout.py)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from quantumpatch_engine import scan_repo_detailed, scan_text
from quantumpatch_engine.scanner.engine import is_test_path
from quantumpatch_engine.scanner.layout import detect_test_layout


def repo(tmp_path: Path, files: dict[str, str | dict]) -> Path:
    for rel, content in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(content) if isinstance(content, dict) else content)
    return tmp_path


def layout_of(tmp_path: Path, files: dict[str, str | dict]) -> dict[str, str]:
    return detect_test_layout(repo(tmp_path, files)).reasons()


def test_test_scripts_mark_the_folders_they_run(tmp_path: Path) -> None:
    got = layout_of(tmp_path, {
        "package.json": {"main": "./build/index.js", "scripts": {
            "tap:node": "bash -c './tap/.node.sh'",
            "conformance": "bash -c 'source .flags && node --enable-source-maps conformance/run.ts \"$@\"' --",
            "test:dist": "node tools/test-dist.js",
            "_format": "find src tap conformance tools qa -name '*.ts' | xargs prettier --check",
            "lint": "eslint src qa",
            "test:src": "jest src",
            "test:qa": "mocha qa",
        }},
        "tsconfig.json": '{ // the library\n "compilerOptions": { /* out */ "outDir": "build", "rootDir": "src", }, }',
        "tsconfig.test.json": {"include": ["qa"]},  # a tsconfig for tests says nothing about what ships
        "tap/.node.sh": "", "tap/end2end.ts": "", "conformance/run.ts": "", "tools/test-dist.js": "",
        "src/index.ts": "", "qa/x.ts": "", ".flags": "",
    })
    assert set(got) == {"tap/", "conformance/", "tools/", "qa/", ".flags"}  # not src: rootDir compiles it
    assert got["tap/"] == 'package.json script "tap:node" (package.json)'


@pytest.mark.parametrize(("scripts", "expected"), [
    ({"unit": "mocha checks"}, {"checks/"}),                                    # by the runner it calls
    ({"verify": "cross-env CI=1 npx vitest run qa"}, {"qa/"}),                  # through wrappers
    ({"check": "node --test checks/*.ts"}, {"checks/"}),                         # node's test runner, glob cut
    ({"test": "mocha -- --ui tdd qa/b*"}, {"qa/"}),                              # a glob in a file name
    ({"fmt": "find checks tap -name x"}, set()),                                 # neither: `tap` is an argument
    ({"testci": "node checks/a.ts"}, {"checks/"}),                             # a name starting with test
    ({"ci": "bash -c 'mocha qa'"}, {"qa/"}),                                      # a runner inside bash -c
    ({"e2e": "sh -c 'node checks/a.ts'"}, {"checks/"}),                        # a path inside sh -c
    ({"test": "tsc -p qa && mocha"}, set()),                                     # -p names a tsconfig project
    ({"test": "mocha --config .mocharc.json"}, {".mocharc.json"}),
    ({"test": "nyc --report-dir=./checks mocha"}, set()),                        # an output folder, not tests
    ({"test": "mocha $DIR ../elsewhere node_modules/x missing"}, set()),         # not paths in the repo
])
def test_which_scripts_and_arguments_count(tmp_path: Path, scripts: dict, expected: set) -> None:
    files = {"package.json": {"scripts": scripts}, "checks/a.ts": "", "qa/b.ts": "", ".mocharc.json": "{}",
             "node_modules/x/i.js": ""}
    assert set(layout_of(tmp_path, files)) == expected


def test_folders_that_ship_are_never_marked(tmp_path: Path) -> None:
    got = layout_of(tmp_path, {
        "package.json": {"main": "lib/index.js", "files": ["dist"], "scripts": {
            "test": "jest src && mocha lib/selftest.js scripts/test.js && jest src/checks",
            "test:dist": "node dist/smoke.js",
            "test:web": "cd web && npm test",
            "build": "node scripts/build.js",
        }},
        "tsconfig.json": {"include": ["src/**/*"]},
        "src/a.ts": "", "src/checks/b.ts": "", "lib/index.js": "", "lib/selftest.js": "", "dist/smoke.js": "",
        "scripts/build.js": "", "scripts/test.js": "", "web/package.json": {"name": "web"}, "web/x.js": "",
    })
    # src (tsconfig), lib (main), dist (files), scripts (a build script) and web (cd) all ship: only the
    # test files themselves, and the folder under src that only tests use, are marked.
    assert set(got) == {"src/checks/", "lib/selftest.js", "scripts/test.js", "dist/smoke.js"}


def test_a_folder_holding_another_package_ships_unless_it_is_a_private_harness(tmp_path: Path) -> None:
    got = layout_of(tmp_path, {
        "package.json": {"scripts": {"test": "jest packages/a/x.test.js && ./harness/run.sh && ./apps/run.sh"}},
        "packages/a/package.json": {"name": "a", "main": "index.js"}, "packages/a/x.test.js": "",
        "harness/run.sh": "", "harness/electron/package.json": {"name": "e2e-electron", "private": True,
                                                                 "devDependencies": {"electron": "1"}},
        "apps/run.sh": "", "apps/web/package.json": {"private": True, "scripts": {"build": "vite build"}},
    })
    assert set(got) == {"packages/a/x.test.js", "harness/", "apps/run.sh"}
    got = layout_of(tmp_path, {"lib/run.sh": "", "lib/web/package.json": {"private": True, "main": "i.js"},
                               "package.json": {"scripts": {"test": "./lib/run.sh"}}})
    assert set(got) == {"lib/run.sh"}  # private but with an entry point: it ships


def test_nested_packages_read_their_own_scripts(tmp_path: Path) -> None:
    got = layout_of(tmp_path, {
        "package.json": {"private": True, "workspaces": ["packages/*"]},
        "packages/core/package.json": {"name": "core", "main": "lib/i.js", "scripts": {"test": "tap qa"}},
        "packages/core/qa/x.js": "", "packages/core/lib/i.js": "",
    })
    assert got == {"packages/core/qa/": 'package.json script "test" (packages/core/package.json)'}


@pytest.mark.parametrize(("name", "content"), [
    ("pyproject.toml", '[tool.pytest.ini_options]\ntestpaths = ["checks", "."]\n'),
    ("pytest.ini", "[pytest]\ntestpaths = checks\n"),
    ("setup.cfg", "[tool:pytest]\ntestpaths =\n    checks\n"),
    ("tox.ini", "[pytest]\ntestpaths = checks missing\n"),
])
def test_pytest_testpaths(tmp_path: Path, name: str, content: str) -> None:
    assert set(layout_of(tmp_path, {name: content, "checks/x.py": ""})) == {"checks/"}


def test_playwright_test_dir_and_broken_configs(tmp_path: Path) -> None:
    got = layout_of(tmp_path, {
        "playwright.config.ts": "export default defineConfig({ testDir: './browser-checks' })",
        "browser-checks/a.ts": "",
        "sub/package.json": "{ not json", "pyproject.toml": "not = [toml", "setup.cfg": "[[[",
    })
    assert set(got) == {"browser-checks/"}


def test_tool_convention_folder_names() -> None:
    for path in ("app/src/androidTest/java/X.kt", "lib/src/integrationTest/X.java", "cypress/e2e/login.cy.ts",
                 "lib/src/testFixtures/F.kt"):
        assert is_test_path(path)
    assert not is_test_path("app/src/main/java/X.kt")


def test_the_scan_uses_the_layout(tmp_path: Path) -> None:
    root = repo(tmp_path, {
        "package.json": {"main": "src/index.js", "scripts": {"tap": "tap tap/*.js"}},
        "src/index.js": "const h = crypto.createHash('md5');\n",
        "tap/sig.js": "const h = crypto.createHash('md5');\n",
        "tapestry/weave.js": "const h = crypto.createHash('md5');\n",
    })
    result = scan_repo_detailed(root)
    by_file = {c.file_path: c for c in result.all_candidates}
    assert by_file["tap/sig.js"].in_test_file and by_file["tap/sig.js"].likely_noise
    assert not by_file["src/index.js"].likely_noise
    assert not by_file["tapestry/weave.js"].likely_noise  # tap/ is a folder, not a prefix
    assert result.test_paths == {"tap/": 'package.json script "tap" (package.json)'}
    # without the layout (a single-file scan) the folder name alone doesn't say it's a test
    assert not scan_text("tap/sig.js", "const h = crypto.createHash('md5');\n")[0].in_test_file


def test_the_diff_scan_uses_the_layout(tmp_path: Path) -> None:
    import subprocess

    from quantumpatch_engine import scan_git_diff

    root = repo(tmp_path, {"package.json": {"scripts": {"tap": "tap tap"}}, "tap/a.js": "x\n"})
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run([*git, "add", "-A"], cwd=root, check=True)
    subprocess.run([*git, "commit", "-qm", "init"], cwd=root, check=True)
    (root / "tap" / "a.js").write_text("const h = crypto.createHash('md5');\n")
    result = scan_git_diff(root, "HEAD")
    assert result.all_candidates and all(c.in_test_file for c in result.all_candidates)
    assert "tap/" in result.test_paths


def test_the_codemod_reports_product_callers_before_test_folders(tmp_path: Path) -> None:
    from quantumpatch_engine import codemod_fix

    helper = "const crypto = require('crypto');\nfunction hash(v) { return crypto.createHash('md5').update(v).digest('hex') }\n"
    root = repo(tmp_path, {
        "package.json": {"scripts": {"tap": "tap pwcheck.js"}},
        "pwcheck.js": "hash(password)\n",  # a root file: walked first, but the tap script runs it
        "lib/hash.js": helper,
        "src/login.js": "const ok = hash(req.body.password) === user.pw;\n",
    })
    result = codemod_fix(helper, algorithm="MD5", language="javascript", line_start=2, file_path="lib/hash.js",
                         repo_root=root)
    assert "src/login.js:1" in result.reason


def test_maven_custom_test_source_dirs_and_main_protection(tmp_path: Path) -> None:
    pom = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <build>
    <sourceDirectory>src/app</sourceDirectory>
    <testSourceDirectory>src/it-java</testSourceDirectory>
    <testResources>
      <testResource><directory>src/it-res</directory></testResource>
    </testResources>
    <plugins>
      <plugin>
        <artifactId>build-helper-maven-plugin</artifactId>
        <executions>
          <execution>
            <goals><goal>add-test-source</goal></goals>
            <configuration>
              <sources>
                <source>src/extra-checks</source>
                <source>src/app</source>
                <source>src/main/java</source>
              </sources>
            </configuration>
          </execution>
        </executions>
      </plugin>
    </plugins>
  </build>
</project>
"""
    root = repo(tmp_path, {
        "pom.xml": pom,
        "src/app/Main.java": "",
        "src/main/java/Prod.java": "",
        "src/it-java/Check.java": "",
        "src/it-res/data.txt": "",
        "src/extra-checks/Extra.java": "",
    })
    got = detect_test_layout(root).reasons()
    assert set(got) == {"src/it-java/", "src/it-res/", "src/extra-checks/"}
    assert "Maven testSourceDirectory" in got["src/it-java/"]
    assert "src/app/" not in got and "src/main/java/" not in got


def test_gradle_groovy_and_kotlin_dsl_test_source_sets(tmp_path: Path) -> None:
    groovy = """
sourceSets {
    main {
        java.srcDirs = ['src/prod']
    }
    functionalTest {
        java {
            srcDir 'src/func'
        }
    }
    integrationTest {
        java.srcDirs += ['src/intg', 'src/prod', 'src/main/kotlin']
    }
}
"""
    kts = """
sourceSets {
    create("systemTest") {
        java.srcDirs("src/sys")
    }
    named("main") {
        java.srcDirs("src/core")
    }
}
"""
    root = repo(tmp_path, {
        "svc-a/build.gradle": groovy,
        "svc-a/src/prod/A.java": "",
        "svc-a/src/func/F.java": "",
        "svc-a/src/intg/I.java": "",
        "svc-a/src/main/kotlin/M.kt": "",
        "svc-b/build.gradle.kts": kts,
        "svc-b/src/sys/S.kt": "",
        "svc-b/src/core/C.kt": "",
    })
    got = detect_test_layout(root).reasons()
    assert set(got) == {"svc-a/src/func/", "svc-a/src/intg/", "svc-b/src/sys/"}
    assert "functionalTest" in got["svc-a/src/func/"]
    assert "systemTest" in got["svc-b/src/sys/"]


def test_csproj_test_projects_detected_and_production_protected(tmp_path: Path) -> None:
    root = repo(tmp_path, {
        "MyApp.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><IsTestProject>true</IsTestProject></PropertyGroup></Project>',
        "src/App/App.csproj": '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.1" /></ItemGroup></Project>',
        "src/App/Main.cs": "",
        "checks/Flag/Flag.csproj": '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><IsTestProject>true</IsTestProject></PropertyGroup></Project>',
        "checks/Flag/Check.cs": "",
        "checks/XunitPkg/XunitPkg.csproj": '<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="xunit" Version="2.6.0" /></ItemGroup></Project>',
        "checks/XunitPkg/Run.cs": "",
    })
    got = detect_test_layout(root).reasons()
    assert set(got) == {"checks/Flag/", "checks/XunitPkg/"}
    assert "IsTestProject" in got["checks/Flag/"]
    assert "xunit" in got["checks/XunitPkg/"]


def test_csproj_legacy_net_framework_reference_detected_and_production_protected(tmp_path: Path) -> None:
    root = repo(tmp_path, {
        "src/Lib/Lib.csproj": (
            '<Project ToolsVersion="15.0" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">'
            '<ItemGroup><Reference Include="System.Security" /></ItemGroup></Project>'
        ),
        "src/Lib/Crypto.cs": "",
        "checks/LegacyNunit/LegacyNunit.csproj": (
            '<Project ToolsVersion="15.0" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">'
            '<ItemGroup><Reference Include="nunit.framework, Version=3.13.3.0, Culture=neutral, PublicKeyToken=2638cd05610744eb" /></ItemGroup></Project>'
        ),
        "checks/LegacyNunit/Check.cs": "",
    })
    got = detect_test_layout(root).reasons()
    assert set(got) == {"checks/LegacyNunit/"}
    assert "Reference nunit.framework" in got["checks/LegacyNunit/"]


def test_cmake_test_subdirs_and_targets_detected_and_shipping_protected(tmp_path: Path) -> None:
    root_cmake = """
cmake_minimum_required(VERSION 3.16)
project(demo C)
add_library(demo src/crypto.c)
add_subdirectory(src)
if(BUILD_TESTING)
    add_subdirectory(qa)
endif()
add_subdirectory(unit_suite)
add_executable(inline_check checks/inline_check.c src/crypto.c)
add_test(NAME inline COMMAND inline_check)
"""
    root = repo(tmp_path, {
        "CMakeLists.txt": root_cmake,
        "src/CMakeLists.txt": "add_library(core crypto.c)\n",
        "src/crypto.c": "",
        "qa/CMakeLists.txt": "add_executable(qa_bin qa.c)\n",
        "qa/qa.c": "",
        "unit_suite/CMakeLists.txt": "add_executable(u u.c)\ngtest_discover_tests(u)\n",
        "unit_suite/u.c": "",
        "checks/inline_check.c": "",
    })
    got = detect_test_layout(root).reasons()
    assert set(got) == {"qa/", "unit_suite/", "checks/inline_check.c"}
    assert "src/" not in got and "src/crypto.c" not in got


def test_cmake_and_csproj_never_mark_shipped_code(tmp_path: Path) -> None:
    """The product's own program with a smoke test, programs/ folders, if() conditions that merely contain
    'test' in a word, and test-helper libraries that ship are all real code, not tests."""
    files = {
        "CMakeLists.txt": (
            "project(p C)\n"
            "add_executable(mytool src/main.c src/crypto.c)\n"
            "install(TARGETS mytool)\n"
            "add_test(NAME smoke COMMAND mytool --version)\n"
            "if(ENABLE_ATTESTATION)\n  add_subdirectory(attest)\nendif()\n"
            "if(USE_LATEST)\n  add_subdirectory(latest)\nendif()\n"
            "add_subdirectory(programs)\n"
            "add_subdirectory(wire)\n"
        ),
        "src/main.c": "", "src/crypto.c": "",
        "attest/CMakeLists.txt": "add_library(attest a.c)\n", "attest/a.c": "",
        "latest/CMakeLists.txt": "add_executable(lat l.c)\n", "latest/l.c": "",
        "programs/CMakeLists.txt": "add_executable(keygen keygen.c)\nadd_test(NAME kg COMMAND keygen)\n",
        "programs/keygen.c": "",
        # a library folder that also registers its own tests still ships
        "wire/CMakeLists.txt": "add_library(wire w.c)\nadd_executable(wire_test t.c)\nadd_test(NAME c COMMAND wire_test)\n",
        "wire/w.c": "", "wire/t.c": "",
        "helpers/Helpers.csproj": "<Project><PropertyGroup><IsPackable>true</IsPackable></PropertyGroup>"
                                  "<ItemGroup><PackageReference Include=\"xunit\" /></ItemGroup></Project>",
        "src/App/App.csproj": "<Project><PropertyGroup><IsTestProject>false</IsTestProject></PropertyGroup>"
                              "<ItemGroup><PackageReference Include=\"Microsoft.NET.Test.Sdk\" /></ItemGroup></Project>",
    }
    assert set(layout_of(tmp_path, files)) == {"wire/t.c"}  # only the test program's own source


def test_strong_test_signals_mark_folders_whatever_their_name(tmp_path: Path) -> None:
    files = {
        "CMakeLists.txt": "if(BUILD_TESTING)\n  add_subdirectory(qa)\nendif()\nadd_subdirectory(unit_suite)\n",
        "qa/CMakeLists.txt": "add_executable(qa_bin qa.c)\nadd_test(NAME qa COMMAND qa_bin)\n", "qa/qa.c": "",
        "unit_suite/CMakeLists.txt": "add_executable(u u.c)\ngtest_discover_tests(u)\n", "unit_suite/u.c": "",
    }
    assert set(layout_of(tmp_path, files)) == {"qa/", "unit_suite/"}


@pytest.mark.parametrize("path", [
    "internal/configuration/test_resources/crypto/rsa.pem", "pkg/test-data/key.pem", "src/test_utils/jwt.py",
    "integration_tests/auth.go", "e2e-tests/login.ts", "api-fixtures/cert.pem", "pkg/testutil/keys.go",
    "app/src/testResources/a.pem",
])
def test_test_folder_names_built_on_test(path: str) -> None:
    assert is_test_path(path)


@pytest.mark.parametrize("path", [
    "features/ab_test/assign.py", "src/latest/hash.py", "src/contest/sign.go", "lib/attestation/verify.ts",
    "src/testing_mode.py", "internal/suites/common/pki/private.pem", "web/testimonials/sign.ts",
])
def test_product_folders_that_only_contain_test_letters(path: str) -> None:
    assert not is_test_path(path)
