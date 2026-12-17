# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""The verifier checks syntax in every language with a Tree-sitter grammar, plus YAML and TOML, and only
blames a patch for parse errors the original didn't have."""

from __future__ import annotations

import pytest

from quantumpatch_engine.scanner import parsers
from quantumpatch_engine.verifier import check_syntax_sync


@pytest.fixture(autouse=True)
def _parsers_on(monkeypatch):
    monkeypatch.delenv("QP_PARSERS", raising=False)


@pytest.mark.parametrize("language, path, good, bad", [
    ("go", "a.go", "package a\nfunc f() { x := 1; _ = x }\n", "package a\nfunc f() { x := sha256.Sum256(b }\n"),
    ("java", "A.java", "class A { void f() { int x = 1; } }\n", "class A { void f() { int x = ; } }\n"),
    ("kotlin", "A.kt", "fun f() { val x = 1 }\n", "fun f() { val x = }\n"),
    ("csharp", "A.cs", "class A { void F() { var h = SHA256.Create(); } }\n", "class A { void F() { var h = ; } }\n"),
    ("typescript", "a.ts", "const x: number = 1;\n", "const x: number = ;\n"),
    ("typescript", "a.tsx", "const x = <div>{y}</div>;\n", "const x = <div>{y</div>;\n"),
    ("c", "a.c", "int main(void) { return 0; }\n", "int main(void) { return 0 }\n"),
    ("cpp", "a.cpp", "int main() { return 0; }\n", "int main() { return 0 }\n"),
])
def test_tree_sitter_languages(language: str, path: str, good: str, bad: str) -> None:
    if not parsers.available(parsers.grammar_for(language, path)):
        pytest.skip("grammar not installed")
    assert check_syntax_sync(good, language, path)[0]
    ok, msg = check_syntax_sync(bad, language, path)
    assert not ok and "parse error near line" in msg


def test_only_new_parse_errors_fail_a_patch() -> None:
    if not parsers.available("c"):
        pytest.skip("grammar not installed")
    original = "WEIRD_MACRO(x) {\nint y = 1 }\nint z = 1;\n"   # the grammar can't read the macro
    assert check_syntax_sync(original.replace("z = 1", "z = 2"), "c", "a.c", original)[0]
    ok, _ = check_syntax_sync(original.replace("int z = 1;", "int z = ;"), "c", "a.c", original)
    assert not ok


def test_yaml_and_toml() -> None:
    assert check_syntax_sync("a: [1, 2]\n", "yaml", "a.yaml")[0]
    assert not check_syntax_sync("a: [1, 2\n", "yaml", "a.yaml")[0]
    helm = "a: {{ .Values.x }}\n"   # templates don't parse as YAML before or after: not the patch's fault
    assert check_syntax_sync(helm + "b: 1\n", "yaml", "t.yaml", helm)[0]
    assert check_syntax_sync("x = 1\n", "toml", "a.toml")[0]
    assert not check_syntax_sync("x = \n", "toml", "a.toml")[0]


def test_without_a_checker_the_check_is_skipped(monkeypatch) -> None:
    assert check_syntax_sync("x = 1\n", "terraform", "a.tf") == (True, "skipped: no syntax checker for terraform")
    monkeypatch.setenv("QP_PARSERS", "off")
    assert check_syntax_sync("class A {", "java", "A.java")[1] == "skipped: no syntax checker for java"
