# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Optional Tree-sitter parsers: the `parsers` extra (`pip install "./packages/engine[parsers]"` from a checkout).

The scanner works without them, using its regex rules. With them, JavaScript/TypeScript,
Java/Kotlin, Go, C# and C/C++ files are also read as syntax trees (see js_ast.py, jvm_ast.py,
go_ast.py, csharp_ast.py and c_ast.py), which finds crypto the regex can't see (imported aliases,
constants, parameter objects, library APIs) and tells code apart from log messages, comparisons and
type declarations.

Grammars are imported the first time a file needs one, so importing the engine stays cheap.
Set QP_PARSERS=off to turn them off (the benchmark uses it to measure the difference).
"""

from __future__ import annotations

import functools
import importlib
import os
from typing import Any

# grammar name -> (module, function returning the language pointer)
_GRAMMARS = {
    "javascript": ("tree_sitter_javascript", "language"),
    "typescript": ("tree_sitter_typescript", "language_typescript"),
    "tsx": ("tree_sitter_typescript", "language_tsx"),
    "java": ("tree_sitter_java", "language"),
    "kotlin": ("tree_sitter_kotlin", "language"),
    "go": ("tree_sitter_go", "language"),
    "csharp": ("tree_sitter_c_sharp", "language"),
    "c": ("tree_sitter_c", "language"),
    "cpp": ("tree_sitter_cpp", "language"),
}


def parsers_enabled() -> bool:
    return os.environ.get("QP_PARSERS", "").strip().lower() not in {"off", "0", "false", "no"}


@functools.cache
def _language(grammar: str) -> Any | None:
    try:
        import tree_sitter

        module, func = _GRAMMARS[grammar]
        return tree_sitter.Language(getattr(importlib.import_module(module), func)())
    except (ImportError, AttributeError, KeyError, ValueError):
        return None


def grammar_for(language: str, path: str) -> str | None:
    """The grammar for a file: JSX parses with the JavaScript grammar, .tsx needs the TSX one."""
    if language == "javascript":
        return "javascript"
    if language == "typescript":
        return "tsx" if path.lower().endswith(".tsx") else "typescript"
    if language == "java":
        return "java"
    if language == "kotlin":
        return "kotlin"
    if language == "go":
        return "go"
    if language == "csharp":
        return "csharp"
    if language == "c":
        return "cpp" if path.lower().endswith(".h") else "c"
    if language == "cpp":
        return "cpp"
    return None


def available(grammar: str | None) -> bool:
    return bool(grammar) and parsers_enabled() and _language(grammar) is not None


def parse(grammar: str, source: bytes) -> Any | None:
    """A syntax tree for `source`, or None if the grammar isn't installed or parsers are off.

    Tree-sitter always returns a tree: code with syntax errors gets ERROR nodes around the parts it
    couldn't read, and the rest is still usable.
    """
    if not parsers_enabled():
        return None
    lang = _language(grammar)
    if lang is None:
        return None
    import tree_sitter

    return tree_sitter.Parser(lang).parse(source)


def installed() -> dict[str, bool]:
    """Which grammars can be used now (for `quantumpatch --version`-style diagnostics and the benchmark)."""
    return {g: available(g) for g in _GRAMMARS}
