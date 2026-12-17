# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Re-export crypto detection rules from `quantumpatch_engine.scanner.rules`."""

from quantumpatch_engine.scanner.rules import (
    ALGOS,
    CODE,
    CONFIG,
    JS,
    MENTION_RULES,
    PY_ATTRS,
    PY_CALLS,
    PY_HASHLIB_NEW,
    PY_RANDOM_FUNCS,
    PY_WEAK_HASHERS,
    REGEX_RULES,
    SENSITIVE_NAME,
    AlgoInfo,
    RegexRule,
)

__all__ = [
    "ALGOS",
    "AlgoInfo",
    "CODE",
    "CONFIG",
    "JS",
    "MENTION_RULES",
    "PY_ATTRS",
    "PY_CALLS",
    "PY_HASHLIB_NEW",
    "PY_RANDOM_FUNCS",
    "PY_WEAK_HASHERS",
    "REGEX_RULES",
    "RegexRule",
    "SENSITIVE_NAME",
]
