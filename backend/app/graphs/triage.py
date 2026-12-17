# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Which scanner hits get an AI analyst call, so every hit can be kept without paying per hit.

1. Likely noise (in a comment, a test file, or only a mention) is dismissed by the local
   heuristic: the benchmark found every such hit to be noise.
2. The rest are grouped by algorithm + the line's code. Identical code is almost always the same
   use (copied code, repeated helpers), so one hit per group is analysed and the verdict is
   carried over to the others, with a note saying so.
3. At most `QP_AI_TRIAGE_LIMIT` groups (default 40) go to the AI analyst, highest-ranked first;
   the rest are triaged by the local heuristic.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

from app.schemas import Finding

DEFAULT_AI_TRIAGE_LIMIT = 40


def ai_triage_limit() -> int:
    try:
        return max(0, int(os.getenv("QP_AI_TRIAGE_LIMIT", str(DEFAULT_AI_TRIAGE_LIMIT))))
    except ValueError:
        return DEFAULT_AI_TRIAGE_LIMIT


def line_of(candidate: dict[str, Any]) -> str:
    """The flagged line's code, whitespace-normalised, from the candidate's snippet."""
    lines = str(candidate.get("code_snippet") or "").splitlines()
    idx = int(candidate.get("line_start", 1)) - int(candidate.get("snippet_start_line", 1))
    text = lines[idx] if 0 <= idx < len(lines) else str(candidate.get("matched_text") or "")
    return " ".join(text.split())


def group_key(candidate: dict[str, Any]) -> tuple[str, str]:
    return (str(candidate.get("algorithm", "")), line_of(candidate))


@dataclass
class TriagePlan:
    noise: list[dict[str, Any]] = field(default_factory=list)
    ai: list[dict[str, Any]] = field(default_factory=list)          # group representatives for the AI
    heuristic: list[dict[str, Any]] = field(default_factory=list)   # representatives over the AI limit
    # representative id -> the other hits with the same algorithm and code
    copies: dict[str, list[dict[str, Any]]] = field(default_factory=dict)

    @property
    def groups(self) -> int:
        return len(self.ai) + len(self.heuristic)

    @property
    def copied(self) -> int:
        return sum(len(v) for v in self.copies.values())


def plan_triage(candidates: list[dict[str, Any]], ai_limit: int) -> TriagePlan:
    """`candidates` are ranked best-first (as the scanner returns them)."""
    plan = TriagePlan()
    rep_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    for c in candidates:
        if c.get("likely_noise"):
            plan.noise.append(c)
            continue
        key = group_key(c)
        rep = rep_by_key.get(key)
        if rep is not None:
            plan.copies[str(rep["id"])].append(c)
            continue
        rep_by_key[key] = c
        plan.copies[str(c["id"])] = []
        (plan.ai if len(plan.ai) < ai_limit else plan.heuristic).append(c)
    return plan


def carry_over(verdict: Finding, candidate: dict[str, Any]) -> Finding:
    """The representative's verdict, applied to another hit with the same code."""
    note = f"Same code as {verdict.file_path}:{verdict.line_start}; verdict carried over."
    return verdict.model_copy(update={
        "id": candidate["id"],
        "file_path": candidate["file_path"],
        "line_start": int(candidate.get("line_start", 1)),
        "line_end": int(candidate.get("line_end", candidate.get("line_start", 1))),
        "language": candidate.get("language", verdict.language),
        "code_snippet": candidate.get("code_snippet", ""),
        "fingerprint": candidate.get("fingerprint", ""),
        "ai_reasoning": f"{note} {verdict.ai_reasoning}".strip(),
        "patch_diff": "",
        "verification_json": {},
    })
