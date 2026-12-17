# free signals: https://194-242-56-10.sslip.io/m/gh
"""Policy-as-code (`quantumpatch.yaml`), path shelf-life overrides, suppressions, and CI gates."""

from __future__ import annotations

import fnmatch
import re
from datetime import date
from pathlib import Path, PurePosixPath
from typing import Any

import yaml
from pydantic import BaseModel, Field, field_validator

from quantumpatch_engine.schemas import ComplianceProfile, Finding, FixTier
from quantumpatch_engine.scoring import rescore_findings


class PolicySuppression(BaseModel):
    file_path: str
    algorithm: str
    reason: str = ""
    expires: str | None = None


class PolicyGates(BaseModel):
    min_readiness_score: float | None = None
    fail_on_new_tier1: bool = False
    fail_on_tier1: bool = False
    block_algorithms: list[str] = Field(default_factory=list)


TIER2_CLASSES = ("config", "in_repo", "cross_boundary")   # Tier 2a, 2b, 2c


class Tier2Runtime(BaseModel):
    """Facts about where the code runs that the repository doesn't show (versions, as "3.5", "1.24")."""

    openssl: str | None = None   # the TLS library under nginx / OpenSSL-configured servers
    go: str | None = None        # overrides go.mod when the build uses a newer toolchain


class Tier2Policy(BaseModel):
    """When QuantumPatch may open pull requests for Tier-2 migrations (off by default)."""

    auto_pr: bool = False
    # config = 2a (TLS / library settings), in_repo = 2b (both protocol ends in this repo).
    # cross_boundary (2c) is never automatic: stored data or other systems depend on it.
    allowed_classes: list[str] = Field(default_factory=lambda: ["config", "in_repo"])
    require_tests: bool = True
    require_hybrid: bool = True
    max_files_changed: int = Field(default=10, ge=1, le=200)
    runtime: Tier2Runtime = Field(default_factory=Tier2Runtime)

    @field_validator("runtime", mode="before")
    @classmethod
    def _runtime(cls, v: object) -> object:
        return {} if v is None else v   # `runtime:` with every line commented out

    @field_validator("allowed_classes")
    @classmethod
    def _classes(cls, v: list[str]) -> list[str]:
        bad = [c for c in v if c not in ("config", "in_repo")]
        if bad:
            raise ValueError(f"tier2.allowed_classes can be config and in_repo (got {bad}); "
                             "cross_boundary migrations are never automatic")
        return v


class PolicyConfig(BaseModel):
    compliance_profile: str = ComplianceProfile.NIST_PQC.value
    data_shelf_life_years: int = Field(default=10, ge=1, le=50)
    ignore_paths: list[str] = Field(default_factory=list)
    path_shelf_life: dict[str, int] = Field(default_factory=dict)
    gates: PolicyGates = Field(default_factory=PolicyGates)
    suppressions: list[PolicySuppression] = Field(default_factory=list)
    tier2: Tier2Policy = Field(default_factory=Tier2Policy)


class PolicyGateResult(BaseModel):
    passed: bool
    readiness_score: float
    violations: list[str] = Field(default_factory=list)
    suppressed_count: int = 0


def _normalize_rel(rel_path: str) -> str:
    return rel_path.replace("\\", "/").lstrip("./")


def _matches_glob(rel_path: str, pattern: str) -> bool:
    """Match POSIX relative path against glob patterns including ** and directory wildcards."""
    rel = _normalize_rel(rel_path)
    pat = _normalize_rel(pattern)
    if not pat:
        return False

    if pat.endswith("/**"):
        prefix = pat[:-3].rstrip("/")
        if rel == prefix or rel.startswith(prefix + "/"):
            return True

    if fnmatch.fnmatch(rel, pat) or PurePosixPath(rel).match(pat):
        return True

    # Support patterns containing '/**/' matching zero or more directories
    if "/**/" in pat:
        collapsed = pat.replace("/**/", "/")
        if fnmatch.fnmatch(rel, collapsed) or PurePosixPath(rel).match(collapsed):
            return True

    # Convert glob to regex for nested ** segments
    escaped = re.escape(pat)
    escaped = escaped.replace(r"\*\*/", "(?:.*/)?").replace(r"\*\*", ".*").replace(r"\*", "[^/]*").replace(r"\?", "[^/]")
    return bool(re.fullmatch(escaped, rel))


def load_policy(repo_root: str | Path, config_path: str | Path | None = None) -> PolicyConfig:
    """Load `quantumpatch.yaml` / `.quantumpatch.yaml`, or explicit `config_path`."""
    root = Path(repo_root).resolve()
    target: Path | None = None

    if config_path is not None:
        cand = Path(config_path)
        target = cand if cand.is_absolute() else (root / cand)
        if not target.is_file():
            raise FileNotFoundError(f"Policy config not found: {target}")
    else:
        for name in ("quantumpatch.yaml", ".quantumpatch.yaml"):
            cand = root / name
            if cand.is_file():
                target = cand
                break

    if target is None:
        return PolicyConfig()

    raw = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict):
        raise ValueError(f"Invalid policy YAML in {target}: expected a mapping")

    # Normalize optional top-level keys cleanly
    data: dict[str, Any] = dict(raw)
    if data.get("gates") is None:
        data["gates"] = {}
    if data.get("suppressions") is None:
        data["suppressions"] = []
    if data.get("ignore_paths") is None:
        data["ignore_paths"] = []
    if data.get("path_shelf_life") is None:
        data["path_shelf_life"] = {}
    if data.get("tier2") is None:
        data["tier2"] = {}
    return PolicyConfig(**data)


def _is_suppression_active(sup: PolicySuppression, today: date) -> bool:
    if not sup.expires:
        return True
    try:
        exp = date.fromisoformat(sup.expires.strip())
    except ValueError:
        return False
    return exp >= today


def _shelf_life_for_path(file_path: str, policy: PolicyConfig) -> int:
    for pattern, years in policy.path_shelf_life.items():
        if _matches_glob(file_path, pattern):
            return max(1, min(50, int(years)))
    return policy.data_shelf_life_years


def apply_policy(
    findings: list[Finding],
    policy: PolicyConfig,
    today: date | None = None,
) -> tuple[list[Finding], list[Finding]]:
    """Apply ignore_paths, active suppressions, and per-path shelf-life rescoring."""
    ref_day = today or date.today()
    active_sups = [s for s in policy.suppressions if _is_suppression_active(s, ref_day)]

    kept: list[Finding] = []
    suppressed: list[Finding] = []

    for f in findings:
        rel = _normalize_rel(f.file_path)
        if any(_matches_glob(rel, pat) for pat in policy.ignore_paths):
            continue

        matched_sup = next(
            (
                sup
                for sup in active_sups
                if _matches_glob(rel, sup.file_path)
                and sup.algorithm.strip().lower() == f.algorithm.strip().lower()
            ),
            None,
        )
        if matched_sup is not None:
            note = f"Suppressed by policy ({matched_sup.reason})" if matched_sup.reason else "Suppressed by policy"
            suppressed.append(
                f.model_copy(
                    update={
                        "is_false_positive": True,
                        "ai_reasoning": f"{f.ai_reasoning} [{note}]".strip() if f.ai_reasoning else note,
                    }
                )
            )
            continue

        kept.append(f)

    # Group rescoring by effective shelf-life so default and per-path overrides both stay deterministic
    by_shelf: dict[int, list[Finding]] = {}
    for f in kept:
        shelf = _shelf_life_for_path(f.file_path, policy)
        by_shelf.setdefault(shelf, []).append(f)

    rescored: list[Finding] = []
    for shelf, bucket in by_shelf.items():
        rescored.extend(
            rescore_findings(
                bucket,
                compliance_profile=policy.compliance_profile,
                data_shelf_life_years=shelf,
            )
        )

    rescored.sort(key=lambda item: (item.is_false_positive, item.migration_wave, -item.risk_score))
    return rescored, suppressed


def evaluate_gates(
    findings: list[Finding],
    readiness_score: float,
    policy: PolicyConfig,
    is_diff_mode: bool = False,
    suppressed_count: int = 0,
) -> PolicyGateResult:
    """Evaluate configured CI pass/fail gates against active findings & readiness score."""
    active = [f for f in findings if not f.is_false_positive]
    violations: list[str] = []
    gates = policy.gates

    if gates.min_readiness_score is not None and readiness_score < gates.min_readiness_score:
        violations.append(
            f"Readiness score {readiness_score:.1f} is below min_readiness_score {gates.min_readiness_score:.1f}"
        )

    tier1 = [f for f in active if f.fix_tier == FixTier.TIER_1_AUTO]
    if gates.fail_on_tier1 and tier1:
        violations.append(
            f"Found {len(tier1)} active Tier-1 finding(s) while fail_on_tier1 is enabled"
        )
    elif is_diff_mode and gates.fail_on_new_tier1 and tier1:
        violations.append(
            f"Found {len(tier1)} new Tier-1 finding(s) in diff while fail_on_new_tier1 is enabled"
        )

    if gates.block_algorithms:
        blocked_tokens = [tok.strip().lower() for tok in gates.block_algorithms if tok.strip()]
        matched_algos: set[str] = set()
        for f in active:
            alg_low = f.algorithm.lower()
            for tok in blocked_tokens:
                if tok == alg_low or tok in alg_low:
                    matched_algos.add(f.algorithm)
        if matched_algos:
            violations.append(
                f"Blocked algorithm(s) detected: {', '.join(sorted(matched_algos))}"
            )

    return PolicyGateResult(
        passed=len(violations) == 0,
        readiness_score=readiness_score,
        violations=violations,
        suppressed_count=suppressed_count,
    )


def render_starter_policy_yaml() -> str:
    """Return a documented starter `quantumpatch.yaml` configuration."""
    return """# QuantumPatch Policy-as-Code Configuration
compliance_profile: NIST_PQC   # NIST_PQC | CNSA_2_0 | EU_PQC
data_shelf_life_years: 10

ignore_paths:
  - "tests/**"
  - "fixtures/**"
  - "**/*.test.ts"

path_shelf_life:
  "billing/**": 15
  "auth/**": 15

gates:
  min_readiness_score: 60.0
  fail_on_new_tier1: true
  fail_on_tier1: false
  block_algorithms:
    - DES
    - RC4

suppressions: []
  # - file_path: "legacy/checksum.py"
  #   algorithm: "MD5"
  #   reason: "Non-security cache key checksum"
  #   expires: "2027-12-31"

# Tier-2 migrations (post-quantum key exchange and signatures). Pull requests are opt-in.
tier2:
  auto_pr: false                 # true: open PRs for Tier-2 fixes whose preconditions are all met
  allowed_classes: [config]      # config = 2a (TLS settings); in_repo = 2b; stored data (2c) never
  require_tests: true            # 2b: tests must cover the changed code
  require_hybrid: true           # keep the classical algorithm alongside the post-quantum one
  max_files_changed: 10
  runtime:                       # versions the repository doesn't show
    # openssl: "3.5"             # nginx / OpenSSL servers: X25519MLKEM768 needs OpenSSL 3.5+
    # go: "1.24"                 # only if the build uses a newer Go than go.mod says
"""


__all__ = [
    "TIER2_CLASSES",
    "Tier2Policy",
    "Tier2Runtime",
    "PolicyConfig",
    "PolicyGateResult",
    "PolicyGates",
    "PolicySuppression",
    "apply_policy",
    "evaluate_gates",
    "load_policy",
    "render_starter_policy_yaml",
]
