"""Tier-2 migrations: which kind each one is, and what has to be true before it can be automatic.

Tier 2 is split by how far a change reaches:

- **2a, config**: a TLS or library setting. Today: key-exchange group lists that pin classical groups
  (scanner/hybrid.py). The fix adds the hybrid X25519MLKEM768 group and keeps the classical ones, so peers
  without it still connect.
- **2b, in_repo**: both ends of a protocol (signing and verifying) are in this repository. Coming next
  (Phase D3): nothing is classified 2b yet.
- **2c, cross_boundary**: stored data, another system or key material depends on the algorithm
  (stateful.py, parsed keys and certificates). Never automatic.

Every 2a migration comes with preconditions, each met / unmet / unknown with how to unlock it. A pull
request is opened only when all are met and quantumpatch.yaml allows it (`tier2.auto_pr`, off by default).
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from quantumpatch_engine.policy import PolicyConfig, Tier2Policy
from quantumpatch_engine.scanner.hybrid import (
    HYBRID_GROUP,
    KexSetting,
    add_hybrid_group,
    setting_at,
    tls13_allowed,
)
from quantumpatch_engine.scanner.protocols import Protocol, ProtocolMap, Site

CLASS_LABELS = {"config": "2a", "in_repo": "2b", "cross_boundary": "2c"}
# How proven each automatic class is, shown wherever people meet it (app, CLI, pull requests, README).
TIER2_STAGES = {"config": "preview", "in_repo": "beta"}
TIER2_FEEDBACK_URL = "https://github.com/Abbas-coding/quantumpatch/issues/new?template=tier2_feedback.yml"
MIN_GO = (1, 24)          # crypto/tls: X25519MLKEM768, on by default when CurvePreferences is nil
MIN_OPENSSL = (3, 5)      # OpenSSL: ML-KEM and the X25519MLKEM768 hybrid group
MIN_GO_MLDSA = (1, 27)    # crypto/mldsa (FIPS 204 ML-DSA): Tier 2b uses the standard library only


@dataclass(frozen=True)
class Precondition:
    id: str
    label: str
    status: str           # "met" | "unmet" | "unknown"
    detail: str
    unlock: str = ""      # what to change when it isn't met

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(frozen=True)
class Tier2Assessment:
    tier2_class: str                       # "config" | "in_repo" | "cross_boundary" | ""
    reason: str
    preconditions: tuple[Precondition, ...] = field(default_factory=tuple)
    protocol: str = ""                     # 2b: the signature protocol (ProtocolMap key), e.g. "jwt:EdDSA"

    @property
    def label(self) -> str:
        return CLASS_LABELS.get(self.tier2_class, "")

    @property
    def stage(self) -> str:
        """"preview" (2a), "beta" (2b) or "" (nothing automatic to label)."""
        return TIER2_STAGES.get(self.tier2_class, "")

    @property
    def ready(self) -> bool:
        """True when a pull request may be opened: an automatable class and every precondition met."""
        return self.tier2_class in {"config", "in_repo"} and bool(self.preconditions) and all(
            p.status == "met" for p in self.preconditions)

    @property
    def blockers(self) -> list[Precondition]:
        return [p for p in self.preconditions if p.status != "met"]


def _version(text: str | None) -> tuple[int, ...] | None:
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", text or "")
    return tuple(int(x) for x in m.groups() if x is not None) if m else None


def _fmt(v: tuple[int, ...]) -> str:
    return ".".join(str(x) for x in v)


def _go_mod(repo_root: Path | None, file_path: str) -> Path | None:
    if repo_root is None:
        return None
    root = repo_root.resolve()
    cur = (root / file_path).resolve().parent
    while True:
        if (cur / "go.mod").is_file():
            return cur / "go.mod"
        if cur == root or root not in cur.parents:
            return None
        cur = cur.parent


def _go_version(go_mod: Path | None) -> tuple[tuple[int, ...] | None, str]:
    """The newest of go.mod's `go` and `toolchain` lines."""
    if go_mod is None:
        return None, "no go.mod found"
    text = go_mod.read_text(encoding="utf-8", errors="replace")
    found = [v for v in (_version(m) for m in re.findall(r"(?m)^\s*(?:go\s+|toolchain\s+go)(\S+)", text)) if v]
    if not found:
        return None, "go.mod has no go version"
    return max(found), "go.mod"


def _mlkem_disabled(go_mod: Path | None, content: str) -> str:
    """Where GODEBUG tlsmlkem=0 turns the hybrid group off, if anywhere."""
    if re.search(r"tlsmlkem\s*=\s*0", content):
        return "this file sets tlsmlkem=0"
    if go_mod is not None and re.search(r"tlsmlkem\s*=\s*0", go_mod.read_text(encoding="utf-8", errors="replace")):
        return "go.mod's godebug sets tlsmlkem=0"
    return ""


def _policy(policy: PolicyConfig | Tier2Policy | None) -> Tier2Policy:
    if isinstance(policy, PolicyConfig):
        return policy.tier2
    return policy or Tier2Policy()


def _policy_precondition(tier2: Tier2Policy, cls: str) -> Precondition:
    label = "quantumpatch.yaml allows Tier-2 pull requests"
    if tier2.auto_pr and cls in tier2.allowed_classes:
        return Precondition("policy", label, "met", f"tier2.auto_pr is on and {cls} is allowed")
    if not tier2.auto_pr:
        return Precondition("policy", label, "unmet", "Tier-2 pull requests are off (the default)",
                            "Set tier2.auto_pr: true in quantumpatch.yaml")
    return Precondition("policy", label, "unmet", f"tier2.allowed_classes doesn't include {cls}",
                        f"Add {cls} to tier2.allowed_classes in quantumpatch.yaml")


def _library_precondition(setting: KexSetting, tier2: Tier2Policy, go_mod: Path | None) -> Precondition:
    if setting.kind == "go":
        label = f"Go {_fmt(MIN_GO)} or newer (X25519MLKEM768 in crypto/tls)"
        declared = _version(tier2.runtime.go)
        version, source = (declared, "quantumpatch.yaml tier2.runtime.go") if declared else _go_version(go_mod)
        if version is None:
            return Precondition("library", label, "unknown", f"Go version unknown ({source})",
                                "Set the go line in go.mod, or tier2.runtime.go in quantumpatch.yaml")
        if version >= MIN_GO:
            return Precondition("library", label, "met", f"Go {_fmt(version)} ({source})")
        return Precondition("library", label, "unmet", f"Go {_fmt(version)} ({source})",
                            f"Upgrade to Go {_fmt(MIN_GO)}+ (go.mod `go {_fmt(MIN_GO)}`)")
    label = f"OpenSSL {_fmt(MIN_OPENSSL)} or newer where this runs (X25519MLKEM768)"
    declared = _version(tier2.runtime.openssl)
    if declared is None:
        return Precondition("library", label, "unknown",
                            "The OpenSSL version on the server isn't visible in the repository. An older OpenSSL "
                            "refuses the unknown group and the server won't start.",
                            'Check `openssl version` (or `nginx -V`) where it runs; with 3.5 or newer, set '
                            'tier2.runtime.openssl: "3.5" in quantumpatch.yaml')
    if declared >= MIN_OPENSSL:
        return Precondition("library", label, "met", f"OpenSSL {_fmt(declared)} (quantumpatch.yaml)")
    return Precondition("library", label, "unmet", f"OpenSSL {_fmt(declared)} (quantumpatch.yaml)",
                        f"Upgrade OpenSSL to {_fmt(MIN_OPENSSL)}+ on the server, then update tier2.runtime.openssl")


def _config_preconditions(content: str, setting: KexSetting, file_path: str, repo_root: Path | None,
                          tier2: Tier2Policy) -> tuple[Precondition, ...]:
    go_mod = _go_mod(repo_root, file_path) if setting.kind == "go" else None
    out = [_library_precondition(setting, tier2, go_mod)]
    ok, why = tls13_allowed(content, setting)
    out.append(Precondition("tls13", "TLS 1.3 is allowed (X25519MLKEM768 is a TLS 1.3 group)",
                            "met" if ok else "unmet", why,
                            "" if ok else "Allow TLS 1.3 in the same configuration"))
    if setting.kind == "go":
        off = _mlkem_disabled(go_mod, content)
        out.append(Precondition("not_disabled", "Post-quantum key exchange isn't switched off (GODEBUG)",
                                "unmet" if off else "met", off or "no tlsmlkem=0",
                                "Remove tlsmlkem=0" if off else ""))
    out.append(Precondition("hybrid", "Classical groups stay as the fallback", "met",
                            f"{HYBRID_GROUP} is added first; {', '.join(setting.groups)} stay"))
    out.append(_policy_precondition(tier2, "config"))
    return tuple(out)


def _sites(sites: list[Site], limit: int = 4) -> str:
    out = ", ".join(f"{s.file}:{s.line}" for s in sites[:limit])
    return out + (f" and {len(sites) - limit} more" if len(sites) > limit else "")


def _in_repo_preconditions(protocol: Protocol, protocols: ProtocolMap, file_path: str, repo_root: Path | None,
                           tier2: Tier2Policy) -> list[Precondition]:
    pre = [Precondition("both_ends", "Signed and verified in this repository", "met",
                        f"signed at {_sites(protocol.signs)}; verified at "
                        f"{_sites([v for v in protocol.verifies if v.family == protocol.family])}"),
           Precondition("not_published", "No verification keys published for others", "met",
                        "no JWKS, .well-known or public-key routes found")]
    if protocol.short_lived:
        pre.append(Precondition("short_lived", "Signatures expire (none kept long-term)", "met",
                                "every signing site sets an expiry"))
    else:
        pre.append(Precondition("short_lived", "Signatures expire (none kept long-term)", "unknown",
                                "couldn't see an expiry where these are signed",
                                "If these signatures are stored or checked by older copies of the software, this is a "
                                "Tier 2c migration; if not, add an expiry or review the change by hand"))
    go_mod = _go_mod(repo_root, file_path)
    declared = _version(tier2.runtime.go)
    version, source = (declared, "tier2.runtime.go") if declared else _go_version(go_mod)
    if version is None:
        pre.append(Precondition("library", f"Go {_fmt(MIN_GO_MLDSA)} or newer (ML-DSA in crypto/mldsa)", "unknown",
                                "no go.mod found", "Declare tier2.runtime.go in quantumpatch.yaml"))
    elif version >= MIN_GO_MLDSA:
        pre.append(Precondition("library", f"Go {_fmt(MIN_GO_MLDSA)} or newer (ML-DSA in crypto/mldsa)", "met",
                                f"Go {_fmt(version)} ({source})"))
    else:
        pre.append(Precondition("library", f"Go {_fmt(MIN_GO_MLDSA)} or newer (ML-DSA in crypto/mldsa)", "unmet",
                                f"Go {_fmt(version)} ({source})",
                                f"Upgrade to Go {_fmt(MIN_GO_MLDSA)} or newer (go.mod), then rescan"))
    if tier2.require_tests:
        missing = protocols.untested(protocol)
        if missing:
            pre.append(Precondition("tests", "Tests cover the verifying code", "unmet",
                                    f"no Go tests in {', '.join(missing)}",
                                    "Add tests for the verifying code (or set tier2.require_tests: false)"))
        else:
            pre.append(Precondition("tests", "Tests cover the verifying code", "met",
                                    "Go tests next to every verifying site"))
    pre.append(_policy_precondition(tier2, "in_repo"))
    return pre


def assess_tier2(content: str, *, algorithm: str, language: str, line_start: int, line_end: int | None = None,
                 file_path: str = "", detector: str = "", data_impact: str = "",
                 repo_root: str | Path | None = None,
                 policy: PolicyConfig | Tier2Policy | None = None,
                 protocols: ProtocolMap | None = None) -> Tier2Assessment:
    """Which kind of Tier-2 migration a finding is, and (for 2a) its preconditions."""
    if data_impact in {"stored", "external"}:
        who = "existing data" if data_impact == "stored" else "another system"
        return Tier2Assessment("cross_boundary", f"{who} depends on {algorithm} here: migrate with a plan")
    if detector == "key":
        return Tier2Assessment("cross_boundary", "key or certificate material: replacing it means issuing new keys "
                                                 "and getting everyone who trusts them to accept the new ones")
    setting = setting_at(content, language, file_path, line_start)
    if setting is not None and setting.pins_classical:
        root = Path(repo_root) if repo_root is not None else None
        return Tier2Assessment(
            "config",
            f"TLS key exchange setting: adding the hybrid {HYBRID_GROUP} group protects recorded traffic against "
            "future quantum computers, and the classical groups stay for older peers",
            _config_preconditions(content, setting, file_path, root, _policy(policy)))
    protocol = protocols.for_finding(file_path, line_start, algorithm) if protocols and language == "go" else None
    if protocol is not None and protocol.signs and protocols.published:
        where = _sites(protocols.published, 2)
        return Tier2Assessment("cross_boundary", f"this repository publishes verification keys ({where}), so others "
                                                 "verify these signatures too: migrate with a plan")
    if protocol is not None and protocol.in_repo:
        if protocol.certificates:
            return Tier2Assessment("cross_boundary", "certificates: their signatures are stored and checked by every "
                                                     f"holder ({', '.join(protocol.certificates[:2])}): migrate with a "
                                                     "plan")
        root = Path(repo_root) if repo_root is not None else None
        return Tier2Assessment(
            "in_repo",
            f"{algorithm} signatures ({protocol.kind}) are created and checked only in this repository: verification "
            "can accept both the old and an ML-DSA signature, with ML-DSA signing behind a switch that starts off",
            tuple(_in_repo_preconditions(protocol, protocols, file_path, root, _policy(policy))),
            protocol=protocol.id)
    return Tier2Assessment("", "needs a reviewed code change: no automatic migration for this yet")


def hybrid_kex_fix(content: str, *, language: str, line_start: int, file_path: str = "") -> str | None:
    """The file with X25519MLKEM768 added to the group list at `line_start`, or None when there's none to fix.

    Tier 2a: apply it only when assess_tier2(...).ready, or show it for review.
    """
    setting = setting_at(content, language, file_path, line_start)
    if setting is None or not setting.pins_classical:
        return None
    return add_hybrid_group(content, setting)


__all__ = ["CLASS_LABELS", "TIER2_FEEDBACK_URL", "TIER2_STAGES", "Precondition", "Tier2Assessment", "assess_tier2",
           "hybrid_kex_fix"]
