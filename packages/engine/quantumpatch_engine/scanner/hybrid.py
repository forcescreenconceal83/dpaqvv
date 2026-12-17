"""TLS key-exchange group lists: where a configuration pins classical groups only.

Go 1.24+ and OpenSSL 3.5+ offer the hybrid post-quantum group X25519MLKEM768 by default. An explicit list
of groups replaces that default, so a list without a post-quantum group switches it off. That is what this
module finds, in:

- nginx: `ssl_ecdh_curve X25519:prime256v1;` and `ssl_conf_command Groups ...;`
- Go: `CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}`
- OpenSSL configuration files: `Groups = X25519:P-256` (also `Curves =`)

`auto`, an empty list and lists already holding an ML-KEM group are left alone. The fix (Tier 2a) puts
X25519MLKEM768 first and keeps every existing group as the fallback for peers without it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

HYBRID_GROUP = "X25519MLKEM768"

_NGINX_CURVE = re.compile(r"^(?P<indent>[ \t]*)ssl_ecdh_curve[ \t]+(?P<list>[^;#\n]+?)[ \t]*;", re.MULTILINE)
_NGINX_CONF_CMD = re.compile(
    r"^(?P<indent>[ \t]*)ssl_conf_command[ \t]+(?:Groups|Curves)[ \t]+(?P<list>[^;#\n]+?)[ \t]*;", re.MULTILINE | re.IGNORECASE)
_OPENSSL_GROUPS = re.compile(r"^(?P<indent>[ \t]*)(?:Groups|Curves)[ \t]*=[ \t]*(?P<list>[^#\n]+?)[ \t]*$", re.MULTILINE | re.IGNORECASE)
_GO_PREFS = re.compile(r"CurvePreferences\s*(?::|=)\s*\[\](?:(?P<pkg>\w+)\.)?CurveID\s*\{")
_NGINX_PROTOCOLS = re.compile(r"^[ \t]*ssl_protocols[ \t]+([^;#\n]+);", re.MULTILINE)
_GO_MAX12 = re.compile(r"MaxVersion\s*:\s*(?:\w+\.)?Version(?:TLS1[0-2]|SSL30)\b")
_OPENSSL_MAX = re.compile(r"^[ \t]*MaxProtocol[ \t]*=[ \t]*(\S+)", re.MULTILINE | re.IGNORECASE)


@dataclass(frozen=True)
class KexSetting:
    kind: str            # "nginx" | "go" | "openssl"
    line: int            # 1-based line of the setting
    end_line: int
    groups: tuple[str, ...]
    start: int           # character offsets of the list text in the file
    end: int
    separator: str       # ":" for nginx / OpenSSL, ", " for Go
    go_pkg: str = ""     # the crypto/tls package name in Go ("tls", or an import alias)

    @property
    def has_pq(self) -> bool:
        return any("MLKEM" in g.upper() for g in self.groups)

    @property
    def pins_classical(self) -> bool:
        """An explicit, non-empty group list without a post-quantum group."""
        return bool(self.groups) and not self.has_pq and [g.lower() for g in self.groups] != ["auto"]


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def find_kex_settings(text: str, language: str, path: str = "") -> list[KexSetting]:
    """Every explicit TLS key-exchange group list in the file (commented-out lines aren't matched)."""
    out: list[KexSetting] = []
    lower = path.lower()
    if language == "nginx" or (language in {"config", "unknown"} and lower.endswith(".conf")):
        for rx in (_NGINX_CURVE, _NGINX_CONF_CMD):
            for m in rx.finditer(text):
                raw = m.group("list").strip().strip("'\"")
                out.append(KexSetting("nginx", _line_of(text, m.start()), _line_of(text, m.end()),
                                      tuple(g for g in raw.split(":") if g), m.start("list"), m.end("list"), ":"))
    if language == "config" or lower.endswith((".cnf", "openssl.conf")):
        for m in _OPENSSL_GROUPS.finditer(text):
            raw = m.group("list").strip()
            out.append(KexSetting("openssl", _line_of(text, m.start()), _line_of(text, m.start()),
                                  tuple(g.strip() for g in re.split(r"[:,]", raw) if g.strip()),
                                  m.start("list"), m.end("list"), ":"))
    if language == "go":
        for m in _GO_PREFS.finditer(text):
            if _go_commented(text, m.start()):
                continue
            close = text.find("}", m.end())
            if close < 0:
                continue
            body = text[m.end():close]
            groups = tuple(g.strip() for g in body.replace("\n", ",").split(",") if g.strip())
            out.append(KexSetting("go", _line_of(text, m.start()), _line_of(text, close), groups, m.end(), close,
                                  ", ", m.group("pkg") or ""))
    return out


def _go_commented(text: str, offset: int) -> bool:
    line_start = text.rfind("\n", 0, offset) + 1
    return "//" in text[line_start:offset]


def setting_at(text: str, language: str, path: str, line: int) -> KexSetting | None:
    """The group list a finding on `line` refers to."""
    for s in find_kex_settings(text, language, path):
        if s.line <= line <= s.end_line:
            return s
    return None


def tls13_allowed(text: str, setting: KexSetting) -> tuple[bool, str]:
    """X25519MLKEM768 is a TLS 1.3 group: (allowed?, what says so)."""
    if setting.kind == "nginx":
        protocols = _NGINX_PROTOCOLS.findall(text)
        if protocols and not any("TLSv1.3" in p for p in protocols):
            return False, f"ssl_protocols allows only {protocols[-1].strip()}"
        return True, "TLS 1.3 isn't excluded by ssl_protocols" if protocols else "no ssl_protocols limit in this file"
    if setting.kind == "go":
        # The tls.Config literal around the list: from its opening to a little past the list.
        opening = text.rfind("Config{", 0, setting.start)
        region = text[opening if opening >= 0 else max(0, setting.start - 600):setting.end + 600]
        if _GO_MAX12.search(region):
            return False, "MaxVersion is below TLS 1.3"
        return True, "MaxVersion doesn't exclude TLS 1.3"
    m = _OPENSSL_MAX.search(text)
    if m and m.group(1).strip() not in {"TLSv1.3", "None"}:
        return False, f"MaxProtocol = {m.group(1).strip()}"
    return True, "MaxProtocol doesn't exclude TLS 1.3"


def add_hybrid_group(text: str, setting: KexSetting) -> str:
    """The file with X25519MLKEM768 put first in the list (every existing group kept, in order)."""
    if setting.kind == "go":
        pkg = f"{setting.go_pkg}." if setting.go_pkg else ""
        body = text[setting.start:setting.end]
        if "\n" in body.strip("\n") or body.startswith("\n"):
            first = re.search(r"\n([ \t]*)\S", body)
            indent = first.group(1) if first else "\t\t"
            insert = f"\n{indent}{pkg}{HYBRID_GROUP},"
            return text[:setting.start] + insert + text[setting.start:]
        return text[:setting.start] + f"{pkg}{HYBRID_GROUP}, " + text[setting.start:]
    current = text[setting.start:setting.end]
    quote = current[0] if current[:1] in {"'", '"'} else ""
    inner = current.strip("'\"")
    return text[:setting.start] + f"{quote}{HYBRID_GROUP}:{inner}{quote}" + text[setting.end:]
