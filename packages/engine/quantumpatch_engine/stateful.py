# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""Stateful-data classifier: is a "drop-in" algorithm swap really drop-in?

Swapping MD5 for SHA-256, or DES for AES-GCM, compiles fine and still breaks the product when the old
algorithm's output outlives the change: password hashes in a users table, a digest used as a lookup key,
ciphertext in a database, a checksum another system checks. Those findings are Tier-2c in the roadmap
("cross-boundary": never auto-patched, they get a migration plan instead).

`classify_data_impact` reads the code around a finding and answers with a `DataImpact`:

* ``"stored"``: the output is persisted or compared with a value made earlier (password hashes, digests
  saved or looked up, ciphertext decrypted later). Old data stops matching after the swap.
* ``"external"``: another system produces or checks this exact algorithm (S3 Content-MD5, a partner API,
  certificates and signatures other parties verify).
* ``"none"``: nothing made with the old algorithm survives (weak randomness, TLS settings, cache keys and
  ETags that are simply recomputed).
* ``""``: no evidence either way. Callers keep their own default (the codemod still applies its checks).

It is a heuristic over source text, in any language, and errs toward "stored": a missed migration loses
users' logins, an extra review costs a few minutes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from quantumpatch_engine.scanner.rules import PASSWORD_NAME

HASHES = {"MD5", "SHA-1"}
CIPHERS = {"DES", "3DES", "RC4", "Blowfish", "AES-ECB", "AES-128"}
ASYMMETRIC = {"RSA", "RSA-Signature", "ECDSA", "DSA", "Ed25519", "ECDH", "DH", "JWT-RS256", "JWT-ES256"}
NO_STATE = {"Weak-PRNG", "TLS-Legacy", "TLS-1.2"}

PLANS = {
    "password": (
        "Rehash on login: keep verifying the old hash, and when a user signs in successfully store a new "
        "Argon2id (or bcrypt) hash with an algorithm marker and use it from then on. New accounts get the new "
        "hash only. After a set period, force a password reset for accounts never migrated, then remove the "
        "old verification path. Rollback: the old hash stays readable until that last step."
    ),
    "digest": (
        "Dual-write, then switch: add a column (or key) for the SHA-256 value and write both on every change; "
        "backfill it from the original input where that is still available; switch reads and lookups to the "
        "new value; drop the old one once nothing reads it. Rollback: reads go back to the old value until "
        "it is dropped."
    ),
    "ciphertext": (
        "Dual-read: tag new ciphertext with a version prefix and encrypt it with AES-256-GCM; decrypt by "
        "version, falling back to the old cipher for untagged data; re-encrypt stored records in a background "
        "job; remove the fallback once none are left. Rollback: the old cipher stays able to decrypt until "
        "then."
    ),
    "external": (
        "Coordinate with the other side: this exact algorithm is produced or checked by another system. "
        "Keep it where the protocol requires it (it is then an integrity check, not a security control), or "
        "agree on a new algorithm, support both during the switch, and remove the old one when the other side "
        "has moved."
    ),
    "asymmetric": (
        "Plan a staged migration: inventory keys and certificates, add the post-quantum or hybrid algorithm "
        "alongside the current one, roll it out to every party that verifies or decrypts, then retire the old "
        "keys."
    ),
}


@dataclass(frozen=True)
class DataImpact:
    """What swapping this finding's algorithm would do to data that already exists."""

    kind: str                       # "stored" | "external" | "none" | "" (unknown)
    reason: str = ""
    evidence: tuple[str, ...] = field(default_factory=tuple)   # "line 12: db.save(user)", "src/a.py:40: ..."
    plan: str = ""                  # migration steps when kind is "stored" or "external"

    @property
    def blocks_auto_fix(self) -> bool:
        """True when a drop-in swap would break existing data or another system: Tier-2c, never auto-patched."""
        return self.kind in {"stored", "external"}


# ----------------------------------------------------------------------------- patterns

_FUNC_DEF = re.compile(
    r"^\s*(?:"
    r"(?:async\s+)?def\s+(\w+)"                                            # Python, Ruby
    r"|(?:export\s+)?(?:async\s+)?function\s*\*?\s*(\w+)"                  # JS/TS, PHP
    r"|(?:public|private|protected|static|final)?\s*function\s+(\w+)"     # PHP methods
    r"|func\s+(?:\([^)]*\)\s*)?(\w+)"                                      # Go
    r"|(?:override\s+|suspend\s+|private\s+|public\s+|internal\s+)*fun\s+(?:<[^>]*>\s*)?(?:\w+\.)?(\w+)"  # Kotlin
    r"|(?:(?:public|private|protected|internal|static|final|virtual|override|async|synchronized|abstract)\s+)+"
    r"[\w<>\[\],.?\s]*?\b(\w+)\s*\([^;]*$"                                 # Java / C# methods
    r"|(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|\w+\s*=>)"  # JS arrows
    r"|(?:[\w:*&<>]+\s+)+\**(\w+)\s*\([^;]*\)\s*\{?\s*$"                  # C / C++
    r")"
)
_KEYWORDS = {"if", "for", "while", "switch", "catch", "return", "else", "new", "sizeof", "elif", "with"}

_INTEROP = re.compile(
    r"content[-_]?md5|x-amz-|\bs3\b|gravatar|\bwebdav\b|\bntlm\b|apns|cram[-_]?md5|digest[-_]?auth"
    r"|www-authenticate|\bsasl\b|radius|\bsnmp\b",
    re.IGNORECASE,
)
_RECOMPUTED = re.compile(r"\betag\b|if-none-match|cache[-_]?key|\bcache\b|memo|dedupe?|bucket|shard|partition"
                         r"|\bcolor\b|colour|avatar[-_]?(?:color|seed)|placeholder", re.IGNORECASE)
_SQL_HASH = re.compile(r"\b(?:select|insert|update|delete|where|values)\b.*\b(?:md5|sha1|sha)\s*\(", re.IGNORECASE)
# Saving calls. They count only when the value is an argument, so feeding a hash (`h.update(data)`,
# `h.Write(b)`) never matches, while `f.write(digest)` does.
_PERSIST = re.compile(
    r"(?:\.|\b)(?:save|saveAll|insert\w*|upsert|update\w*|execute|exec|query|persist|store|put|set|setex|hset|"
    r"hmset|create|bulk_create|write\w*|setItem)\s*\(",
    re.IGNORECASE,
)
_COMPARE_CALL = re.compile(
    r"\b(?:equals|Equals|equalsIgnoreCase|compare_digest|hash_equals|timingSafeEqual|isEqual|strcmp|strcasecmp|"
    r"memcmp|ConstantTimeCompare|ConstantTimeEquals|FixedTimeEquals|SequenceEqual|Equal|secure_compare|"
    r"compareDigest|safe_str_cmp)\s*\(",
)
_LOOKUP = re.compile(
    r"\b(?:filter|filter_by|find_by\w*|findBy\w*|findOne|find_one|get_or_create|where|exists|lookup|"
    r"getBy\w*|get_by\w*|first_or_create|find)\s*\(|\bwhere\b",
    re.IGNORECASE,
)
_DECRYPT = re.compile(
    r"decrypt|decipher|DECRYPT_MODE|Decryptor|CipherMode\.Decrypt|NewCBCDecrypter|CreateDecryptor|"
    r"EVP_Decrypt|mcrypt_decrypt|openssl_decrypt|\.open\s*\(",
    re.IGNORECASE,
)
_ASSIGN = re.compile(r"^\s*(?:(?:const|let|var|val|final|my|local|auto|\w[\w<>\[\],.?]*)\s+)?"
                     r"([A-Za-z_$][\w$]*(?:(?:\.|->)[A-Za-z_$][\w$]*|\[[^\]]+\])*)\s*(?::=|=)(?!=)")
_COLUMN_NAME = re.compile(r"hash|digest|checksum|fingerprint|signature|token|secret|cipher|encrypted|crypt",
                          re.IGNORECASE)
_RETURN = re.compile(r"^\s*return\b")
_STRING = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`[^`]*`')
# the hash call (and chained .hexdigest() etc.) in key position: `md5(x) => [...]`, `[md5(x)]`, `{h(x).hexdigest(): v}`
_HASH_AS_KEY = re.compile(r"\b(?:md5|sha1|sha)\w*\s*\((?:[^()]|\([^()]*\))*\)(?:\s*\.\s*\w+\s*\((?:[^()]|\([^()]*\))*\))*"
                          r"\s*(?:=>|\]|:(?!:))", re.IGNORECASE)
_SEND = re.compile(r"\b(?:fetch_remote_file|curl_\w+|http_build_query|file_get_contents|fetch|axios\.\w+|"
                   r"requests\.\w+|urlopen|HttpClient|PostAsync|GetAsync|http\.(?:Get|Post|NewRequest)|send|post)\s*\(",
                   re.IGNORECASE)
_ALGO_NAME = re.compile(r"md5|sha-?1|\bdes|3des|tripledes|des_ede|rc4|arc4|arcfour|blowfish|bf_|aes|ecb",
                        re.IGNORECASE)


def _func_name(match: re.Match[str]) -> str | None:
    name = next((g for g in match.groups() if g), None)
    return None if name is None or name in _KEYWORDS else name


def _block(lines: list[str], first: int, last: int) -> tuple[int, int, str | None]:
    """0-based [start, end) of the function around lines first..last (1-based), and its name. Python and
    Ruby by indentation, everything else by braces; at most 150 lines each way. Falls back to a window."""
    target = lines[first - 1]
    target_indent = len(target) - len(target.lstrip())
    start, name = None, None
    for idx in range(first - 1, max(-1, first - 151), -1):
        text = lines[idx]
        m = _FUNC_DEF.match(text)
        if m and _func_name(m) and (idx == first - 1 or len(text) - len(text.lstrip()) < target_indent):
            start, name = idx, _func_name(m)
            break
    if start is None:
        return max(0, first - 21), min(len(lines), last + 20), None
    head = lines[start]
    if head.rstrip().endswith(":") or re.match(r"\s*def\s", head) and "{" not in head:  # Python / Ruby
        indent = len(head) - len(head.lstrip())
        end = start + 1
        while end < len(lines) and end - start < 300:
            text = lines[end]
            if text.strip() and len(text) - len(text.lstrip()) <= indent and not text.strip().startswith(")"):
                if text.strip() != "end":
                    break
                end += 1
                break
            end += 1
        return start, max(end, last), name
    depth, opened, end = 0, False, start
    while end < len(lines) and end - start < 300:
        code = re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', '""', lines[end])
        depth += code.count("{") - code.count("}")
        opened = opened or "{" in code
        end += 1
        if opened and depth <= 0:
            break
    if end <= last:  # braces inside regexes or strings ended the "function" early: use a window instead
        end = min(len(lines), last + 40)
    return start, end, name


def _code(text: str) -> str:
    """The line without string contents (CSS or message text must not decide anything)."""
    return _STRING.sub('""', text)


def _mentions(text: str, name: str) -> list[re.Match[str]]:
    return list(re.finditer(rf"(?<![\w$.]){re.escape(name)}(?![\w$])", text))


def _uses(line: str, name: str) -> str | None:
    """How `line` uses the value `name`: "persisted", "compared", "lookup", or None."""
    if not _mentions(line, name):
        return None
    for call, what in ((_COMPARE_CALL, "compared"), (_LOOKUP, "lookup"), (_PERSIST, "persisted")):
        for m in call.finditer(line):
            if _mentions(line[m.start():], name):
                return what
    if re.search(rf"(?:[=!]==?|<>)\s*{re.escape(name)}\b|(?<![\w$.]){re.escape(name)}\s*(?:[=!]==?|<>)(?!=)", line):
        return "compared"
    if re.search(rf"(?<![\w$.]){re.escape(name)}\s*\.\s*(?:equals|Equals|SequenceEqual|equalsIgnoreCase)\s*\(", line):
        return "compared"
    if re.search(rf"\[\s*{re.escape(name)}\s*\]", line):
        return "lookup"  # used as a key: matched with keys made elsewhere
    return None


def _packed_into(line: str, name: str) -> str | None:
    """`array("sid" => $sid)`, `{"sid": sid}`, `$row['sid'] = $sid`: the container the value is put in."""
    if not _mentions(line, name):
        return None
    am = _ASSIGN.match(line)
    if am and re.search(rf"=>\s*[^,;]*{re.escape(name)}|[:]\s*{re.escape(name)}\b", line[am.end():] or ""):
        return re.split(r"\[|->|\.", am.group(1))[0]
    if am and re.match(rf"\s*{re.escape(name)}\s*;?\s*$", line[am.end():]) and ("[" in am.group(1) or "." in am.group(1)):
        return re.split(r"\[|->|\.", am.group(1))[0]
    if not am and re.search(rf"^\s*[\"']?\w+[\"']?\s*(?:=>|:)\s*[^,;]*{re.escape(name)}", line):
        return "..."  # an entry of a multi-line array/dict literal: the caller finds who opened it
    return None


_STORED_WHY = {
    "persisted": "the result is saved (database, cache, file)",
    "compared": "the result is compared with a value made earlier",
    "lookup": "the result is used to look up existing records",
}


def _stored(reason: str, evidence: list[str], plan: str = "digest") -> DataImpact:
    return DataImpact("stored", reason, tuple(evidence[:5]), PLANS[plan])


# ----------------------------------------------------------------------------- classifier

def classify_data_impact(content: str, *, algorithm: str, language: str | None = None, line_start: int,
                         line_end: int | None = None, file_path: str = "",
                         repo_root: str | Path | None = None) -> DataImpact:
    """Would swapping `algorithm` at `line_start`..`line_end` break existing data or another system?

    Pass `repo_root` to also follow a helper function's callers across the repository (a `digest()` helper
    is harmless on its own; called with a password, its output is a stored password hash)."""
    return _classify(content, algorithm=algorithm, line_start=line_start, line_end=line_end, file_path=file_path,
                     repo_root=repo_root)


def _classify(content: str, *, algorithm: str, line_start: int, line_end: int | None = None, file_path: str = "",
              repo_root: str | Path | None = None, files: dict[str, str] | None = None,
              memo: dict | None = None) -> DataImpact:
    """classify_data_impact, with the repository's file texts already read (`files`, path -> text) and a
    per-scan cache of caller lookups (`memo`), for whole-repository scans."""
    lines = content.splitlines()
    if not 0 < line_start <= len(lines):
        return DataImpact("", "the finding's line is not in the file")
    last = min(max(line_end or line_start, line_start), len(lines))
    flagged = "\n".join(lines[line_start - 1:last])

    if algorithm in NO_STATE:
        what = "random values" if algorithm == "Weak-PRNG" else "a connection setting"
        return DataImpact("none", f"{algorithm} produces {what}: nothing made with it is kept")
    if algorithm in ASYMMETRIC:
        return DataImpact("external", "keys, certificates and signatures are held or verified by other parties",
                          (), PLANS["asymmetric"])
    if algorithm == "Weak-KDF":
        return _stored("a fast hash over a password: those hashes are stored to check logins",
                       [f"line {line_start}: {lines[line_start - 1].strip()[:100]}"], "password")
    if algorithm not in HASHES | CIPHERS:
        return DataImpact("", f"no data-impact rules for {algorithm}")

    start, end, func = _block(lines, line_start, last)
    body = lines[start:end]
    window = "\n".join(lines[max(0, line_start - 4):last + 3])
    near = "\n".join(lines[max(0, line_start - 6):last + 5])
    def ev(idx: int) -> str:
        return f"line {idx + 1}: {lines[idx].strip()[:100]}"

    if algorithm in HASHES:
        # 1. Protocols that fix the algorithm (also when a password goes in: CRAM-MD5, HTTP digest auth).
        m = _INTEROP.search(near + "\n" + (func or ""))
        if m:
            return DataImpact("external", f"a protocol or service fixes this algorithm ({m.group(0)})",
                              (f"line {line_start}: {lines[line_start - 1].strip()[:100]}",), PLANS["external"])
        # 2. Passwords: the classic stored hash (login checks compare against the users table).
        words = re.findall(r"[A-Za-z_]\w*", window)
        pw = next((w for w in words if PASSWORD_NAME.search(w)), None)
        if pw:
            return _stored(f"it hashes a password ({pw}): stored hashes would stop matching at login",
                           [f"line {line_start}: {lines[line_start - 1].strip()[:100]}"], "password")
        # 3. Hash computed inside SQL: compared with stored rows.
        if _SQL_HASH.search(flagged):
            return _stored("the hash is computed in SQL against stored rows", [ev(line_start - 1)])
    else:
        # Ciphers: anything encrypted here and decrypted later is stored (or sent) ciphertext.
        dec = next((i for i, text in enumerate(lines) if _DECRYPT.search(text) and i != line_start - 1), None)
        if dec is not None:
            return _stored("data encrypted with this cipher is decrypted later: existing ciphertext needs the old "
                           "cipher", [ev(dec)], "ciphertext")

    # 4. Follow the result: assigned to a name, then saved / compared / used as a key in the same function.
    plan = "ciphertext" if algorithm in CIPHERS else "digest"
    am = _ASSIGN.match(lines[line_start - 1])
    target = am.group(1) if am else None
    rhs = flagged[am.end():] if am else flagged
    if algorithm in HASHES and _HASH_AS_KEY.search(_code(flagged)) and not _RECOMPUTED.search(_code(flagged)):
        return _stored("the digest is a key, matched with keys made elsewhere", [ev(line_start - 1)], plan)
    algo_at = _ALGO_NAME.search(rhs)
    if algo_at and not _RECOMPUTED.search(_code(flagged)):  # the hash used directly: `db.save(md5(x))`, `md5(p) == h`
        for what, pattern in (("compared", _COMPARE_CALL), ("lookup", _LOOKUP), ("persisted", _PERSIST)):
            # the call must wrap the hash (start before it): `.update(code)` after createHash('sha1') feeds it
            if any(m.start() < algo_at.start() for m in pattern.finditer(rhs)):
                return _stored(f"{_STORED_WHY[what]} on the same line", [ev(line_start - 1)], plan)
        if re.search(r"[=!]==?|<>", rhs):
            return _stored(f"{_STORED_WHY['compared']} on the same line", [ev(line_start - 1)], plan)
    if target:
        if ("." in target or "[" in target or "->" in target) and _COLUMN_NAME.search(target):
            return _stored(f"the result is kept in a field ({target})", [ev(line_start - 1)], plan)
        if _RECOMPUTED.search(target) or (re.search(r"unique_id|prefix", target, re.IGNORECASE)
                                          and "cache" in (file_path + (func or "")).lower()):
            return DataImpact("none", f"the result ({target}) is a cache key or ETag: old values are just recomputed")
        simple = re.split(r"\.|->|\[", target)[-1].rstrip("]") if "[" not in target else target
        holders = {re.split(r"\[|->|\.", target)[0]} if ("[" in target or "->" in target) else set()
        holders.discard("$this")
        for offset, text in enumerate(body):
            idx = start + offset
            if idx < last:
                continue
            holder = _packed_into(text, simple)
            if holder == "...":  # find the assignment that opened this literal: `$searcharray = array(`
                opener = next((_ASSIGN.match(lines[j]) for j in range(idx - 1, max(start, idx - 30) - 1, -1)
                               if _ASSIGN.match(lines[j]) and re.search(r"(?:array\s*\(|[\[{(])\s*$", lines[j])), None)
                holder = re.split(r"\[|->|\.", opener.group(1))[0] if opener else None
            if holder:
                holders.add(holder)
            for h in holders:  # the container goes to the database or another service
                if _mentions(text, h) and _SEND.search(text):
                    return DataImpact("external", f"the result is sent to another service ({ev(idx)})",
                                      (ev(line_start - 1), ev(idx)), PLANS["external"])
                if _mentions(text, h) and _PERSIST.search(text):
                    return _stored(f"the result is saved with {h}", [ev(line_start - 1), ev(idx)], plan)
            what = _uses(text, simple)
            if what:
                if _RECOMPUTED.search(_code(text)):
                    return DataImpact("none", f"the result goes to a cache or ETag ({ev(idx)})")
                return _stored(f"{_STORED_WHY[what]} ({simple})", [ev(line_start - 1), ev(idx)], plan)
            if _RETURN.match(text) and _mentions(text, simple):
                break  # returned: the callers decide (below)

    # 5. A helper that returns the value: look at how the repository calls it.
    returned = _RETURN.match(lines[line_start - 1]) or (target and any(
        _RETURN.match(t) and _mentions(t, re.split(r"\.|->", target)[-1]) for t in body))
    if returned and func and repo_root is not None:
        key = (str(repo_root), func)
        if memo is not None and key in memo:
            found = memo[key]
        else:
            found = _caller_evidence(Path(repo_root), func, file_path, files)
            if memo is not None:
                memo[key] = found
        if found:
            kind, why, where = found
            return _stored(f"{func}() is called {why} ({where})", [ev(line_start - 1), where],
                           "password" if kind == "password" else plan)

    if _RECOMPUTED.search(_code(window)):
        return DataImpact("none", "a cache key, ETag or display value: old values are just recomputed")
    return DataImpact("", "no sign that the output is stored, compared or sent elsewhere")


def _repo_texts(root: Path):
    from quantumpatch_engine.scanner.engine import (  # the engine imports us
        _read_text,
        iter_source_files,
    )

    for path, _lang in iter_source_files(root):
        yield path.relative_to(root).as_posix(), _read_text(path)


def _caller_evidence(root: Path, func: str, self_path: str,
                     files: dict[str, str] | None = None) -> tuple[str, str, str] | None:
    """The first call of `func(...)` elsewhere whose context stores or compares its result, or passes a password."""
    call = re.compile(rf"(?<![\w$.]){re.escape(func)}\s*\(|[.>:]{re.escape(func)}\s*\(")
    checked = 0
    for rel, text in (files.items() if files is not None else _repo_texts(root)):
        if not text or func not in text:
            continue
        file_lines = text.splitlines()
        for no, line in enumerate(file_lines, start=1):
            m = call.search(line)
            if not m or _FUNC_DEF.match(line):
                continue
            checked += 1
            if any(PASSWORD_NAME.search(w) for w in re.findall(r"[A-Za-z_]\w*", line[m.end():])):
                return "password", "with a password", f"{rel}:{no}"
            am = _ASSIGN.match(line)
            rhs = line[am.end():] if am else line
            if _COMPARE_CALL.search(rhs) or re.search(r"[=!]==?|<>", rhs):
                return "compared", "and its result compared", f"{rel}:{no}"
            if _PERSIST.search(rhs) or _LOOKUP.search(rhs):
                return "stored", "and its result saved or looked up", f"{rel}:{no}"
            if am:
                name = re.split(r"\.|->", am.group(1))[-1]
                for text2 in file_lines[no:no + 15]:
                    what = _uses(text2, name)
                    if what:
                        return what, f"and its result {what}", f"{rel}:{no}"
            if checked > 200:
                return None
    return None
