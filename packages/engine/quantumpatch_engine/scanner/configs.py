# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Structured configuration parsers for nginx, Terraform (HCL), and Kubernetes / Helm YAML.

Runs with zero extra dependencies beyond stdlib and PyYAML. Gives structured, line-accurate findings
(detector="ast") and quiets noisy regex rules on safe configurations such as negated OpenSSL cipher
exclusions (`ssl_ciphers HIGH:!RC4:!MD5:!3DES;`), TLS 1.2+1.3 protocol lists, or TLS 1.2 minimum
floors.
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field
from typing import Any

import yaml

# Fast whole-file prefilters so unrelated configs/YAML files return immediately.
_NGINX_PREFILTER = re.compile(
    r"\b(?:ssl_protocols|ssl_ciphers|ssl_ecdh_curve|ssl_dhparam)\b", re.IGNORECASE
)
_TF_PREFILTER = re.compile(
    r"\b(?:ssl_policy|minimum_protocol_version|min_tls_version|minimum_tls_version|"
    r"security_policy|tls_security_policy|customer_master_key_spec|key_spec|key_type|"
    r"tls_private_key|custom_features|google_kms_crypto_key|azurerm_key_vault_key)\b",
    re.IGNORECASE,
)
_K8S_PREFILTER = re.compile(
    r"\b(?:apiVersion|ssl-protocols|ssl-ciphers|privateKey|minVersion|maxVersion|"
    r"minProtocolVersion|maxProtocolVersion|cipherSuites|TLSOption|Certificate)\b",
    re.IGNORECASE,
)

_LEGACY_PROTO_TOKENS = {"SSLV2", "SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1"}
_CLASSICAL_CURVES = {
    "PRIME256V1", "SECP256R1", "SECP384R1", "SECP521R1", "SECP256K1",
    "P-256", "P-384", "P-521", "X25519", "X448",
}

_TF_LEGACY_MIN_TLS = {
    "SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1", "TLS_1_0", "TLS_1_1", "TLS1_0", "TLS1_1",
    "TLS10", "TLS11", "TLSV1_2016", "TLSV1.1_2016", "1.0", "1.1",
}
_TF_TLS12_ONLY_PROFILES = {"TLSV1.2_2018", "TLSV1.2_2019"}
_TF_SAFE_MIN_TLS = {"TLS_1_2", "TLS1_2", "TLS12", "TLSV1.2", "TLSV1.2_2021", "TLS_1_3", "TLS1_3", "TLS13", "TLSV1.3"}
_TF_TLS_MIN_ATTRS = {
    "minimum_protocol_version", "security_policy", "tls_security_policy",
    "min_tls_version", "minimum_tls_version",
}

_K8S_LEGACY_VERSIONS = {"VERSIONTLS10", "VERSIONTLS11", "TLSV1_0", "TLSV1_1", "TLSV1.0", "TLSV1.1", "TLSV1", "SSLV3"}
_K8S_TLS12_VERSIONS = {"VERSIONTLS12", "TLSV1_2", "TLSV1.2"}


@dataclass
class ConfigAnalysis:
    hits: list[tuple[int, int, str, str, str]] = field(default_factory=list)
    quiet: list[tuple[int, int, frozenset[str] | None, str]] = field(default_factory=list)
    line_starts: list[int] = field(default_factory=list)
    line_ends: list[int] = field(default_factory=list)

    def quiet_reason(self, line: int, col: int, line_text: str, algorithm: str) -> str | None:
        if not self.quiet or not 0 < line <= len(self.line_starts):
            return None
        pos = self.line_starts[line - 1] + len(line_text[:col].encode("utf-8", "replace"))
        for start, end, algos, why in self.quiet:
            if start <= pos < end and (algos is None or algorithm in algos):
                return why
        return None


def _build_analysis(text: str) -> ConfigAnalysis:
    starts: list[int] = []
    ends: list[int] = []
    pos = 0
    for line in text.splitlines(keepends=True):
        b = len(line.encode("utf-8", "replace"))
        starts.append(pos)
        ends.append(pos + b)
        pos += b
    return ConfigAnalysis(line_starts=starts, line_ends=ends)


def _add_hit(out: ConfigAnalysis, seen: set[tuple[int, str]], line: int, end_line: int,
             algorithm: str, rule_id: str, matched: str) -> None:
    if (line, algorithm) in seen:
        return
    seen.add((line, algorithm))
    out.hits.append((line, end_line, algorithm, rule_id, matched.strip()[:160]))


def _quiet_lines(out: ConfigAnalysis, start_line: int, end_line: int, why: str,
                 algos: frozenset[str] | None = None) -> None:
    if not out.line_starts:
        return
    lo = max(1, start_line)
    hi = min(len(out.line_starts), max(start_line, end_line))
    out.quiet.append((out.line_starts[lo - 1], out.line_ends[hi - 1], algos, why))


def analyze(text: str, path: str, language: str) -> ConfigAnalysis | None:
    """Analyse an nginx, Terraform (HCL), or Kubernetes/Helm YAML config file."""
    if language in {"nginx", "config"}:
        if not _NGINX_PREFILTER.search(text):
            return None
        return _analyze_nginx(text)
    if language == "terraform":
        if not _TF_PREFILTER.search(text):
            return None
        return _analyze_terraform(text)
    if language == "yaml":
        if not _K8S_PREFILTER.search(text):
            return None
        return _analyze_k8s_yaml(text)
    return None


# --------------------------------------------------------------------------- shared TLS/cipher helpers

def _classify_ssl_protocols(tokens: list[str]) -> tuple[str | None, bool]:
    """Return (algorithm_or_none, is_safe_tls13_capable) for an nginx/ingress ssl_protocols list."""
    upper = {t.strip("\"'").upper() for t in tokens if t.strip("\"'")}
    if not upper:
        return None, False
    if upper & _LEGACY_PROTO_TOKENS:
        return "TLS-Legacy", False
    if "TLSV1.3" in upper:
        return None, True
    if "TLSV1.2" in upper:
        return "TLS-1.2", False
    return None, False


def _weak_openssl_ciphers(spec: str) -> list[str]:
    """OpenSSL cipher string: ignore negated entries (`!RC4`, `-MD5`), return enabled weak algos."""
    out: list[str] = []
    for raw in re.split(r"[:,\s]+", spec.strip("\"'")):
        tok = raw.strip()
        if not tok or tok[0] in {"!", "-", "+"}:
            continue
        u = tok.upper()
        if "RC4" in u:
            out.append("RC4")
        elif "3DES" in u or "DES-CBC3" in u:
            out.append("3DES")
        elif u == "DES" or "DES-CBC" in u or "EXP-DES" in u:
            out.append("DES")
        elif "MD5" in u:
            out.append("MD5")
        elif u in {"NULL", "ENULL", "ANULL", "EXPORT", "EXP"} or u.startswith(("EXP-", "NULL-")):
            out.append("RC4")
    return list(dict.fromkeys(out))


def _weak_iana_cipher_suite(suite: str) -> str | None:
    u = suite.strip().upper()
    if "RC4" in u:
        return "RC4"
    if "3DES" in u or "DES_CBC3" in u:
        return "3DES"
    if "_DES_" in u or u.startswith("DES_"):
        return "DES"
    if u.endswith("_MD5") or "_MD5_" in u:
        return "MD5"
    return None


# --------------------------------------------------------------------------- nginx

def _iter_nginx_directives(text: str) -> list[tuple[int, int, str, list[str], str, int, int]]:
    """Parse nginx statements into (start_line, end_line, name, args, raw_text, start_char, end_char).
    Line numbers follow str.splitlines(), like the rest of the engine (form feeds, CR-only endings)."""
    starts = [0]
    for line in text.splitlines(keepends=True):
        starts.append(starts[-1] + len(line))

    def line_of(idx: int) -> int:
        return bisect.bisect_right(starts, idx) if idx < len(text) else max(1, len(starts) - 1)

    directives: list[tuple[int, int, str, list[str], str, int, int]] = []
    buf: list[str] = []
    start_idx = 0
    in_quote: str | None = None
    in_comment = False

    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in "\n\r":  # a comment runs to the end of the line (nginx: LF; CR for old Mac files)
            in_comment = False
            if buf:
                buf.append(" ")
            i += 1
            continue
        if in_comment:
            i += 1
            continue
        if in_quote:
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch == "#":
            in_comment = True
            i += 1
            continue
        if ch in {"'", '"'}:
            if not buf:
                start_idx = i
            in_quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch in {"{", "}"}:
            buf.clear()
            i += 1
            continue
        if ch == ";":
            raw = "".join(buf).strip()
            if raw:
                toks = [t.strip("\"'") for t in re.findall(r'"[^"]*"|\'[^\']*\'|\S+', raw)]
                if toks:
                    directives.append((line_of(start_idx), line_of(i), toks[0].lower(), toks[1:], raw + ";",
                                       start_idx, i + 1))
            buf.clear()
            i += 1
            continue
        if not ch.isspace() and not buf:
            start_idx = i
        if buf or not ch.isspace():
            buf.append(ch)
        i += 1
    return directives


def _analyze_nginx(text: str) -> ConfigAnalysis:
    out = _build_analysis(text)
    seen: set[tuple[int, str]] = set()

    def quiet(start: int, end: int, why: str, algos: frozenset[str] | None = None) -> None:
        """Only this directive (`ssl_protocols ...;`), not others sharing its line."""
        b0 = len(text[:start].encode("utf-8", "replace"))
        out.quiet.append((b0, b0 + len(text[start:end].encode("utf-8", "replace")), algos, why))

    for start_ln, end_ln, name, args, raw, c0, c1 in _iter_nginx_directives(text):
        if name == "ssl_protocols" and args:
            algo, is_safe = _classify_ssl_protocols(args)
            if algo:
                _add_hit(out, seen, start_ln, end_ln, algo, "config.nginx.ssl_protocols", raw)
            elif is_safe:
                quiet(c0, c1, "nginx ssl_protocols allows TLS 1.3")
        elif name == "ssl_ciphers" and args:
            spec = " ".join(args)
            weak = _weak_openssl_ciphers(spec)
            if weak:
                for algo in weak:
                    _add_hit(out, seen, start_ln, end_ln, algo, "config.nginx.ssl_ciphers", raw)
                if "RC4" not in weak:  # the regex reports any weak cipher string as RC4
                    quiet(c0, c1, "nginx ssl_ciphers enables no RC4 suite", frozenset({"RC4"}))
            else:
                quiet(c0, c1, "nginx ssl_ciphers only negates weak ciphers")
        elif name == "ssl_ecdh_curve" and args:
            curves = [c.strip().upper() for a in args for c in a.split(":") if c.strip()]
            if any("MLKEM" in c or "KYBER" in c for c in curves):
                quiet(c0, c1, "nginx ssl_ecdh_curve includes PQC hybrid group")
            elif any(c in _CLASSICAL_CURVES for c in curves):
                _add_hit(out, seen, start_ln, end_ln, "ECDH", "config.nginx.ssl_ecdh_curve", raw)
        elif name == "ssl_dhparam" and args:
            _add_hit(out, seen, start_ln, end_ln, "DH", "config.nginx.ssl_dhparam", raw)
    out.hits.sort()
    return out


# --------------------------------------------------------------------------- Terraform / HCL

def _strip_hcl_comments(text: str) -> str:
    """Replace HCL `#`, `//`, and `/* ... */` comments with spaces, preserving every newline."""
    out: list[str] = []
    i, n = 0, len(text)
    in_str = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "#" or (ch == "/" and i + 1 < n and text[i + 1] == "/"):
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


_HCL_RESOURCE_RE = re.compile(r'^\s*(?:resource|data|ephemeral)\s+"([^"]+)"\s+"[^"]*"')
# every `key = "value"` on the line: also inside a one-line block (resource "x" "y" { algorithm = "RSA" })
_HCL_ASSIGN_STR_RE = re.compile(r'(?:^|[{\s;,])([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([^"]+)"')


def _classify_elb_policy(val: str) -> tuple[str | None, bool]:
    u = val.strip().upper()
    if not u.startswith("ELBSECURITYPOLICY-"):
        return None, False
    if "TLS13-1-0" in u or "TLS13-1-1" in u:  # TLS 1.3 offered, but 1.0 / 1.1 still allowed
        return "TLS-Legacy", False
    if "TLS13" in u:
        return None, True
    if any(tok in u for tok in ("2015-", "2016-08", "TLS-1-0", "TLS-1-1", "FS-2018-06", "FS-1-1")):
        return "TLS-Legacy", False
    if "TLS-1-2" in u or "FS-1-2" in u:
        return "TLS-1.2", False
    return None, False


def _analyze_terraform(text: str) -> ConfigAnalysis:
    out = _build_analysis(text)
    seen: set[tuple[int, str]] = set()
    clean = _strip_hcl_comments(text)
    raw_lines = text.splitlines()

    # Track enclosing resource type via brace depth
    block_stack: list[tuple[int, str]] = []  # (brace_depth_entered, resource_type)
    depth = 0
    in_custom_features = False

    for lineno, line in enumerate(clean.splitlines(), start=1):
        res_m = _HCL_RESOURCE_RE.match(line)
        if res_m and "{" in line:
            block_stack.append((depth + 1, res_m.group(1)))

        current_resource = block_stack[-1][1] if block_stack else ""
        raw_line = raw_lines[lineno - 1].strip() if lineno <= len(raw_lines) else line.strip()

        if re.match(r"^\s*custom_features\s*=\s*\[", line):
            in_custom_features = True
        if in_custom_features:
            for item in re.findall(r'"([^"]+)"', line):
                algo = _weak_iana_cipher_suite(item)
                if algo:
                    _add_hit(out, seen, lineno, lineno, algo, "config.tf.custom_features", raw_line)
            if "]" in line:
                in_custom_features = False

        for am in _HCL_ASSIGN_STR_RE.finditer(line):
            key, val = am.group(1).lower(), am.group(2).strip()
            uval = val.upper()
            if key == "ssl_policy":
                algo, is_safe = _classify_elb_policy(val)
                if algo:
                    _add_hit(out, seen, lineno, lineno, algo, "config.tf.tls_policy", raw_line)
                elif is_safe:
                    _quiet_lines(out, lineno, lineno, "Terraform TLS 1.3 ELB security policy")
            elif key in _TF_TLS_MIN_ATTRS:
                if uval in _TF_LEGACY_MIN_TLS or uval.startswith("POLICY-MIN-TLS-1-0"):
                    _add_hit(out, seen, lineno, lineno, "TLS-Legacy", "config.tf.min_tls", raw_line)
                elif uval in _TF_TLS12_ONLY_PROFILES:
                    _add_hit(out, seen, lineno, lineno, "TLS-1.2", "config.tf.min_tls", raw_line)
                elif uval in _TF_SAFE_MIN_TLS or uval.startswith(("POLICY-MIN-TLS-1-2", "TLS_1_2")):
                    _quiet_lines(out, lineno, lineno, "Terraform minimum TLS 1.2+ floor")
            elif key in {"customer_master_key_spec", "key_spec"}:
                if uval.startswith("RSA_"):
                    _add_hit(out, seen, lineno, lineno, "RSA", "config.tf.kms_key_spec", raw_line)
                elif uval.startswith("ECC_"):
                    _add_hit(out, seen, lineno, lineno, "ECDSA", "config.tf.kms_key_spec", raw_line)
            elif key == "algorithm" and current_resource == "tls_private_key":
                algo = {"RSA": "RSA", "ECDSA": "ECDSA", "ED25519": "Ed25519"}.get(uval)
                if algo:
                    _add_hit(out, seen, lineno, lineno, algo, "config.tf.tls_private_key", raw_line)
            elif key == "algorithm" and current_resource.startswith("google_kms_crypto_key"):
                if uval.startswith("RSA_SIGN_"):
                    _add_hit(out, seen, lineno, lineno, "RSA-Signature", "config.tf.kms_key_spec", raw_line)
                elif uval.startswith("RSA_DECRYPT_"):
                    _add_hit(out, seen, lineno, lineno, "RSA", "config.tf.kms_key_spec", raw_line)
                elif uval.startswith("EC_SIGN_ED25519"):
                    _add_hit(out, seen, lineno, lineno, "Ed25519", "config.tf.kms_key_spec", raw_line)
                elif uval.startswith("EC_SIGN_"):
                    _add_hit(out, seen, lineno, lineno, "ECDSA", "config.tf.kms_key_spec", raw_line)
            elif key == "key_type" and current_resource == "azurerm_key_vault_key":
                if uval in {"RSA", "RSA-HSM"}:
                    _add_hit(out, seen, lineno, lineno, "RSA", "config.tf.key_vault_key", raw_line)
                elif uval in {"EC", "EC-HSM"}:
                    _add_hit(out, seen, lineno, lineno, "ECDSA", "config.tf.key_vault_key", raw_line)

        # Update brace depth (ignoring strings on this line)
        no_str = re.sub(r'"(?:\\.|[^"\\])*"', '""', line)
        depth += no_str.count("{") - no_str.count("}")
        while block_stack and depth < block_stack[-1][0]:
            block_stack.pop()

    out.hits.sort()
    return out


# --------------------------------------------------------------------------- Kubernetes / Helm YAML

_HELM_EXPR_RE = re.compile(r"\{\{-?.*?-?\}\}")


def _sanitize_helm(text: str) -> str:
    """Replace Helm `{{ ... }}` directives on the same line so PyYAML can compose the template."""
    out: list[str] = []
    for line in text.splitlines():
        stripped = line.lstrip()
        if stripped.startswith("{{") and stripped.endswith("}}"):
            # Control-flow line (`{{- if ... }}`, `{{- end }}`): blank it out keeping line count.
            out.append("")
        else:
            out.append(_HELM_EXPR_RE.sub("helm_placeholder", line))
    return "\n".join(out) + ("\n" if text.endswith("\n") else "")


_YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)  # libyaml when available: ~10x faster
_K8S_KEYS = re.compile(r"^apiVersion\s*:.*^kind\s*:|^kind\s*:.*^apiVersion\s*:", re.MULTILINE | re.DOTALL)
_MAX_YAML_DEPTH = 64
_MAX_YAML_NODES = 200_000


def _compose_yaml_docs(text: str) -> list[Any]:
    """Compose (not construct) the documents. Deeply nested input raises RecursionError in PyYAML's
    composer: treated like a parse error."""
    for candidate in (text, _sanitize_helm(text) if "{{" in text else None):
        if candidate is None:
            continue
        try:
            return [d for d in yaml.compose_all(candidate, Loader=_YAML_LOADER) if d is not None]
        except (yaml.YAMLError, RecursionError):
            continue
    return []


def _mapping_dict(node: Any) -> dict[str, tuple[Any, Any]]:
    if not isinstance(node, yaml.MappingNode):
        return {}
    out: dict[str, tuple[Any, Any]] = {}
    for k, v in node.value:
        if isinstance(k, yaml.ScalarNode):
            out[str(k.value)] = (k, v)
    return out


def _scalar_str(node: Any) -> str | None:
    return str(node.value) if isinstance(node, yaml.ScalarNode) else None


def _analyze_k8s_yaml(text: str) -> ConfigAnalysis | None:
    if not _K8S_KEYS.search(text):  # Kubernetes manifests have top-level apiVersion and kind
        return None
    docs = _compose_yaml_docs(text)
    if not docs:
        return None
    out = _build_analysis(text)
    seen: set[tuple[int, str]] = set()
    raw_lines = text.splitlines()
    found_k8s = False

    def line_snippet(ln: int) -> str:
        return raw_lines[ln - 1].strip() if 0 < ln <= len(raw_lines) else ""

    def walk(node: Any, path: tuple[str, ...], kind: str, stack: list) -> None:
        """One level: report what this mapping holds and push its children (iterative, see below)."""
        if isinstance(node, yaml.MappingNode):
            for k, v in node.value:
                if not isinstance(k, yaml.ScalarNode):
                    continue
                key = str(k.value)
                kl = key.lower()
                subpath = (*path, key)

                # 1. cert-manager Certificate / Issuer privateKey.algorithm
                if kl == "algorithm" and len(path) >= 1 and path[-1] == "privateKey":
                    val = _scalar_str(v)
                    if val:
                        algo = {"RSA": "RSA", "ECDSA": "ECDSA", "ED25519": "Ed25519"}.get(val.strip().upper())
                        if algo:
                            ln = v.start_mark.line + 1
                            _add_hit(out, seen, ln, ln, algo, "config.k8s.cert_manager", line_snippet(ln))

                # 2. Ingress / ingress-nginx ConfigMap ssl-protocols and ssl-ciphers
                elif kl in {"ssl-protocols", "nginx.ingress.kubernetes.io/ssl-protocols"}:
                    val = _scalar_str(v)
                    if val:
                        ln = v.start_mark.line + 1
                        algo, is_safe = _classify_ssl_protocols(val.split())
                        if algo:
                            _add_hit(out, seen, ln, ln, algo, "config.k8s.ssl_protocols", line_snippet(ln))
                        elif is_safe:
                            _quiet_lines(out, ln, ln, "Kubernetes ssl-protocols allows TLS 1.3")
                elif kl in {"ssl-ciphers", "nginx.ingress.kubernetes.io/ssl-ciphers"}:
                    val = _scalar_str(v)
                    if val:
                        ln = v.start_mark.line + 1
                        weak = _weak_openssl_ciphers(val)
                        if weak:
                            for algo in weak:
                                _add_hit(out, seen, ln, ln, algo, "config.k8s.ssl_ciphers", line_snippet(ln))
                        else:
                            _quiet_lines(out, ln, ln, "Kubernetes ssl-ciphers only negates weak ciphers")

                # 3. Traefik TLSOption / Istio Gateway minVersion & maxVersion
                elif kl in {"minversion", "minprotocolversion"}:
                    val = _scalar_str(v)
                    if val:
                        ln = v.start_mark.line + 1
                        u = val.strip().upper()
                        if u in _K8S_LEGACY_VERSIONS:
                            _add_hit(out, seen, ln, ln, "TLS-Legacy", "config.k8s.tls_version", line_snippet(ln))
                        elif u in _K8S_TLS12_VERSIONS or "13" in u or "1_3" in u or "1.3" in u:
                            _quiet_lines(out, ln, ln, "Kubernetes TLS minVersion 1.2+ floor")
                elif kl in {"maxversion", "maxprotocolversion"}:
                    val = _scalar_str(v)
                    if val:
                        ln = v.start_mark.line + 1
                        if val.strip().upper() in _K8S_TLS12_VERSIONS:
                            _add_hit(out, seen, ln, ln, "TLS-1.2", "config.k8s.tls_version", line_snippet(ln))

                # 4. Traefik / Istio cipherSuites sequence
                elif kl == "ciphersuites" and isinstance(v, yaml.SequenceNode):
                    for item in v.value:
                        sval = _scalar_str(item)
                        if sval:
                            algo = _weak_iana_cipher_suite(sval)
                            if algo:
                                ln = item.start_mark.line + 1
                                _add_hit(out, seen, ln, ln, algo, "config.k8s.cipher_suites", line_snippet(ln))
                    continue

                stack.append((v, subpath))
        elif isinstance(node, yaml.SequenceNode):
            for item in node.value:
                stack.append((item, path))

    for doc in docs:
        top = _mapping_dict(doc)
        if "apiVersion" not in top or "kind" not in top:
            continue  # Not a Kubernetes manifest: leave non-K8s YAML alone
        found_k8s = True
        kind = _scalar_str(top["kind"][1]) or ""
        # Iterative, each node once: aliases share nodes, so a recursive walk can loop (`&a` inside itself)
        # or grow exponentially (billion laughs).
        stack: list[tuple[Any, tuple[str, ...]]] = [(doc, ())]
        visited: set[int] = set()
        while stack and len(visited) < _MAX_YAML_NODES:
            node, path = stack.pop()
            if id(node) in visited or len(path) > _MAX_YAML_DEPTH:
                continue
            visited.add(id(node))
            walk(node, path, kind, stack)

    if not found_k8s:
        return None
    out.hits.sort()
    return out
