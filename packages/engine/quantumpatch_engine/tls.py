# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
"""Live TLS Probe: TLS version, cipher, cert algorithm + PQC hybrid support (zero DB dependency)."""

from __future__ import annotations

import asyncio
import ipaddress
import os
import re
import socket
import ssl
import struct
import time
import warnings
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

TIMEOUT_S = 5.0          # classic + PQC probes
LEGACY_TIMEOUT_S = 4.0   # legacy-version probes
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$")

GROUPS = {
    0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00", 0x001D: "x25519", 0x0017: "secp256r1", 0x0018: "secp384r1",
    0x0019: "secp521r1", 0x001E: "x448", 0x0100: "ffdhe2048",
}
PQC_GROUPS = {0x11EC, 0x11EB, 0x11ED, 0x6399}
HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

CERT_KEY_OIDS = [
    (bytes.fromhex("608648016503040311"), "ML-DSA-44"),
    (bytes.fromhex("608648016503040312"), "ML-DSA-65"),
    (bytes.fromhex("608648016503040313"), "ML-DSA-87"),
    (bytes.fromhex("2A864886F70D010101"), "RSA"),
    (bytes.fromhex("2A864886F70D01010A"), "RSA-PSS"),
    (bytes.fromhex("2A8648CE3D0201"), "ECDSA"),
    (bytes.fromhex("2B6570"), "Ed25519"),
    (bytes.fromhex("2B6571"), "Ed448"),
]
CURVE_OIDS = {
    bytes.fromhex("2A8648CE3D030107"): "P-256",
    bytes.fromhex("2B81040022"): "P-384",
    bytes.fromhex("2B81040023"): "P-521",
}


class TLSProbeError(Exception):
    def __init__(self, detail: str, code: str = "TLS_PROBE_ERROR") -> None:
        super().__init__(detail)
        self.detail = detail
        self.code = code


def _cert_algo(der: bytes | None) -> str | None:
    if not der:
        return None
    for oid, name in CERT_KEY_OIDS:
        if (b"\x06" + bytes([len(oid)]) + oid) in der:
            if name == "ECDSA":
                for coid, curve in CURVE_OIDS.items():
                    if (b"\x06" + bytes([len(coid)]) + coid) in der:
                        return f"ECDSA {curve}"
            if name == "RSA":
                m = re.search(rb"\x02\x82(..)\x00", der, re.S)
                if m:
                    bits = (struct.unpack(">H", m.group(1))[0] - 1) * 8
                    if bits in (1024, 2048, 3072, 4096, 8192):
                        return f"RSA-{bits}"
            return name
    return "unknown"


SIG_OIDS = {
    "2a864886f70d010105": "sha1WithRSAEncryption", "2a864886f70d01010b": "sha256WithRSAEncryption",
    "2a864886f70d01010c": "sha384WithRSAEncryption", "2a864886f70d01010d": "sha512WithRSAEncryption",
    "2a864886f70d01010a": "RSASSA-PSS", "2a864886f70d010104": "md5WithRSAEncryption",
    "2a8648ce3d040302": "ecdsa-with-SHA256", "2a8648ce3d040303": "ecdsa-with-SHA384",
    "2a8648ce3d040304": "ecdsa-with-SHA512", "2a8648ce3d0401": "ecdsa-with-SHA1",
    "2b6570": "Ed25519", "2b6571": "Ed448",
    "608648016503040311": "ML-DSA-44", "608648016503040312": "ML-DSA-65", "608648016503040313": "ML-DSA-87",
}
NAME_OIDS = {"550403": "CN", "55040a": "O", "55040b": "OU", "550406": "C"}


def _der_tlv(buf: bytes, pos: int) -> tuple[int, int, int]:
    tag = buf[pos]
    ln = buf[pos + 1]
    pos += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(buf[pos:pos + n], "big")
        pos += n
    return tag, pos, pos + ln


def _der_children(buf: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    out = []
    while start < end:
        t, s, e = _der_tlv(buf, start)
        out.append((t, s, e))
        start = e
    return out


def _der_time(buf: bytes, tag: int, s: int, e: int) -> datetime | None:
    txt = buf[s:e].decode("ascii").rstrip("Z")
    fmt = "%y%m%d%H%M%S" if tag == 0x17 else "%Y%m%d%H%M%S"
    try:
        return datetime.strptime(txt[:12 if tag == 0x17 else 14], fmt).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _der_name(buf: bytes, s: int, e: int) -> dict[str, str]:
    out: dict[str, str] = {}
    for _t, rs, re_ in _der_children(buf, s, e):
        for _t2, as_, ae in _der_children(buf, rs, re_):
            kids = _der_children(buf, as_, ae)
            if len(kids) >= 2:
                key = NAME_OIDS.get(buf[kids[0][1]:kids[0][2]].hex())
                if key and key not in out:
                    out[key] = buf[kids[1][1]:kids[1][2]].decode("utf-8", "replace")
    return out


def _cert_details(der: bytes | None) -> dict[str, Any]:
    if not der:
        return {}
    _t, cs, ce = _der_tlv(der, 0)
    cert_kids = _der_children(der, cs, ce)
    tbs = _der_children(der, cert_kids[0][1], cert_kids[0][2])
    if tbs and tbs[0][0] == 0xA0:
        tbs = tbs[1:]
    _serial, _sig, issuer, validity, subject, spki = tbs[:6]
    out: dict[str, Any] = {}
    sig_alg = _der_children(der, cert_kids[1][1], cert_kids[1][2])
    if sig_alg:
        oid = der[sig_alg[0][1]:sig_alg[0][2]].hex()
        out["signature_algorithm"] = SIG_OIDS.get(oid, oid)
    nb, na = _der_children(der, validity[1], validity[2])[:2]
    not_before, not_after = _der_time(der, *nb), _der_time(der, *na)
    if not_after:
        now = datetime.now(timezone.utc)
        out["not_before"] = not_before.isoformat() if not_before else None
        out["not_after"] = not_after.isoformat()
        out["days_to_expiry"] = (not_after - now).days if not_after >= now else -((now - not_after).days + 1)
        out["expired"] = not_after < now
    subj, iss = _der_name(der, subject[1], subject[2]), _der_name(der, issuer[1], issuer[2])
    out["subject_cn"] = subj.get("CN")
    out["issuer_cn"] = iss.get("CN")
    out["issuer_org"] = iss.get("O")
    out["self_signed"] = bool(subj) and subj == iss
    alg_seq, bitstr = _der_children(der, spki[1], spki[2])[:2]
    alg_kids = _der_children(der, alg_seq[1], alg_seq[2])
    key_oid = der[alg_kids[0][1]:alg_kids[0][2]]
    key_type = next((n for o, n in CERT_KEY_OIDS if o == key_oid), key_oid.hex())
    out["key_type"] = key_type
    if key_type in ("RSA", "RSA-PSS"):
        _t, ks, ke = _der_tlv(der, bitstr[1] + 1)
        _n_tag, ns, ne = _der_children(der, ks, ke)[0]
        out["key_bits"] = int.from_bytes(der[ns:ne], "big").bit_length()
    elif key_type == "ECDSA" and len(alg_kids) > 1:
        curve = CURVE_OIDS.get(der[alg_kids[1][1]:alg_kids[1][2]])
        out["key_curve"] = curve
        out["key_bits"] = {"P-256": 256, "P-384": 384, "P-521": 521}.get(curve or "")
    elif key_type == "Ed25519":
        out["key_bits"] = 256
    elif key_type == "Ed448":
        out["key_bits"] = 456
    return out


def _resolve_public(domain: str, port: int) -> list[tuple[Any, ...]]:
    """Resolve `domain` once and return its addresses, refusing if any of them isn't public."""
    try:
        infos = socket.getaddrinfo(domain, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise TLSProbeError(f"Could not resolve {domain}", "DNS_ERROR") from exc
    for *_, sockaddr in infos:
        ip = ipaddress.ip_address(str(sockaddr[0]).split("%")[0])
        if not ip.is_global or ip.is_multicast:
            raise TLSProbeError(f"{domain} resolves to a non-public address", "FORBIDDEN_TARGET")
    return infos


def _connect(addrs: list[tuple[Any, ...]], timeout: float) -> socket.socket:
    """Connect to the first reachable address from `_resolve_public`.

    Takes addresses, never a host name: a second DNS lookup could return a different, internal address
    than the one that was checked (DNS rebinding).
    """
    error: OSError | None = None
    for family, kind, proto, _, sockaddr in addrs:
        sock = None
        try:
            sock = socket.socket(family, kind, proto)
            sock.settimeout(timeout)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            error = exc
            if sock is not None:
                sock.close()
    raise error or OSError("no address to connect to")


def _permissive_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_ciphers("ALL:@SECLEVEL=0")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    return ctx


def _classic_probe(domain: str, addrs: list[tuple[Any, ...]]) -> dict[str, Any]:
    try:
        return _classic_handshake(domain, addrs, None)
    except ssl.SSLError:
        out = _classic_handshake(domain, addrs, _permissive_context())
        out["classic_fallback"] = "permissive (TLS1.0+, SECLEVEL=0)"
        return out


def _classic_handshake(
    domain: str, addrs: list[tuple[Any, ...]], ctx: ssl.SSLContext | None
) -> dict[str, Any]:
    if ctx is None:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    t0 = time.perf_counter()
    with _connect(addrs, TIMEOUT_S) as raw:
        with ctx.wrap_socket(raw, server_hostname=domain) as tls:
            cipher = tls.cipher()
            der = tls.getpeercert(binary_form=True)
            out = {
                "tls_version": tls.version(),
                "cipher": cipher[0] if cipher else None,
                "cipher_bits": cipher[2] if cipher else None,
                "cert_algo": _cert_algo(der),
                "_der": der,
                "handshake_ms": int((time.perf_counter() - t0) * 1000),
            }
            group = getattr(tls, "group", None)
            if callable(group):
                try:
                    out["classic_group"] = group()
                except Exception:  # noqa: BLE001
                    pass
            return out


def _ext(ext_type: int, data: bytes) -> bytes:
    return struct.pack(">HH", ext_type, len(data)) + data


def _client_hello(domain: str) -> bytes:
    host = domain.encode("idna")
    key_share = bytes(1152) + os.urandom(32) + os.urandom(32)
    exts = b"".join([
        _ext(0x0000, struct.pack(">HBH", len(host) + 3, 0, len(host)) + host),
        _ext(0x000A, struct.pack(">H", 4) + struct.pack(">HH", 0x11EC, 0x001D)),
        _ext(0x000D, struct.pack(">H", 16) + struct.pack(">8H", 0x0403, 0x0804, 0x0401,
                                                         0x0503, 0x0805, 0x0501, 0x0806, 0x0601)),
        _ext(0x002B, b"\x02\x03\x04"),
        _ext(0x002D, b"\x01\x01"),
        _ext(0x0033, struct.pack(">H", 4 + len(key_share))
             + struct.pack(">HH", 0x11EC, len(key_share)) + key_share),
    ])
    suites = struct.pack(">3H", 0x1301, 0x1302, 0x1303)
    body = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32)
            + struct.pack(">H", len(suites)) + suites + b"\x01\x00"
            + struct.pack(">H", len(exts)) + exts)
    handshake = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed by server")
        buf += chunk
    return buf


def _pqc_probe(domain: str, addrs: list[tuple[Any, ...]]) -> dict[str, Any]:
    with _connect(addrs, TIMEOUT_S) as sock:
        sock.sendall(_client_hello(domain))
        header = _recv_exact(sock, 5)
        rtype, _ver, length = header[0], header[1:3], struct.unpack(">H", header[3:5])[0]
        payload = _recv_exact(sock, length)
    if rtype == 0x15:
        return {"pqc_hybrid_supported": False, "negotiated_group": None,
                "pqc_detail": f"server rejected PQC-only ClientHello (alert {payload[-1] if payload else '?'})"}
    if rtype != 0x16 or not payload or payload[0] != 0x02:
        return {"pqc_hybrid_supported": False, "negotiated_group": None,
                "pqc_detail": f"unexpected TLS record type {rtype}"}
    body = payload[4:]
    random = body[2:34]
    sid_len = body[34]
    pos = 35 + sid_len + 2 + 1
    ext_total = struct.unpack(">H", body[pos:pos + 2])[0]
    pos += 2
    end = pos + ext_total
    group = None
    version = None
    while pos + 4 <= end:
        etype, elen = struct.unpack(">HH", body[pos:pos + 4])
        data = body[pos + 4:pos + 4 + elen]
        if etype == 0x0033 and len(data) >= 2:
            group = struct.unpack(">H", data[:2])[0]
        elif etype == 0x002B and len(data) >= 2:
            version = struct.unpack(">H", data[:2])[0]
        pos += 4 + elen
    is_hrr = random == HRR_RANDOM
    name = GROUPS.get(group, f"0x{group:04X}" if group is not None else None)
    if not is_hrr and group in PQC_GROUPS:
        return {"pqc_hybrid_supported": True, "negotiated_group": name,
                "pqc_detail": f"server accepted hybrid post-quantum key exchange {name}"}
    if version != 0x0304:
        return {"pqc_hybrid_supported": False, "negotiated_group": name,
                "pqc_detail": "server did not negotiate TLS 1.3"}
    return {"pqc_hybrid_supported": False, "negotiated_group": name,
            "pqc_detail": f"server declined X25519MLKEM768 and requested classical group {name} (HelloRetryRequest)"}


LEGACY_VERSIONS = {"TLSv1.0": 0x0301, "TLSv1.1": 0x0302, "TLSv1.2": 0x0303}
VERSION_NAMES = {0x0300: "SSLv3", 0x0301: "TLSv1.0", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2", 0x0304: "TLSv1.3"}
LEGACY_SUITES = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0x009E, 0x009F, 0xC009, 0xC013, 0xC00A, 0xC014,
                 0x0033, 0x0039, 0x009C, 0x009D, 0x002F, 0x0035, 0x000A, 0x00FF]


def _legacy_client_hello(domain: str, version: int) -> bytes:
    host = domain.encode("idna")
    exts = [
        _ext(0x0000, struct.pack(">HBH", len(host) + 3, 0, len(host)) + host),
        _ext(0x000A, struct.pack(">H", 6) + struct.pack(">3H", 0x001D, 0x0017, 0x0018)),
        _ext(0x000B, b"\x01\x00"),
    ]
    if version >= 0x0303:
        exts.append(_ext(0x000D, struct.pack(">H", 20) + struct.pack(
            ">10H", 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201, 0x0203)))
    ext_bytes = b"".join(exts)
    suites = struct.pack(f">{len(LEGACY_SUITES)}H", *LEGACY_SUITES)
    body = (struct.pack(">H", version) + os.urandom(32) + b"\x00"
            + struct.pack(">H", len(suites)) + suites + b"\x01\x00"
            + struct.pack(">H", len(ext_bytes)) + ext_bytes)
    handshake = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack(">H", len(handshake)) + handshake


def _legacy_probe_one(
    domain: str, addrs: list[tuple[Any, ...]], version: int
) -> tuple[bool | None, str]:
    try:
        with _connect(addrs, LEGACY_TIMEOUT_S) as sock:
            sock.sendall(_legacy_client_hello(domain, version))
            header = _recv_exact(sock, 5)
            rtype, length = header[0], struct.unpack(">H", header[3:5])[0]
            payload = _recv_exact(sock, min(length, 64))
    except (ConnectionError, ConnectionResetError, ConnectionAbortedError):
        return False, "connection closed/reset on ClientHello"
    except socket.timeout:
        return None, "timeout"
    except OSError as exc:
        return None, f"network error: {exc}"
    if rtype == 0x15:
        return False, f"alert {payload[1] if len(payload) > 1 else '?'}"
    if rtype == 0x16 and payload and payload[0] == 0x02 and len(payload) >= 6:
        chosen = struct.unpack(">H", payload[4:6])[0]
        name = VERSION_NAMES.get(chosen, f"0x{chosen:04X}")
        return chosen == version, f"ServerHello {name}"
    return False, f"unexpected record type {rtype}"


def _legacy_probe(domain: str, addrs: list[tuple[Any, ...]]) -> dict[str, Any]:
    with ThreadPoolExecutor(max_workers=len(LEGACY_VERSIONS)) as ex:
        futs = {name: ex.submit(_legacy_probe_one, domain, addrs, v) for name, v in LEGACY_VERSIONS.items()}
        res = {name: f.result() for name, f in futs.items()}
    return {
        "legacy_versions": {name: r[0] for name, r in res.items()},
        "legacy_versions_detail": {name: r[1] for name, r in res.items()},
    }


def _verdict(raw: dict[str, Any]) -> tuple[str, str]:
    cert = raw.get("cert") or {}
    legacy = raw.get("legacy_versions") or {}
    old = [v for v in ("TLSv1.0", "TLSv1.1") if legacy.get(v)]
    key_desc = raw.get("cert_algo") or "unknown"
    if raw.get("pqc_hybrid_supported"):
        level = "quantum-safe-kex"
        text = f"Quantum-safe key exchange ({raw.get('negotiated_group')})"
    elif raw.get("tls_version") == "TLSv1.3":
        level = "classical-tls13"
        text = f"TLS 1.3 with classical key exchange ({raw.get('negotiated_group') or 'ECDHE'}) - vulnerable to harvest-now-decrypt-later"
    elif raw.get("tls_version") == "TLSv1.2":
        level = "legacy-tls-accepted"
        text = "Max TLS 1.2 with classical key exchange - no TLS 1.3, so no path to hybrid PQC"
    else:
        level = "weak"
        text = f"Negotiates only {raw.get('tls_version')} with classical key exchange"
    weak_key = ((cert.get("key_type") in ("RSA", "RSA-PSS") and (cert.get("key_bits") or 9999) < 2048)
                or "sha1" in (cert.get("signature_algorithm") or "").lower()
                or "md5" in (cert.get("signature_algorithm") or "").lower())
    if weak_key or cert.get("expired") or raw.get("tls_version") in ("TLSv1", "TLSv1.1", "SSLv3"):
        level = "weak"
    elif old and level != "quantum-safe-kex":
        level = "legacy-tls-accepted"
    parts = [text]
    if old:
        parts.append(f"still accepts {'/'.join(old)}")
    parts.append(f"certificate still classical {key_desc}" + (" - plan ML-DSA certs" if not key_desc.startswith("ML-DSA") else ""))
    if cert.get("expired"):
        parts.append("certificate EXPIRED")
    elif cert.get("days_to_expiry") is not None and cert["days_to_expiry"] < 30:
        parts.append(f"certificate expires in {cert['days_to_expiry']} days")
    if weak_key:
        parts.append("weak certificate key/signature")
    return level, "; ".join(parts)


def probe_tls_sync(domain: str, port: int = 443) -> dict[str, Any]:
    domain = domain.strip().lower()
    domain = re.sub(r"^https?://", "", domain).split("/")[0].split(":")[0]
    if not _DOMAIN_RE.match(domain):
        raise TLSProbeError(f"Invalid domain: {domain!r}", "INVALID_DOMAIN")
    addrs = _resolve_public(domain, port)
    raw: dict[str, Any] = {}
    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=3) as ex:
        f_classic = ex.submit(_classic_probe, domain, addrs)
        f_pqc = ex.submit(_pqc_probe, domain, addrs)
        f_legacy = ex.submit(_legacy_probe, domain, addrs)
        try:
            raw.update(f_classic.result())
        except (OSError, ssl.SSLError) as exc:
            raise TLSProbeError(f"TLS handshake with {domain}:{port} failed: {exc}") from exc
        try:
            raw.update(f_pqc.result())
        except (OSError, ValueError, struct.error, IndexError) as exc:
            raw.update({"pqc_hybrid_supported": False, "negotiated_group": None, "pqc_detail": f"PQC probe failed: {exc}"})
        try:
            raw.update(f_legacy.result())
        except Exception as exc:  # noqa: BLE001
            raw["legacy_versions"] = {v: None for v in LEGACY_VERSIONS}
            raw["legacy_versions_detail"] = {"error": str(exc)}

    der = raw.pop("_der", None)
    try:
        cert = _cert_details(der)
    except Exception as exc:  # noqa: BLE001
        cert = {"parse_error": str(exc)}
    raw["cert"] = cert
    if cert.get("key_type") in ("RSA", "RSA-PSS") and cert.get("key_bits"):
        raw["cert_algo"] = f"{cert['key_type']}-{cert['key_bits']}"
    elif cert.get("key_type") == "ECDSA" and cert.get("key_curve"):
        raw["cert_algo"] = f"ECDSA {cert['key_curve']}"
    lv = raw.get("legacy_versions")
    if isinstance(lv, dict) and raw.get("tls_version"):
        neg = {"TLSv1": "TLSv1.0"}.get(raw["tls_version"], raw["tls_version"])
        if neg in lv and lv[neg] is None:
            lv[neg] = True
        lv["TLSv1.3"] = raw["tls_version"] == "TLSv1.3"

    pqc = bool(raw.get("pqc_hybrid_supported"))
    tls_version = raw.get("tls_version")
    raw["quantum_readiness"] = (
        "pqc-hybrid" if pqc else
        "tls13-classical" if tls_version == "TLSv1.3" else
        "legacy-tls"
    )
    recs = [
        "Key exchange is protected against harvest-now-decrypt-later. Next: ML-DSA certificates when CAs support them."
        if pqc else
        "Enable X25519MLKEM768 hybrid key exchange (OpenSSL 3.5+, BoringSSL, Go 1.24+, nginx/Caddy recent builds)."
    ]
    old = [v for v in ("TLSv1.0", "TLSv1.1") if (raw.get("legacy_versions") or {}).get(v)]
    if old:
        recs.append(f"Disable {'/'.join(old)} (deprecated by RFC 8996); allow only TLS 1.2+ (ideally 1.3).")
    if cert.get("expired"):
        recs.append("Certificate has EXPIRED - renew immediately.")
    elif cert.get("days_to_expiry") is not None and cert["days_to_expiry"] < 30:
        recs.append(f"Certificate expires in {cert['days_to_expiry']} days - renew now.")
    raw["recommendation"] = " ".join(recs)
    raw["verdict_level"], raw["verdict"] = _verdict(raw)
    raw["probe_ms"] = int((time.perf_counter() - t0) * 1000)
    return {
        "domain": domain,
        "port": port,
        "tls_version": tls_version,
        "cipher": raw.get("cipher"),
        "cert_algo": raw.get("cert_algo"),
        "pqc_hybrid_supported": pqc,
        "negotiated_group": raw.get("negotiated_group"),
        "raw_json": raw,
    }


async def probe_tls(domain: str, port: int = 443) -> dict[str, Any]:
    """Pure async wrapper returning a TLS probe result dict (no DB persistence)."""
    return await asyncio.to_thread(probe_tls_sync, domain, port)
