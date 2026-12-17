"""Key material: what algorithm and size a PEM block or SSH key actually holds.

Header-only rules can't tell what `-----BEGIN PUBLIC KEY-----` or `-----BEGIN CERTIFICATE-----`
contains. This reads the DER inside (a small reader for the few ASN.1 structures involved, so
the engine needs no crypto library) and SSH public keys (`ssh-rsa AAAA...`, also the public
half stored in OpenSSH private keys).

Found: RSA/DSA/EC/Ed25519/X25519 keys with their size or curve, certificates' key and signature
hash, certificate requests, and DH/DSA parameters. Encrypted private keys are skipped (the algorithm
is hidden). Keys of any other type, including post-quantum ones (ML-DSA, ML-KEM, SLH-DSA), aren't
reported.
"""

from __future__ import annotations

import base64
import binascii
import re
import struct
from dataclasses import dataclass

# --------------------------------------------------------------------------- object identifiers

RSA_KEY = "1.2.840.113549.1.1.1"
RSA_PSS_KEY = "1.2.840.113549.1.1.10"
EC_KEY = "1.2.840.10045.2.1"
DSA_KEY = "1.2.840.10040.4.1"
DH_KEYS = {"1.2.840.10046.2.1", "1.2.840.113549.1.3.1"}
ED25519, ED448, X25519, X448 = "1.3.101.112", "1.3.101.113", "1.3.101.110", "1.3.101.111"

# Certificate signature algorithm -> (name, weak hash or None)
SIGNATURES = {
    "1.2.840.113549.1.1.2": ("md2WithRSAEncryption", "MD5"),
    "1.2.840.113549.1.1.4": ("md5WithRSAEncryption", "MD5"),
    "1.2.840.113549.1.1.5": ("sha1WithRSAEncryption", "SHA-1"),
    "1.2.840.113549.1.1.11": ("sha256WithRSAEncryption", None),
    "1.2.840.113549.1.1.12": ("sha384WithRSAEncryption", None),
    "1.2.840.113549.1.1.13": ("sha512WithRSAEncryption", None),
    "1.2.840.113549.1.1.14": ("sha224WithRSAEncryption", None),
    "1.2.840.113549.1.1.10": ("RSASSA-PSS", None),
    "1.2.840.10045.4.1": ("ecdsa-with-SHA1", "SHA-1"),
    "1.2.840.10045.4.3.1": ("ecdsa-with-SHA224", None),
    "1.2.840.10045.4.3.2": ("ecdsa-with-SHA256", None),
    "1.2.840.10045.4.3.3": ("ecdsa-with-SHA384", None),
    "1.2.840.10045.4.3.4": ("ecdsa-with-SHA512", None),
    "1.2.840.10040.4.3": ("dsa-with-SHA1", "SHA-1"),
    ED25519: ("Ed25519", None),
}
CURVES = {
    "1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521",
    "1.3.132.0.10": "secp256k1", "1.2.840.10045.3.1.1": "P-192", "1.3.132.0.33": "P-224",
}


@dataclass(frozen=True)
class KeyHit:
    line: int          # 1-based line of the BEGIN marker or the SSH key
    col: int
    algorithm: str     # an ALGOS name
    detail: str        # human-readable, e.g. "certificate: RSA-1024 key, signed with sha1WithRSAEncryption"


# ----------------------------------------------------------------------------------- DER reader


class _DerError(ValueError):
    pass


def _tlv(data: bytes, pos: int) -> tuple[int, bytes, int]:
    """(tag, content, next position) of the element at `pos`."""
    if pos + 2 > len(data):
        raise _DerError("truncated")
    tag, length = data[pos], data[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or pos + n > len(data):
            raise _DerError("bad length")
        length = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    if pos + length > len(data):
        raise _DerError("truncated")
    return tag, data[pos:pos + length], pos + length


def _children(content: bytes) -> list[tuple[int, bytes]]:
    out, pos = [], 0
    while pos < len(content):
        tag, value, pos = _tlv(content, pos)
        out.append((tag, value))
    return out


def _seq(data: bytes) -> list[tuple[int, bytes]]:
    tag, content, _ = _tlv(data, 0)
    if tag != 0x30:
        raise _DerError("not a SEQUENCE")
    return _children(content)


def _oid(content: bytes) -> str:
    if not content:
        raise _DerError("empty OID")
    parts = [content[0] // 40, content[0] % 40] if content[0] < 80 else [2, content[0] - 80]
    value = 0
    for b in content[1:]:
        value = (value << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(value)
            value = 0
    return ".".join(map(str, parts))


def _int_bits(content: bytes) -> int:
    return int.from_bytes(content, "big").bit_length()


def _describe_spki(spki: bytes) -> tuple[str, str] | None:
    """SubjectPublicKeyInfo -> (algorithm, description) or None if not quantum-vulnerable/unknown."""
    alg_id, (_, bitstring) = _seq(spki)[:2]
    alg = _children(alg_id[1])
    oid = _oid(alg[0][1])
    key = bitstring[1:]  # skip the unused-bits byte
    if oid in (RSA_KEY, RSA_PSS_KEY):
        return "RSA", f"RSA-{_int_bits(_seq(key)[0][1])}"
    if oid == EC_KEY:
        curve = CURVES.get(_oid(alg[1][1]), "EC") if len(alg) > 1 and alg[1][0] == 0x06 else "EC"
        return "ECDSA", f"EC {curve}"
    if oid == DSA_KEY:
        bits = _int_bits(_children(alg[1][1])[0][1]) if len(alg) > 1 else 0
        return "DSA", f"DSA-{bits}" if bits else "DSA"
    if oid in DH_KEYS:
        bits = _int_bits(_children(alg[1][1])[0][1]) if len(alg) > 1 else 0
        return "DH", f"DH-{bits}" if bits else "DH"
    if oid == ED25519:
        return "Ed25519", "Ed25519"
    if oid in (X25519, X448):
        return "ECDH", "X25519" if oid == X25519 else "X448"
    return None  # Ed448 has no catalog entry yet; PQC and unknown keys aren't reported


def _pkcs8(der: bytes) -> tuple[str, str] | None:
    items = _seq(der)
    alg = _children(items[1][1])
    oid = _oid(alg[0][1])
    if oid in (RSA_KEY, RSA_PSS_KEY):
        inner = _seq(items[2][1])  # OCTET STRING holding an RSAPrivateKey: version, modulus, ...
        return "RSA", f"RSA-{_int_bits(inner[1][1])}"
    if oid == EC_KEY:
        curve = CURVES.get(_oid(alg[1][1]), "EC") if len(alg) > 1 and alg[1][0] == 0x06 else "EC"
        return "ECDSA", f"EC {curve}"
    if oid == DSA_KEY:
        return "DSA", f"DSA-{_int_bits(_children(alg[1][1])[0][1])}" if len(alg) > 1 else "DSA"
    if oid in DH_KEYS:
        return "DH", "DH"
    if oid == ED25519:
        return "Ed25519", "Ed25519"
    if oid in (X25519, X448):
        return "ECDH", "X25519" if oid == X25519 else "X448"
    return None


def _certificate(der: bytes) -> list[tuple[str, str]]:
    cert = _seq(der)
    tbs = _children(cert[0][1])
    if tbs and tbs[0][0] == 0xA0:  # explicit version
        tbs = tbs[1:]
    spki = _tlv_bytes(tbs[5])
    sig_oid = _oid(_children(cert[1][1])[0][1])
    sig_name, weak_hash = SIGNATURES.get(sig_oid, (sig_oid, None))
    out = []
    key = _describe_spki(spki)
    if key:
        algorithm = {"RSA": "RSA-Signature"}.get(key[0], key[0])
        out.append((algorithm, f"certificate: {key[1]} key, signed with {sig_name}"))
    if weak_hash:
        out.append((weak_hash, f"certificate signed with {sig_name}"))
    return out


def _tlv_bytes(element: tuple[int, bytes]) -> bytes:
    """Re-encode a parsed (tag, content) element as DER."""
    tag, content = element
    n = len(content)
    if n < 0x80:
        header = bytes([tag, n])
    else:
        size = n.to_bytes((n.bit_length() + 7) // 8, "big")
        header = bytes([tag, 0x80 | len(size)]) + size
    return header + content


def describe_pem(label: str, der: bytes) -> list[tuple[str, str]]:
    """[(algorithm, description)] for one decoded PEM block."""
    label = label.upper()
    if label in {"CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE"}:
        return _certificate(der)
    if label == "PUBLIC KEY":
        key = _describe_spki(der)
        return [(key[0], f"public key: {key[1]}")] if key else []
    if label in {"CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"}:
        info = _children(_seq(der)[0][1])
        key = _describe_spki(_tlv_bytes(info[2]))
        return [(key[0], f"certificate request: {key[1]} key")] if key else []
    if label in {"RSA PUBLIC KEY", "RSA PRIVATE KEY"}:
        items = _seq(der)
        modulus = items[0][1] if label == "RSA PUBLIC KEY" else items[1][1]
        kind = "public" if "PUBLIC" in label else "private"
        return [("RSA", f"{kind} key: RSA-{_int_bits(modulus)}")]
    if label == "PRIVATE KEY":
        key = _pkcs8(der)
        return [(key[0], f"private key: {key[1]}")] if key else []
    if label == "EC PRIVATE KEY":
        items = _seq(der)
        curve = next((CURVES.get(_oid(_children(v)[0][1]), "EC") for t, v in items if t == 0xA0), "EC")
        return [("ECDSA", f"private key: EC {curve}")]
    if label == "DSA PRIVATE KEY":
        return [("DSA", f"private key: DSA-{_int_bits(_seq(der)[1][1])}")]
    if label == "DSA PARAMETERS":
        return [("DSA", f"DSA parameters: {_int_bits(_seq(der)[0][1])}-bit prime")]
    if label in {"DH PARAMETERS", "X9.42 DH PARAMETERS"}:
        return [("DH", f"DH parameters: {_int_bits(_seq(der)[0][1])}-bit prime")]
    if label == "OPENSSH PRIVATE KEY":
        return _openssh_private(der)
    return []  # ENCRYPTED PRIVATE KEY, EC PARAMETERS, unknown labels


# ------------------------------------------------------------------------------------- SSH keys

SSH_TYPES = {"ssh-rsa": "RSA", "ssh-dss": "DSA", "ssh-ed25519": "Ed25519",
             "ecdsa-sha2-nistp256": "ECDSA", "ecdsa-sha2-nistp384": "ECDSA", "ecdsa-sha2-nistp521": "ECDSA"}
SSH_KEY_RE = re.compile(r"\b(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521))\s+(AAAA[A-Za-z0-9+/]+={0,2})")


def _ssh_strings(blob: bytes) -> list[bytes]:
    out, pos = [], 0
    while pos + 4 <= len(blob):
        (n,) = struct.unpack(">I", blob[pos:pos + 4])
        out.append(blob[pos + 4:pos + 4 + n])
        pos += 4 + n
    return out


def describe_ssh_key(blob: bytes) -> tuple[str, str] | None:
    parts = _ssh_strings(blob)
    if not parts:
        return None
    kind = parts[0].decode("ascii", "replace")
    algorithm = SSH_TYPES.get(kind)
    if algorithm is None:
        return None
    if kind == "ssh-rsa" and len(parts) >= 3:
        return algorithm, f"SSH key: RSA-{_int_bits(parts[2])}"
    if kind.startswith("ecdsa-sha2-"):
        return algorithm, f"SSH key: EC P-{kind[-3:]}"
    return algorithm, f"SSH key: {kind}"


def _openssh_private(blob: bytes) -> list[tuple[str, str]]:
    magic = b"openssh-key-v1\x00"
    if not blob.startswith(magic):
        return []
    rest = blob[len(magic):]
    pos = 0
    for _ in range(3):  # cipher, kdf, kdf options
        (n,) = struct.unpack(">I", rest[pos:pos + 4])
        pos += 4 + n
    pos += 4  # number of keys
    (n,) = struct.unpack(">I", rest[pos:pos + 4])
    key = describe_ssh_key(rest[pos + 4:pos + 4 + n])
    return [(key[0], key[1].replace("SSH key", "OpenSSH private key"))] if key else []


# ------------------------------------------------------------------------------------ in a file

PEM_BEGIN = re.compile(r"-----BEGIN ([A-Z0-9 .]+)-----")
_B64_RUN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}|^[A-Za-z0-9+/]+={0,2}$")


def find_keys(text: str) -> list[KeyHit]:
    """Every PEM block and SSH public key in `text`, including ones embedded in source code."""
    hits: list[KeyHit] = []
    if "-----BEGIN " not in text and ("ssh-" not in text and "ecdsa-sha2-" not in text
                                       or not SSH_KEY_RE.search(text)):
        return hits
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        for m in PEM_BEGIN.finditer(line):
            label = m.group(1)
            der = _pem_body(lines, idx, m.end(), label)
            try:
                found = describe_pem(label, der) if der else []
            except (_DerError, IndexError, ValueError, struct.error):
                found = []  # not parseable: leave it to the header rules
            hits.extend(KeyHit(idx + 1, m.start(), algo, detail) for algo, detail in found)
        for m in SSH_KEY_RE.finditer(line):
            try:
                key = describe_ssh_key(base64.b64decode(m.group(2)))
            except (binascii.Error, ValueError, struct.error):
                key = None
            if key:
                hits.append(KeyHit(idx + 1, m.start(), key[0], key[1]))
    return hits


def _pem_body(lines: list[str], idx: int, start: int, label: str) -> bytes | None:
    """The base64 between BEGIN and END, tolerating quotes, `\\n` escapes and concatenation."""
    end_marker = f"-----END {label}-----"
    chunks: list[str] = []
    rest = lines[idx][start:]
    for line in [rest, *lines[idx + 1:idx + 400]]:
        end = line.find(end_marker)
        segment = line if end < 0 else line[:end]
        # Embedded keys put several base64 lines on one source line, joined by "\n".
        for piece in segment.replace("\\n", "\n").replace("\\r", "\n").split("\n"):
            chunks.extend(_B64_RUN.findall(piece.strip()))
        if end >= 0:
            try:
                return base64.b64decode("".join(chunks), validate=True)
            except (binascii.Error, ValueError):
                return None
    return None
