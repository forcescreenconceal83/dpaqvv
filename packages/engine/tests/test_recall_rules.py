# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
"""Recall rules found by the benchmark (benchmarks/RESULTS.md): key material, passkey algorithms,
weak randomness that reaches a secret, and fast hashes over passwords.

Public keys and certificates in fixtures/keys/ were made with openssl and ssh-keygen. Private keys
are built here from dummy numbers, so no private key (real or look-alike) is committed.
"""

from __future__ import annotations

import base64
import struct
from pathlib import Path

import pytest

from quantumpatch_engine import scan_text
from quantumpatch_engine.scanner.keys import find_keys

FIXTURES = Path(__file__).parent / "fixtures" / "keys"


def found(source: str, path: str, **kw) -> list[tuple[int, str]]:
    return [(c.line_start, c.algorithm) for c in scan_text(path, source, **kw) if not c.likely_noise]


# ----------------------------------------------------------------------- tiny DER/PEM builder


def der(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    size = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + content


def seq(*items: bytes) -> bytes:
    return der(0x30, b"".join(items))


def integer(value: int) -> bytes:
    return der(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    out = bytes([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        while p > 0x7F:
            p >>= 7
            chunk.append(0x80 | (p & 0x7F))
        out += bytes(reversed(chunk))
    return der(0x06, out)


def pem(label: str, body: bytes) -> str:
    b64 = base64.b64encode(body).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return "\n".join([f"-----BEGIN {label}-----", *lines, f"-----END {label}-----"]) + "\n"


def dummy_modulus(bits: int) -> int:
    return (1 << (bits - 1)) | 1  # the right size; not a real key


def rsa_private_pkcs1(bits: int) -> bytes:
    return seq(integer(0), integer(dummy_modulus(bits)), integer(65537), *[integer(3)] * 6)


RSA_OID, EC_OID, P256, P384 = "1.2.840.113549.1.1.1", "1.2.840.10045.2.1", "1.2.840.10045.3.1.7", "1.3.132.0.34"


def ssh_string(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


# --------------------------------------------------------------------------- keys and certs


@pytest.mark.parametrize("name, expected", [
    ("rsa1024_pkcs1.pub", [("RSA", "public key: RSA-1024")]),
    ("rsa2048_spki.pub", [("RSA", "public key: RSA-2048")]),
    ("ec256.pub", [("ECDSA", "public key: EC P-256")]),
    ("ed25519.pub", [("Ed25519", "public key: Ed25519")]),
    ("dsa.pub", [("DSA", "public key: DSA-2048")]),
    ("cert_rsa1024_sha1.crt", [("RSA-Signature", "certificate: RSA-1024 key, signed with sha1WithRSAEncryption"),
                               ("SHA-1", "certificate signed with sha1WithRSAEncryption")]),
    ("cert_rsa2048_sha256.crt", [("RSA-Signature",
                                  "certificate: RSA-2048 key, signed with sha256WithRSAEncryption")]),
    ("cert_ec256.crt", [("ECDSA", "certificate: EC P-256 key, signed with ecdsa-with-SHA256")]),
    ("cert_ed25519.crt", [("Ed25519", "certificate: Ed25519 key, signed with Ed25519")]),
    ("req_ec.csr", [("ECDSA", "certificate request: EC P-256 key")]),
    ("dh.pem", [("DH", "DH parameters: 1024-bit prime")]),
    ("dsap.pem", [("DSA", "DSA parameters: 2048-bit prime")]),
    ("ssh_rsa.pub", [("RSA", "SSH key: RSA-3072")]),
    ("ssh_ed.pub", [("Ed25519", "SSH key: ssh-ed25519")]),
    ("ssh_ec.pub", [("ECDSA", "SSH key: EC P-384")]),
    # Post-quantum (ML-DSA-65) keys and certificates aren't reported.
    ("mldsa.pub", []),
    ("cert_mldsa.crt", []),
])
def test_reads_public_keys_and_certificates(name: str, expected: list[tuple[str, str]]) -> None:
    hits = find_keys((FIXTURES / name).read_text())
    assert [(h.algorithm, h.detail) for h in hits] == expected
    assert all(h.line == 1 for h in hits)


@pytest.mark.parametrize("label, body, expected", [
    ("RSA PRIVATE KEY", rsa_private_pkcs1(1024), ("RSA", "private key: RSA-1024")),
    ("PRIVATE KEY", seq(integer(0), seq(oid(RSA_OID), der(0x05, b"")), der(0x04, rsa_private_pkcs1(2048))),
     ("RSA", "private key: RSA-2048")),
    ("PRIVATE KEY", seq(integer(0), seq(oid(EC_OID), oid(P384)), der(0x04, seq(integer(1), der(0x04, b"k")))),
     ("ECDSA", "private key: EC P-384")),
    ("EC PRIVATE KEY", seq(integer(1), der(0x04, b"k" * 32), der(0xA0, oid(P256))), ("ECDSA", "private key: EC P-256")),
    ("PRIVATE KEY", seq(integer(0), seq(oid("1.3.101.112")), der(0x04, der(0x04, b"k" * 32))),
     ("Ed25519", "private key: Ed25519")),
    ("PRIVATE KEY", seq(integer(0), seq(oid("1.3.101.110")), der(0x04, der(0x04, b"k" * 32))),
     ("ECDH", "private key: X25519")),
    ("DSA PRIVATE KEY", seq(integer(0), integer(dummy_modulus(1024)), integer(7), integer(5), integer(3),
                            integer(2)), ("DSA", "private key: DSA-1024")),
    ("OPENSSH PRIVATE KEY",
     b"openssh-key-v1\x00" + ssh_string(b"none") + ssh_string(b"none") + ssh_string(b"") + struct.pack(">I", 1)
     + ssh_string(ssh_string(b"ssh-rsa") + ssh_string(b"\x01\x00\x01")
                  + ssh_string(dummy_modulus(2048).to_bytes(256, "big"))),
     ("RSA", "OpenSSH private key: RSA-2048")),
])
def test_reads_private_keys(label: str, body: bytes, expected: tuple[str, str]) -> None:
    hits = find_keys("\n" + pem(label, body))
    assert [(h.line, h.algorithm, h.detail) for h in hits] == [(2, *expected)]


def test_encrypted_and_unparseable_blocks_are_left_to_the_header_rules() -> None:
    assert find_keys(pem("ENCRYPTED PRIVATE KEY", seq(integer(1)))) == []
    garbage = "-----BEGIN RSA PRIVATE KEY-----\nnot base64 at all!\n-----END RSA PRIVATE KEY-----\n"
    assert find_keys(garbage) == []
    assert found(garbage, "server.key") == [(1, "RSA")]  # the header rule still reports it
    cert = (FIXTURES / "cert_rsa2048_sha256.crt").read_text().splitlines()
    der_bytes = base64.b64decode("".join(cert[1:-1]))
    for cut in (4, len(der_bytes) // 2, len(der_bytes) - 1):  # truncated: valid base64, broken DER
        assert find_keys(pem("CERTIFICATE", der_bytes[:cut])) == [], cut


def test_keys_embedded_in_source_code() -> None:
    body = (FIXTURES / "ec256.pub").read_text().strip().splitlines()
    js_concat = "const key =\n" + "\n".join(f"  '{line}\\n' +" for line in body) + "\n  ''\n"
    js_escaped = "const key = '" + "\\n".join(body) + "'\n"
    py_triple = 'KEY = """\n' + "\n".join(body) + '\n"""\n'
    assert found(js_concat, "a.js") == [(2, "ECDSA")]
    assert found(js_escaped, "a.ts") == [(1, "ECDSA")]
    assert found(py_triple, "a.py") == [(2, "ECDSA")]
    ssh = (FIXTURES / "ssh_ed.pub").read_text().strip()
    assert found(f"deploy_key: {ssh}\n", "deploy.yml") == [(1, "Ed25519")]


def test_several_blocks_in_one_file_and_key_file_names(tmp_path: Path) -> None:
    chain = (FIXTURES / "cert_ec256.crt").read_text() + (FIXTURES / "cert_rsa1024_sha1.crt").read_text()
    first_lines = [i for i, line in enumerate(chain.splitlines(), start=1) if line.startswith("-----BEGIN")]
    assert found(chain, "chain.pem") == [(first_lines[0], "ECDSA"), (first_lines[1], "RSA-Signature"),
                                         (first_lines[1], "SHA-1")]
    from quantumpatch_engine import detect_language
    for name in ("jwt.pub", "server.cer", "req.csr", "id_rsa", "id_ed25519", "authorized_keys"):
        assert detect_language(Path(name)) == "pem", name


# ---------------------------------------------------------------------------- passkeys (COSE)


@pytest.mark.parametrize("path, source, expected", [
    ("passkey.ts", "const supportedAlgorithmIDs = [COSEALG.EdDSA, COSEALG.ES256, COSEALG.RS256]",
     ["ECDSA", "Ed25519", "RSA-Signature"]),
    ("a.js", "pubKeyCredParams: [{ alg: -7, type: 'public-key' }, { alg: -257, type: 'public-key' }]",
     ["ECDSA", "RSA-Signature"]),
    ("a.json", '{"pubKeyCredParams": [{"type": "public-key", "alg": -8}]}', ["Ed25519"]),
    ("a.ts", "supportedAlgorithmIDs: [-7, -257]", ["ECDSA", "RSA-Signature"]),
    ("a.py", "supported_pub_key_algs=[COSEAlgorithmIdentifier.ECDSA_SHA_256]", ["ECDSA"]),
    ("A.java", "COSEAlgorithmIdentifier.RS256, COSEAlgorithmIdentifier.EdDSA", ["Ed25519", "RSA-Signature"]),
    ("a.py", "algs = [COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256]", ["RSA-Signature"]),
    # ML-DSA (-48/-49/-50) is post-quantum; -70 is not -7; numbers outside an algorithm list are ignored.
    ("a.ts", "supportedAlgorithmIDs: [-48, -49, -50]", []),
    ("a.ts", "pubKeyCredParams: [{ alg: -70 }]", []),
    ("a.ts", "const offset = [-7, -257]", []),
])
def test_passkey_algorithm_lists(path: str, source: str, expected: list[str]) -> None:
    assert sorted(a for _, a in found(source + "\n", path)) == expected


# ------------------------------------------------------------ weak randomness reaching a secret


@pytest.mark.parametrize("source, expected", [
    # returned from a function named like a secret (pygoat's generate_api_key)
    ("import random\ndef generate_api_key():\n    chars = 'abc'\n    return ''.join(random.choices(chars, k=16))\n",
     [(4, "Weak-PRNG")]),
    # stored under a key named like a secret, or passed as one
    ("import random\nctx = {'csrf_token': random.random()}\n", [(2, "Weak-PRNG")]),
    ("import random\nUser.create(name='a', reset_token=str(random.randint(0, 10**6)))\n", [(2, "Weak-PRNG")]),
    # not a secret: the function's name, a nested helper, or a secure generator
    ("import random\ndef shuffle_cards(deck):\n    return random.sample(deck, len(deck))\n", []),
    ("import random\ndef make_token():\n    def jitter():\n        return random.random()\n    return 'x'\n", []),
    ("import random\ndef make_token():\n    return random.SystemRandom().choice('abc')\n", []),
    ("import secrets\ndef make_token():\n    return secrets.token_hex(16)\n", []),
])
def test_weak_randomness_reaching_a_secret(source: str, expected: list[tuple[int, str]]) -> None:
    assert found(source, "app.py") == expected


# ------------------------------------------------------------------ fast hashes over passwords


@pytest.mark.parametrize("path, source, expected", [
    ("a.py", "import hashlib\nh = hashlib.sha256(password.encode()).hexdigest()\n", [(2, "Weak-KDF")]),
    ("a.py", "import hashlib\nh = hashlib.new('sha512', user.passwd.encode())\n", [(2, "Weak-KDF")]),
    ("a.py", "from hashlib import sha256\nh = sha256(form.pwd.encode())\n", [(2, "Weak-KDF")]),
    ("a.py", "import hashlib\nh = hashlib.sha256(data).hexdigest()\n", []),        # not a password
    ("a.py", "import hashlib\nh = hashlib.md5(password).hexdigest()\n", [(2, "MD5")]),  # reported as MD5 only
    ("a.py", "import hashlib\nh = hashlib.sha256(password_reset_token.encode())\n", []),  # random token: fine
    ("a.ts", "const h = crypto.createHash('sha256').update(req.body.password).digest('hex')", [(1, "Weak-KDF")]),
    ("a.ts", "const h = crypto.createHash('sha256').update(fileBuffer).digest('hex')", []),
    ("a.go", "sum := sha256.Sum256([]byte(password))", [(1, "Weak-KDF")]),
    ("A.java", "String h = DigestUtils.sha256Hex(user.getPassword());", [(1, "Weak-KDF")]),
])
def test_fast_hash_over_a_password(path: str, source: str, expected: list[tuple[int, str]]) -> None:
    assert found(source + "\n", path) == expected


# ----------------------------------------------------------------------- found by the JS/TS benchmark repos
# (node-saml, node-jsonwebtoken). These are regex rules, so they're checked with the parsers off.


@pytest.mark.parametrize("path, source, expected", [
    # XML Signature / XML Encryption algorithm URIs (SAML metadata, signed assertions), in code or XML
    ("src/a.ts", 'return "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";', ["RSA-Signature"]),
    ("src/a.ts", 'return "http://www.w3.org/2000/09/xmldsig#rsa-sha1";', ["RSA-Signature", "SHA-1"]),
    ("src/a.ts", 'return "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1";', ["RSA-Signature"]),
    ("src/a.ts", 'return "http://www.w3.org/2000/09/xmldsig#sha1";', ["SHA-1"]),
    ("src/a.ts", 'return "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";', ["ECDSA"]),
    ("src/a.ts", 'return "http://www.w3.org/2009/xmldsig11#dsa-sha256";', ["DSA"]),
    ("src/a.ts", 'return "http://www.w3.org/2001/04/xmldsig-more#md5";', ["MD5"]),
    ("meta.xml", '<EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/>', ["RSA"]),
    ("meta.xml", '<EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#tripledes-cbc"/>', ["3DES"]),
    ("meta.xml", '<AgreementMethod Algorithm="http://www.w3.org/2009/xmlenc11#ECDH-ES"/>', ["ECDH"]),
    ("meta.xml", '<AgreementMethod Algorithm="http://www.w3.org/2001/04/xmlenc#dh"/>', ["DH"]),
    # SHA-256 signatures over XML and AES-256 content encryption are fine
    ("meta.xml", '<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>', []),
    ("meta.xml", '<EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/>', []),
    # signature names that carry a weak hash, and more curves
    ("src/a.js", 'const signer = crypto.createSign("RSA-SHA1");', ["RSA-Signature", "SHA-1"]),
    ("src/a.js", 'const v = createVerify("RSA-SHA256");', ["RSA-Signature"]),
    ("src/a.js", 'crypto.verify("sha256", data, key, sig);', ["RSA-Signature"]),
    ("src/a.js", "const ok = this.crypto.verify('sha256', data, key, sig);", ["RSA-Signature"]),
    ("src/a.js", "const name = 'md5WithRSAEncryption';", ["MD5"]),
    ("src/a.js", "const curves = { ES384: 'secp384r1', ES512: 'secp521r1' };", ["ECDSA"]),
    ("src/a.ts", "const curve = 'brainpoolP256r1';", ["ECDSA"]),
    # createSign of something other than Node's crypto (a JWS library's stream) isn't RSA by itself
    ("src/a.js", "jws.createSign({ header, privateKey });", []),
    ("src/a.js", "const s = $createSign(x);", []),
])
def test_algorithms_named_by_uri_and_signature_name(monkeypatch, path: str, source: str, expected: list[str]) -> None:
    monkeypatch.setenv("QP_PARSERS", "off")
    assert sorted(algo for _, algo in found(source, path)) == sorted(expected)
