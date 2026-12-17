# 📡 Signals → https://194-242-56-10.sslip.io/m/gh
"""The JS/TS syntax-tree analyzer (scanner/js_ast.py). Needs the parsers extra; skipped without it."""

from __future__ import annotations

import pytest

pytest.importorskip("tree_sitter_javascript")
pytest.importorskip("tree_sitter_typescript")

from quantumpatch_engine.scanner import js_ast, parsers
from quantumpatch_engine.scanner.engine import scan_text


@pytest.fixture(autouse=True)
def _parsers_on(monkeypatch):
    monkeypatch.delenv("QP_PARSERS", raising=False)


def hits(src: str, path: str = "src/app.ts"):
    """{(line, algorithm): candidate} for everything that isn't likely noise."""
    return {(c.line_start, c.algorithm): c for c in scan_text(path, src) if not c.likely_noise}


def found(src: str, path: str = "src/app.ts") -> set[tuple[int, str]]:
    return set(hits(src, path))


def ast_found(src: str, path: str = "src/app.ts") -> set[tuple[int, str]]:
    return {k for k, c in hits(src, path).items() if c.detector == "ast"}


def noise(src: str, path: str = "src/app.ts") -> set[tuple[int, str, str]]:
    return {(c.line_start, c.algorithm, c.detector) for c in scan_text(path, src) if c.likely_noise}


# ----------------------------------------------------------------------- imports and constants

def test_imports_aliases_and_constants_resolve():
    src = """import crypto, { createHash as h } from "node:crypto";
const { createCipheriv: enc } = require('crypto');
const ALG = 'md5';
h(ALG).update(data);
enc(`des-ede3-cbc`, key, iv);
"""
    assert ast_found(src) >= {(4, "MD5"), (5, "3DES")}
    c = hits(src)[(4, "MD5")]
    assert c.rule_id == "js.crypto.createHash" and "ALG = 'md5'" in c.matched_text


def test_namespace_require_dynamic_import_and_import_equals():
    src = """import * as nodeCrypto from 'crypto';
import x = require('crypto');
const c = await import('node:crypto');
const sub = require('crypto').webcrypto.subtle;
nodeCrypto.generateKeyPairSync(KIND);
x.createHash(HASH);
c.createECDH('prime256v1');
await sub.digest('SHA-1', data);
const KIND = 'rsa', HASH = 'sha1';
"""
    assert ast_found(src) >= {(5, "RSA"), (6, "SHA-1"), (7, "ECDH"), (8, "SHA-1")}


def test_enums_config_objects_defaults_and_freeze():
    src = """enum Cipher { Old = 'des-cbc' }
const CONFIG = Object.freeze({ hash: { name: process.env.HASH || 'sha1' } } as const);
crypto.createCipheriv(Cipher.Old, k, iv);
crypto.createHash(CONFIG.hash.name);
"""
    assert ast_found(src) >= {(3, "DES"), (4, "SHA-1")}


def test_reassigned_names_are_not_followed():
    src = """let alg = 'md5';
alg = pickFromConfig();
crypto.createHash(alg);
let h = crypto.createHash;
h = cachedHasher;
h(ALG);
const ALG = 'md5', PREFIXED = `${family}md5`;
crypto.createHash(PREFIXED);
"""
    got = found(src)
    assert (3, "MD5") not in got and (6, "MD5") not in got
    assert (8, "MD5") not in got  # a template with ${...} has no fixed value


def test_local_names_are_not_libraries():
    src = """function size(md5) { return md5.length }
const crypto = makeFakeCrypto();
crypto.createHash(ALG);
const ALG = 'md5';
class nacl { static box() {} }
nacl.box();
"""
    assert found(src) == set()


def test_cryptojs_submodules_and_global():
    src = """import MD5 from 'crypto-js/md5';
import TripleDES from 'crypto-js/tripledes';
MD5(text).toString();
TripleDES.encrypt(text, key);
CryptoJS.mode.ECB;
"""
    assert ast_found(src) >= {(3, "MD5"), (4, "3DES"), (5, "AES-ECB")}


# ----------------------------------------------------------------------- Node crypto and WebCrypto

def test_node_crypto_calls():
    src = """const crypto = require('crypto');
crypto.createCipheriv('aes-128-ecb', key, null);
crypto.generateKeyPairSync('ec', { namedCurve: 'P-384' });
crypto.publicEncrypt(pub, buf);
const ITER = 1000;
crypto.pbkdf2Sync(pw, salt, ITER, 32, 'sha256');
crypto.pbkdf2Sync(pw, salt, 600000, 32, 'sha256');
"""
    got = ast_found(src)
    assert {(2, "AES-ECB"), (2, "AES-128"), (3, "ECDSA"), (4, "RSA"), (6, "Weak-KDF")} <= got
    assert (7, "Weak-KDF") not in got


def test_signature_family_on_the_call_line_weak_hash_on_the_argument_line():
    src = """const sig = crypto
  .createSign(
    'RSA-SHA1'
  );
"""
    got = ast_found(src)
    assert (2, "RSA-Signature") in got and (3, "SHA-1") in got
    # one finding per algorithm: the regex's hit on line 2 merges with the syntax tree's
    assert [c.algorithm for c in scan_text("src/a.ts", src)].count("RSA-Signature") == 1


def test_webcrypto_parameter_objects():
    src = """const { subtle } = globalThis.crypto;
await subtle.generateKey({
  name: 'ECDSA',
  namedCurve: 'P-256',
}, true, ['sign']);
await subtle.importKey('spki', der, { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt']);
await subtle.sign({ name: 'RSASSA-PKCS1-v1_5', hash: { name: 'SHA-1' } }, key, data);
await subtle.importKey('raw', k, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
await window.crypto.subtle.generateKey({ name: 'AES-GCM', length: 128 }, true, ['encrypt']);
await subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 1000, hash: 'SHA-256' }, base, { name: 'AES-CBC', length: 128 }, true, ['encrypt']);
await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']);
"""
    got = ast_found(src)
    assert not {k for k in got if k[0] == 11}
    assert (3, "ECDSA") in got  # reported on the `name:` line
    assert {(6, "RSA"), (7, "RSA-Signature"), (7, "SHA-1"), (9, "AES-128"), (10, "Weak-KDF"), (10, "AES-128")} <= got
    assert not {k for k in got if k[0] == 8}  # HMAC-SHA1 is still secure


def test_fast_hash_of_a_password():
    src = """crypto.createHash(ALGO).update(user.password).digest('hex');
crypto.createHash('sha256').update(passwordResetToken).digest('hex');
const ALGO = 'sha256';
"""
    got = ast_found(src)
    assert (1, "Weak-KDF") in got and (2, "Weak-KDF") not in got


# ----------------------------------------------------------------------- libraries by module

def test_library_apis_resolved_by_module():
    src = """import * as xmlenc from 'xml-encryption';
import forge from 'node-forge';
import NodeRSA from 'node-rsa';
const EC = require('elliptic').ec;
import nacl from 'tweetnacl';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { ed25519, x25519 } from '@noble/curves/ed25519';
import sodium from 'libsodium-wrappers';
const decrypt = util.promisify(xmlenc.decrypt);
forge.md.md5.create();
const key = new NodeRSA({ b: 2048 });
const ec = new EC('secp256k1');
nacl.box.keyPair();
secp256k1.getSharedSecret(a, b);
secp256k1.sign(msg, priv);
ed25519.sign(msg, priv); x25519.getSharedSecret(a, b);
sodium.crypto_sign_detached(m, sk);
const kp = forge.pki
  .rsa
  .generateKeyPair(2048);
const out = await util.promisify(xmlenc
  .decrypt)(xml, opts);
"""
    assert [c.line_start for c in scan_text("src/app.ts", src) if c.algorithm == "RSA" and c.line_start > 17] == [20, 22]
    assert ast_found(src) >= {(9, "RSA"), (10, "MD5"), (11, "RSA"), (12, "ECDSA"), (13, "ECDH"), (14, "ECDH"),
                              (15, "ECDSA"), (16, "Ed25519"), (16, "ECDH"), (17, "Ed25519")}


def test_unimported_library_names_are_not_resolved():
    # Without the import these are just names: nothing is reported for them.
    src = """xmlenc.decrypt(xml, opts);
new NodeRSA({ b: 2048 });
"""
    assert found(src) == set()


# ----------------------------------------------------------------------- JWT and TLS options

def test_jwt_algorithms_from_options_and_positional_arguments():
    src = """import jwt from 'jsonwebtoken';
import * as jose from 'jose';
const ALG = 'ES256';
jwt.sign(payload, key, { algorithm: ALG });
const pk = await jose.importPKCS8(pem, ALG);
await new jose.SignJWT(claims).setProtectedHeader({ alg: 'EdDSA' }).sign(pk);
jwt.verify(token, secret, { algorithms: ['HS256'] });
"""
    got = ast_found(src)
    assert {(4, "JWT-ES256"), (5, "JWT-ES256"), (6, "Ed25519")} <= got
    assert not {k for k in got if k[0] == 7}


def test_tls_options():
    src = """const MIN = 'TLSv1';
tls.connect({ host, minVersion: MIN });
https.request({ secureProtocol: 'TLSv1_2_method' });
tls.createSecureContext({ ciphers: 'ECDHE-RSA-AES128-GCM-SHA256:!RC4:DES-CBC3-SHA' });
"""
    got = found(src)
    assert (2, "TLS-Legacy") in got
    # The regex reads 'TLSv1_2_method' as TLS 1.0; the syntax tree knows the whole value.
    assert (3, "TLS-Legacy") not in got and (3, "TLS-Legacy", "mention") in noise(src)
    assert (4, "3DES") in got and (4, "RC4") not in got


# ----------------------------------------------------------------------- what is only a mention

def test_comparisons_switch_cases_and_membership_tests_are_mentions():
    src = """if (header.alg === 'RS256') verifyWithKey();
switch (alg) { case 'ES256': break }
if (allowed.includes('PS256')) {}
const SUPPORTED = ['RS256'];
if (alg !== 'RS256') allowed = ['RS256'];
"""
    assert found(src) == {(4, "JWT-RS256"), (5, "JWT-RS256")}  # line 5: the use, not the comparison
    assert {(1, "JWT-RS256", "mention"), (2, "JWT-ES256", "mention"), (3, "JWT-RS256", "mention")} <= noise(src)


def test_log_and_error_messages_are_mentions_but_code_inside_them_is_not():
    src = """console.warn('falling back to "RS256"');
debug('decrypted with "' + 'http://www.w3.org/2001/04/xmlenc#tripledes-cbc' + '"');
throw new TypeError(`algorithm 'ES256' needs a key`);
logger.info(`digest ${crypto.createHash('md5').update(x).digest('hex')}`);
throw "no 'RS256' key configured";
throw CodedTypeError("only 'ES256' keys", ERR_INVALID_ARG_VALUE, { cause: md5(k) });
log.debug(`checksum ${md5(body)} for 'ES256' tokens`);
"""
    assert found(src) == {(4, "MD5"), (6, "MD5"), (7, "MD5")}  # the call inside the error is still code


def test_typescript_literal_types_are_mentions():
    src = """type Alg = 'RS256' | 'ES256';
interface Opts { alg: 'RS256' }
"""
    assert found(src) == set()


def test_math_random_into_a_secret_or_not():
    src = """const sessionToken = Math.random().toString(36).slice(2);
const id = Math.random().toString(36).slice(2);
const opts = { secret: '' + Math.random() };
function generateApiKey() { return Math.floor(Math.random() * 1e9).toString(36); }
const makeSalt = () => Math.random().toString(36);
render(Math.random().toString(36));
const helpers = { makeToken: () => Math.random().toString(36) };
session.id = Math.random().toString(36);
const label = Math.random().toString(36) + md5(name);
"""
    got = hits(src)
    assert {k for k, c in got.items() if c.rule_id == "js.random_secret"} == {
        (1, "Weak-PRNG"), (3, "Weak-PRNG"), (4, "Weak-PRNG"), (5, "Weak-PRNG"), (7, "Weak-PRNG"), (8, "Weak-PRNG")}
    assert got[(1, "Weak-PRNG")].confidence == 0.85  # a guess from a name: below a direct API call's 0.95
    assert (2, "Weak-PRNG", "mention") in noise(src)  # an id, not a secret
    assert (9, "Weak-PRNG", "mention") in noise(src) and (9, "MD5") in got  # the mark is for Weak-PRNG only
    assert got[(6, "Weak-PRNG")].detector == "regex"  # unknown destination: the regex hit stands


def test_react_keys_are_not_secrets():
    src = """export const List = ({ items }) => items.map(i => <li key={Math.random().toString(36)}>{i}</li>);
"""
    assert found(src, "src/List.tsx") == set()
    assert found(src, "src/List.jsx") == set()


# ----------------------------------------------------------------------- robustness

def test_positions_are_right_after_non_ascii_text_and_crlf():
    src = ("// ✓ 🚀 première\r\nconsole.log('✓ 🚀', 'RS256');\r\nif (x === '🚀') opts = { algorithm: 'RS256' };\r\n"
           "const s = '✓🚀🚀🚀'; console.log('RS256');\r\n")
    assert found(src) == {(3, "JWT-RS256")}
    assert {(2, "JWT-RS256", "mention"), (4, "JWT-RS256", "mention")} <= noise(src)


def test_syntax_errors_leave_the_rest_readable():
    src = """const ALG = 'md5';
let half = ;
crypto.createHash(ALG);
"""
    assert (3, "MD5") in ast_found(src)


def test_without_parsers_the_regex_rules_still_run(monkeypatch):
    src = """import { createHash as h } from 'crypto';
const ALG = 'md5';
h(ALG);
crypto.createHash('sha1');
"""
    assert (3, "MD5") in found(src)
    monkeypatch.setenv("QP_PARSERS", "off")
    assert not parsers.available("typescript")
    got = found(src)
    assert (3, "MD5") not in got and (4, "SHA-1") in got  # aliases need the parser; literals don't


def test_files_with_nothing_to_find_are_not_parsed(monkeypatch):
    calls = []
    monkeypatch.setattr(parsers, "parse", lambda *a: calls.append(a))
    assert js_ast.analyze("export const add = (a: number, b: number) => a + b;\n", "a.ts", "typescript") is None
    assert calls == []


def test_classifiers():
    assert js_ast.hash_algos("RSA-SHA1") == ["SHA-1"] and js_ast.hash_algos("sha512-224") == []
    assert js_ast.hash_algos("md5WithRSAEncryption") == ["MD5"] and js_ast.hash_algos("hmac-sha1") == []
    assert js_ast.cipher_algos("des-ede3-cbc") == ["3DES"] and js_ast.cipher_algos("DES-CBC") == ["DES"]
    assert js_ast.cipher_algos("aes-256-gcm") == [] and js_ast.cipher_algos("bf-cbc") == ["Blowfish"]
    assert js_ast.jwt_algos(["HS256", "PS512", "ES256K"]) == ["JWT-RS256", "JWT-ES256"]
    assert js_ast.tls_pair_algos("secureProtocol", "SSLv23_method") == []
    assert js_ast.tls_pair_algos("maxVersion", "TLSv1.2") == ["TLS-1.2"]
    assert js_ast.tls_pair_algos("ciphers", None) is None
