"""Deterministic codemods: rewrite only the finding's line, only when safe, and check the result."""

from __future__ import annotations

import pytest

from quantumpatch_engine import scan_text
from quantumpatch_engine.codemod import apply_deterministic_tier1_fix, codemod_fix
from quantumpatch_engine.scanner import parsers


def fix(source: str, path: str, algorithm: str, line: int, **kw):
    return codemod_fix(source, algorithm=algorithm, language=None, line_start=line, file_path=path, **kw)


@pytest.mark.parametrize("path, source, algorithm, expected", [
    ("a.py", "import hashlib\nh = hashlib.md5(data).hexdigest()\n", "MD5", "h = hashlib.sha256(data).hexdigest()"),
    ("a.py", "import hashlib\nh = hashlib.new('sha1', data)\n", "SHA-1", "h = hashlib.new('sha256', data)"),
    ("a.py", "import hmac, hashlib\nh = hashlib.sha1(data)\n", "SHA-1", "h = hashlib.sha256(data)"),
    ("a.js", "const h = crypto.createHash('md5').update(buf).digest('hex')",
     "MD5", "const h = crypto.createHash('sha256').update(buf).digest('hex')"),
    ("a.ts", 'const h = CryptoJS.SHA1(body).toString()', "SHA-1", "const h = CryptoJS.SHA256(body).toString()"),
    ("A.java", 'MessageDigest md = MessageDigest.getInstance("MD5");', "MD5",
     'MessageDigest md = MessageDigest.getInstance("SHA-256");'),
    ("A.java", "String h = DigestUtils.sha1Hex(body);", "SHA-1", "String h = DigestUtils.sha256Hex(body);"),
    ("A.cs", "using var h = MD5.Create();", "MD5", "using var h = SHA256.Create();"),
    ("a.php", "<?php\n$h = md5($body);\n", "MD5", "$h = hash('sha256', $body);"),
    ("a.rb", "h = Digest::SHA1.hexdigest(body)", "SHA-1", "h = Digest::SHA256.hexdigest(body)"),
    ("nginx.conf", "server {\n  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n}\n", "TLS-Legacy",
     "  ssl_protocols TLSv1.2 TLSv1.3;"),
    ("a.js", "tls.createServer({ minVersion: 'TLSv1' })", "TLS-Legacy", "tls.createServer({ minVersion: 'TLSv1.2' })"),
    ("a.js", "https.request({ secureProtocol: 'TLSv1_method' })", "TLS-Legacy",
     "https.request({ minVersion: 'TLSv1.2' })"),
    ("a.go", 'package p\nimport "crypto/md5"\nfunc f(data []byte) { sum := md5.Sum(data); _ = sum }\n', "MD5",
     "func f(data []byte) { sum := sha256.Sum256(data); _ = sum }"),
    ("a.go", "cfg := &tls.Config{MinVersion: tls.VersionSSL30}", "TLS-Legacy",
     "cfg := &tls.Config{MinVersion: tls.VersionTLS12}"),
    ("a.c", "SSL_CTX_set_min_proto_version(ctx, TLS1_1_VERSION);", "TLS-Legacy",
     "SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);"),
    ("a.c", "SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);", "TLS-1.2",
     "SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);"),
    ("infra.tf", 'resource "aws_lb_listener" "l" {\n  ssl_policy = "ELBSecurityPolicy-2016-08"\n}', "TLS-Legacy",
     '  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"'),
    ("infra.tf", 'resource "aws_lb_listener" "l" {\n  ssl_policy = "ELBSecurityPolicy-TLS-1-2-2017-01"\n}', "TLS-1.2",
     '  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"'),
    ("infra.tf", 'resource "azurerm_storage_account" "s" {\n  min_tls_version = "TLS1_0"\n}', "TLS-Legacy",
     '  min_tls_version = "TLS1_2"'),
    ("k8s.yaml", "apiVersion: traefik.io/v1alpha1\nkind: TLSOption\nspec:\n  minVersion: VersionTLS11", "TLS-Legacy",
     "  minVersion: VersionTLS12"),
    ("k8s.yaml", "apiVersion: traefik.io/v1alpha1\nkind: TLSOption\nspec:\n  maxVersion: VersionTLS12", "TLS-1.2",
     "  maxVersion: VersionTLS13"),
    ("k8s.yaml", 'apiVersion: v1\nkind: ConfigMap\ndata:\n  ssl-protocols: "TLSv1 TLSv1.2"', "TLS-Legacy",
     '  ssl-protocols: "TLSv1.2 TLSv1.3"'),
    ("a.js", "const o = { maxVersion: 'TLSv1.2' }", "TLS-1.2", "const o = { maxVersion: 'TLSv1.3' }"),
    ("A.java", "Random rng = new Random();", "Weak-PRNG", "Random rng = new java.security.SecureRandom();"),
])
def test_safe_rewrites(path: str, source: str, algorithm: str, expected: str) -> None:
    line = next(c.line_start for c in scan_text(path, source + "\n", include_mentions=False) if c.algorithm == algorithm)
    result = fix(source + "\n", path, algorithm, line)
    assert result.applied, result.reason
    assert expected in result.content.splitlines()
    assert result.rule and result.summary


@pytest.mark.parametrize("path, source, algorithm, expected", [
    ("A.cs", "var h = SHA1.HashData(data);", "SHA-1", "var h = SHA256.HashData(data);"),
    ("A.cs", "var p = SslProtocols.Tls11;", "TLS-Legacy", "var p = SslProtocols.Tls12 | SslProtocols.Tls13;"),
])
def test_csharp_ast_codemods(path: str, source: str, algorithm: str, expected: str) -> None:
    if not parsers.available("csharp"):
        pytest.skip("needs tree-sitter-c-sharp")
    line = next(c.line_start for c in scan_text(path, source + "\n", include_mentions=False) if c.algorithm == algorithm)
    result = fix(source + "\n", path, algorithm, line)
    assert result.applied, result.reason
    assert expected in result.content.splitlines()
    assert result.rule and result.summary


def test_only_the_finding_s_line_changes() -> None:
    src = "import hashlib\n# hashlib.md5 is legacy\na = hashlib.md5(x)\nb = hashlib.md5(y)\n"
    result = fix(src, "a.py", "MD5", 3)
    assert result.content == "import hashlib\n# hashlib.md5 is legacy\na = hashlib.sha256(x)\nb = hashlib.md5(y)\n"


def test_identical_lines_and_moved_code_are_found_by_fingerprint() -> None:
    src = "import hashlib\na = hashlib.md5(x)\na = hashlib.md5(x)\n"
    second = [c for c in scan_text("a.py", src) if c.algorithm == "MD5"][1]
    moved = "# header\n" + src  # the file changed since the scan: line numbers are off by one
    result = fix(moved, "a.py", "MD5", second.line_start, fingerprint=second.fingerprint)
    assert result.applied
    assert result.content.splitlines()[2:] == ["a = hashlib.md5(x)", "a = hashlib.sha256(x)"]


def test_python_random_gets_secrets_and_the_import_goes_in_the_right_place() -> None:
    src = ('"""Tokens."""\nfrom __future__ import annotations\n\nimport random\n\n'
           "def make():\n    token = random.choice('abc')\n    return token\n")
    result = fix(src, "a.py", "Weak-PRNG", 7)
    assert result.applied, result.reason
    assert result.content.splitlines()[:4] == ['"""Tokens."""', "from __future__ import annotations",
                                                "import secrets", ""]
    assert "    token = secrets.SystemRandom().choice('abc')" in result.content
    again = fix(result.content.replace("secrets.SystemRandom().choice", "random.choice"), "a.py", "Weak-PRNG", 8)
    assert again.content.count("import secrets") == 1  # not added twice


@pytest.mark.parametrize("path, source, algorithm, reason", [
    ("a.py", "import hashlib\npw = request.form['password']\nh = hashlib.md5(pw.encode())\n", "MD5", "password"),
    ("a.js", "res.setHeader('Content-MD5', crypto.createHash('md5').update(b).digest('base64'))", "MD5", "expects MD5"),
    ("a.mjs", "const h = crypto.createHash('md5').update(c).digest('hex')\nawait fs.writeFile(`${p}.md5`, h)",
     "MD5", "expects MD5"),
    ("a.go", 'package p\nimport "crypto/md5"\nfunc f() { var sum [16]byte = md5.Sum(nil); _ = sum }\n', "MD5", "[16]/[20]byte"),
    ("a.go", 'package p\nimport mymd5 "crypto/md5"\nfunc f() { _ = mymd5.New() }\n', "MD5", "alias"),
    ("a.c", "unsigned char out[16]; MD5_Init(&ctx);", "MD5", "caller-sized buffers"),
    ("a.py", "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n", "TLS-Legacy", "client or a server"),
    ("a.js", "const c = crypto.createCipheriv('des', key, iv)", "DES", "migration"),
    ("a.py", "from Crypto.Cipher import AES\nc = AES.new(key, AES.MODE_ECB)\n", "AES-ECB", "nonce"),
    ("a.js", "crypto.pbkdf2Sync(pw, salt, 1000, 64, 'sha512')", "Weak-KDF", "stored hashes"),
    ("a.js", "const t = Math.random().toString(36)", "Weak-PRNG", "no codemod rule"),
    ("a.py", "import hashlib\nh = hashlib.md5(x)\n", "MD5", "no MD5 finding at line 1"),
])
def test_unsafe_or_unknown_rewrites_are_declined(path: str, source: str, algorithm: str, reason: str) -> None:
    if path == "a.go" and reason == "alias":
        from quantumpatch_engine.scanner import parsers

        if not parsers.available("go"):
            pytest.skip("aliased Go import detection requires tree-sitter-go")
    hits = [c for c in scan_text(path, source + "\n", include_mentions=False) if c.algorithm == algorithm]
    line = 1 if "at line 1" in reason else hits[0].line_start
    result = fix(source + "\n", path, algorithm, line)
    assert not result.applied and result.content == source + "\n"
    assert reason in result.reason


def test_a_rewrite_that_does_not_remove_the_finding_is_declined() -> None:
    # The codemod rewrites the call, but the same line also passes "md5" as data: still a finding.
    src = "import hashlib\nh = hashlib.md5(x); kind = hashlib.new('md5')\n"
    result = fix(src, "a.py", "MD5", 2)
    assert result.applied  # both uses on the line are rewritten together
    src2 = "const h = crypto.createHash('md5') + md5(other)"
    result2 = fix(src2 + "\n", "a.js", "MD5", 1)
    assert not result2.applied and "did not remove" in result2.reason


def test_older_callers_without_a_line_fix_every_safe_finding() -> None:
    src = ("import hashlib\npassword = 'x'\nh0 = hashlib.md5(password)\n\n\n\n\n"
           "a = hashlib.md5(x)\nb = hashlib.md5(y)\n")
    out = apply_deterministic_tier1_fix(src, "MD5")
    assert out.splitlines()[2] == "h0 = hashlib.md5(password)"   # password: left alone
    assert out.splitlines()[7:] == ["a = hashlib.sha256(x)", "b = hashlib.sha256(y)"]
    assert apply_deterministic_tier1_fix("plain text with md5(\n", "MD5") == "plain text with md5(\n"


def test_comments_on_the_finding_s_line_are_left_alone() -> None:
    src = "import hashlib\nh = hashlib.md5(x)  # was: hashlib.md5(y)\n"
    assert fix(src, "a.py", "MD5", 2).content.splitlines()[1] == "h = hashlib.sha256(x)  # was: hashlib.md5(y)"


def test_safety_nets_decline_a_bad_rule(monkeypatch: pytest.MonkeyPatch) -> None:
    from quantumpatch_engine import codemod

    src = "import hashlib\nh = hashlib.md5(x)\n"
    to_sha1 = codemod._rule("bad.sha1", {"MD5"}, {"python"}, r"\bhashlib\.md5\b", "hashlib.sha1", "md5 -> sha1")
    monkeypatch.setattr(codemod, "RULES", [to_sha1])
    assert "introduced a new finding" in fix(src, "a.py", "MD5", 2).reason
    broken = codemod._rule("bad.syntax", {"MD5"}, {"python"}, r"\bhashlib\.md5\(", "hashlib.sha256((", "broken")
    monkeypatch.setattr(codemod, "RULES", [broken])
    assert "would not parse" in fix(src, "a.py", "MD5", 2).reason


def test_verification_keeps_extra_keys() -> None:
    from quantumpatch_engine import Finding

    f = Finding(id="a", scan_id="s", file_path="x.py", line_start=1, line_end=1, language="python", algorithm="MD5",
                verification_json={"syntax_ok": True, "rescan_clean": True, "reverted": True, "added_later": 1})
    dumped = f.model_dump()["verification_json"]
    assert dumped["reverted"] is True and dumped["added_later"] == 1


def test_a_shared_hash_helper_called_with_a_password_is_left_alone(tmp_path) -> None:
    (tmp_path / "lib").mkdir()
    helper = "import crypto from 'crypto'\nexport const hash = (data: string) => crypto.createHash('md5').update(data).digest('hex')\n"
    (tmp_path / "lib" / "security.ts").write_text(helper)
    (tmp_path / "routes").mkdir()
    (tmp_path / "routes" / "login.ts").write_text("const ok = stored === security.hash(req.body.password)\n")
    result = codemod_fix(helper, algorithm="MD5", language="typescript", line_start=2, file_path="lib/security.ts",
                         repo_root=tmp_path)
    assert not result.applied
    assert result.reason.startswith("hash() is called with a password at routes/login.ts:1")
    # Without a password caller the same helper is rewritten.
    (tmp_path / "routes" / "login.ts").write_text("const etagless = security.hash(fileBody)\n")
    assert codemod_fix(helper, algorithm="MD5", language="typescript", line_start=2, file_path="lib/security.ts",
                       repo_root=tmp_path).applied


def test_python_helper_and_test_callers_rank_after_product_code(tmp_path) -> None:
    helper = "import hashlib\n\ndef digest(value):\n    return hashlib.sha1(value).hexdigest()\n"
    (tmp_path / "util.py").write_text(helper)
    (tmp_path / "test_util.py").write_text("digest(password)\n")  # top level: walked before users/
    (tmp_path / "users").mkdir()  # product callers must still be reported first
    (tmp_path / "users" / "accounts.py").write_text("from util import digest\nrow.pw = digest(new_password.encode())\n")
    result = codemod_fix(helper, algorithm="SHA-1", language="python", line_start=4, file_path="util.py",
                         repo_root=tmp_path)
    assert "digest() is called with a password at users/accounts.py:2" in result.reason


@pytest.mark.parametrize("source, line, name", [
    ("def outer():\n    x = 1\n    return md5(x)\n", 3, "outer"),
    ("export async function makeHash(v) {\n  return md5(v)\n}\n", 2, "makeHash"),
    ("const h = (v: string): string => md5(v)\n", 1, "h"),
    ("  public String hashIt(String v) {\n    return md5(v);\n  }\n", 2, "hashIt"),
    ("func (s *Svc) hashGo(v []byte) {\n\t_ = md5.Sum(v)\n}\n", 2, "hashGo"),
    ("x = md5(y)\n", 1, None),
    ("def b():\n    pass\nx = md5(y)\n", 3, None),                           # a def above at the same indent
    ("  void run() {\n    return new Thread() {\n      md5(x);\n", 3, "run"),  # not a method named Thread
])
def test_enclosing_function(source: str, line: int, name: str | None) -> None:
    from quantumpatch_engine.codemod import _enclosing_function

    assert _enclosing_function(source.splitlines(), line) == name


def test_go_hash_codemods_update_imports_all_four_cases() -> None:
    # 1. Single import replaced in place
    s1 = 'package p\n\nimport "crypto/md5"\n\nfunc f(d []byte) { _ = md5.Sum(d) }\n'
    r1 = fix(s1, "p.go", "MD5", 5)
    assert r1.applied, r1.reason
    assert 'import "crypto/sha256"' in r1.content and '"crypto/md5"' not in r1.content
    assert "sha256.Sum256(d)" in r1.content

    # 2. Grouped import replaced in place
    s2 = 'package p\n\nimport (\n\t"crypto/sha1"\n\t"fmt"\n)\n\nfunc f() { _ = sha1.New(); fmt.Println() }\n'
    r2 = fix(s2, "p.go", "SHA-1", 8)
    assert r2.applied, r2.reason
    assert '\t"crypto/sha256"\n' in r2.content and '"crypto/sha1"' not in r2.content
    assert "sha256.New()" in r2.content

    # 3. No remaining uses and crypto/sha256 already imported -> remove unused import
    s3 = 'package p\n\nimport (\n\t"crypto/md5"\n\t"crypto/sha256"\n)\n\nfunc f(d []byte) { _ = md5.Sum(d); _ = sha256.New() }\n'
    r3 = fix(s3, "p.go", "MD5", 8)
    assert r3.applied, r3.reason
    assert '"crypto/md5"' not in r3.content and r3.content.count('"crypto/sha256"') == 1

    # 4. Remaining use of md5 elsewhere and crypto/sha256 not imported -> keep md5 and add sha256
    s4 = 'package p\n\nimport (\n\t"crypto/md5"\n)\n\nfunc a(d []byte) { _ = md5.Sum(d) }\nfunc b(d []byte) { _ = md5.Sum(d) }\n'
    r4 = fix(s4, "p.go", "MD5", 7)
    assert r4.applied, r4.reason
    assert '"crypto/md5"' in r4.content and '"crypto/sha256"' in r4.content


def test_go_hash_codemod_declines_on_shadowed_sha256_and_password_caller(tmp_path) -> None:
    shadowed = 'package p\nimport "crypto/md5"\nfunc f(d []byte) { sha256 := 1; _ = sha256; _ = md5.Sum(d) }\n'
    r = fix(shadowed, "p.go", "MD5", 3)
    assert not r.applied and "sha256" in r.reason

    helper = 'package p\nimport "crypto/md5"\nfunc Digest(v []byte) { _ = md5.Sum(v) }\n'
    (tmp_path / "hash.go").write_text(helper, encoding="utf-8")
    (tmp_path / "auth.go").write_text("package p\nfunc login(password string) { Digest([]byte(password)) }\n", encoding="utf-8")
    res = codemod_fix(helper, algorithm="MD5", language="go", line_start=3, file_path="hash.go", repo_root=tmp_path)
    assert not res.applied and "auth.go:2" in res.reason


# --------------------------------------------------------------------------- review fixes: never write broken code

@pytest.mark.parametrize("path, source, algorithm, line, why", [
    # C#: the declared type, or a fixed 16/20-byte destination, would have to change too
    ("A.cs", "MD5 md5 = MD5.Create();\n", "MD5", 1, "declared as MD5/SHA1"),
    ("A.cs", "using SHA1 sha = SHA1.Create();\n", "SHA-1", 1, "declared as MD5/SHA1"),
    ("A.cs", "var id = new Guid(MD5.HashData(bytes));\n", "MD5", 1, "Guid"),
    ("A.cs", "Span<byte> dst = stackalloc byte[16];\nMD5.HashData(bytes, dst);\n", "MD5", 2, "buffer"),
    ("A.cs", "void H(byte[] b, byte[] dst) {\n  MD5.HashData(b, dst);\n}\n", "MD5", 2, "buffer"),
    # TLS versions that are compared or matched, not configured
    ("v.c", "switch (v) {\ncase TLS1_VERSION:\n  break;\n}\n", "TLS-Legacy", 2, "compared or matched"),
    ("v.c", "if (SSL_version(ssl) == TLS1_VERSION) {}\n", "TLS-Legacy", 1, "compared or matched"),
    ("A.cs", "switch (p) { case SslProtocols.Tls: break; }\n", "TLS-Legacy", 1, "compared or matched"),
    ("A.cs", "if (p == SslProtocols.Tls11) {}\n", "TLS-Legacy", 1, "compared or matched"),
    # Go: Sum returns a fixed-size array
    ("p.go", 'package p\nimport "crypto/md5"\nfunc d(b []byte) [16]byte {\n\treturn md5.Sum(b)\n}\n', "MD5", 4, "[16]"),
    ("p.go", 'package p\nimport "crypto/sha1"\nvar want [20]byte\nfunc ok(b []byte) bool {\n\treturn sha1.Sum(b) == want\n}\n',
     "SHA-1", 5, "[16]"),
    ("p.go", 'package p\nimport "crypto/md5"\nfunc d(b []byte) [16]byte {\n\ts := md5.Sum(b)\n\treturn s\n}\n', "MD5", 4, "[16]"),
    # Go: an import layout the codemod can't edit
    ("p.go", 'package p\nimport ( "crypto/md5"; "fmt" )\nfunc f() { fmt.Println(md5.New()) }\n', "MD5", 3, "imports"),
])
def test_unsafe_rewrites_decline(path: str, source: str, algorithm: str, line: int, why: str) -> None:
    if path.endswith(".cs") and not parsers.available("csharp"):
        pytest.skip("the regex rules don't find these C# calls; the codemod declines with 'no finding'")
    r = fix(source, path, algorithm, line)
    assert not r.applied and why in r.reason, r.reason


@pytest.mark.parametrize("path, source, algorithm, line, expected", [
    ("A.cs", "var p = SslProtocols.Tls11;\n", "TLS-Legacy", 1, "SslProtocols.Tls12 | SslProtocols.Tls13"),
    ("p.go", ('package p\nimport (\n\t"crypto/md5"\n\t"encoding/hex"\n)\nfunc H(b []byte) string {\n\ts := md5.Sum(b)\n'
              '\treturn hex.EncodeToString(s[:])\n}\n'), "MD5", 7, "s := sha256.Sum256(b)"),
    ("p.go", ('package p\nimport (\n\t"crypto/md5"\n\t"fmt"\n)\nfunc f() {\n\th := md5.New()\n'
              '\tfmt.Println(h, "a fairly long string literal") // like md5.Sum\n\tfmt.Println(sha256.Size)\n}\n'),
     "MD5", 7, '"crypto/sha256"'),
    ("main.tf", 'resource "aws_cloudfront_distribution" "d" {\n  minimum_protocol_version = "TLSv1"\n}\n', "TLS-Legacy", 2,
     'minimum_protocol_version = "TLSv1.2_2021"'),
    ("main.tf", 'resource "azurerm_mssql_server" "s" {\n  minimum_tls_version = "1.0"\n}\n', "TLS-Legacy", 2,
     'minimum_tls_version = "1.2"'),
    ("x.yaml", "apiVersion: v1\nkind: ConfigMap\ndata:\n  ssl-protocols: TLSv1 TLSv1.1 TLSv1.2 # keep old android\n",
     "TLS-Legacy", 4, "ssl-protocols: TLSv1.2 TLSv1.3 # keep old android"),
])
def test_safe_rewrites_from_review(path: str, source: str, algorithm: str, line: int, expected: str) -> None:
    if path.endswith(".cs") and not parsers.available("csharp"):
        pytest.skip("needs the C# grammar")
    r = fix(source, path, algorithm, line)
    assert r.applied, r.reason
    assert expected in r.content
    if path.endswith(".go"):
        assert '"crypto/md5"' not in r.content
        if parsers.available("go"):
            assert not parsers.parse("go", r.content.encode()).root_node.has_error
