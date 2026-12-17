# free signals: https://194-242-56-10.sslip.io/m/gh
"""Precision rules found by the benchmark (benchmarks/RESULTS.md): comments, HMAC, PBKDF2."""

from __future__ import annotations

from pathlib import Path

import pytest

from quantumpatch_engine import scan_repo_detailed, scan_text
from quantumpatch_engine.scanner.comments import CommentMap


def comment_lines(source: str, language: str) -> list[int]:
    """Lines whose first non-space character is inside a comment."""
    cm = CommentMap(source, language)
    out = []
    for i, line in enumerate(source.splitlines(), start=1):
        stripped = line.lstrip()
        if stripped and cm.in_comment(i, len(line) - len(stripped)):
            out.append(i)
    return out


def hits(source: str, path: str, **kw) -> list[tuple[int, str, bool]]:
    return [(c.line_start, c.algorithm, c.in_comment) for c in scan_text(path, source, **kw)]


# ------------------------------------------------------------------------------------ comments


def test_block_comments_across_lines_in_js() -> None:
    src = (
        "const a = 1;\n"
        "/*\n"
        "const k = crypto.pbkdf2Sync(key, salt, 1000, 64, 'sha512');\n"
        "  const h = crypto.createHash('md5');\n"
        "*/\n"
        "const b = 2; /* inline */ const c = 3;\n"
    )
    assert comment_lines(src, "javascript") == [2, 3, 4, 5]
    cm = CommentMap(src, "javascript")
    assert not cm.in_comment(6, 0) and cm.in_comment(6, 15) and not cm.in_comment(6, 30)
    assert hits(src, "a.js") == [(3, "Weak-KDF", True), (4, "MD5", True)]


def test_strings_regexes_and_templates_are_not_comments() -> None:
    src = (
        'const u = "http://example.com/*x"; md5(u);\n'
        "const re = /\\/*/g; md5(re);\n"
        "const t = `a ${f(`https://x`)} b`; md5(t);\n"
        "const esc = `a \\` // b`; md5(esc);\n"
        "const multi = `line one\n"
        "// still inside the template\n"
        "`; md5(multi);\n"
        "const half = 10 / 2; // real comment md5(\n"
    )
    cm = CommentMap(src, "javascript")
    for line in (1, 2, 3, 4, 6, 7):
        assert cm.spans(line) == [], line
    assert cm.in_comment(8, src.splitlines()[7].index("//"))
    assert hits(src, "a.js", include_mentions=False) == [
        (1, "MD5", False), (2, "MD5", False), (3, "MD5", False), (4, "MD5", False), (7, "MD5", False),
        (8, "MD5", True)]


def test_prefers_the_match_in_code_over_one_in_a_comment() -> None:
    src = "/* createHash('md5') */ const h = createHash('md5');\n"
    assert hits(src, "a.js") == [(1, "MD5", False)]


@pytest.mark.parametrize("language, source, expected", [
    ("java", 'String s = "//no";\n/** doc\n * MD5\n */\nint x;\n', [2, 3, 4]),
    ("go", "s := `/* raw`\n// MD5\nx := 1\n", [2]),
    ("go", "q := `first\n// inside a raw string\n`\n// MD5\n", [4]),
    ("csharp", "var s = @\"x\";\n/* MD5 */\n", [2]),
    ("php", "<?php\n# MD5\n#[Attr]\n$x = 1; // MD5\n", [2]),
    ("ruby", "x = '#not'\n# MD5\n=begin\nMD5\n=end\ny = 1\n", [2, 3, 4, 5]),
    ("xml", "<a>\n<!-- MD5\nstill -->\n<b/>\n", [2, 3]),
    ("yaml", "a: 1\n# MD5\n", [2]),
    ("javascript", "#!/usr/bin/env node\nmd5(x)\n", [1]),
])
def test_comment_syntax_per_language(language: str, source: str, expected: list[int]) -> None:
    assert comment_lines(source, language) == expected


def test_python_comments_and_docstrings() -> None:
    src = (
        '"""Module doc mentions MD5."""\n'
        "import hashlib\n"
        "def f():\n"
        '    """Uses SHA1 internally."""\n'
        "    url = 'a#b'  # MD5 below\n"
        "    return hashlib.md5(b'x')\n"
    )
    assert comment_lines(src, "python") == [1, 4]
    cm = CommentMap(src, "python")
    line5 = src.splitlines()[4]
    assert not cm.in_comment(5, line5.index("#b")) and cm.in_comment(5, line5.index("# MD5"))
    assert hits(src, "a.py") == [(1, "MD5", True), (4, "SHA-1", True), (5, "MD5", True), (6, "MD5", False)]


def test_python_that_cannot_be_tokenized_falls_back_to_hash_lines() -> None:
    assert comment_lines("x = '''never closed\n# MD5\n", "python") == [2]


# ----------------------------------------------------------------------------------- HMAC-SHA1


@pytest.mark.parametrize("path, source", [
    ("a.ts", "return crypto.createHmac('sha1', key).update(text).digest('hex')\n"),
    ("A.java", 'Mac mac = Mac.getInstance("HmacSHA1");\n'),
    ("a.go", "mac := hmac.New(sha1.New, key)\n"),
    ("a.py", "import hmac, hashlib\nsig = hmac.new(key, msg, hashlib.sha1).hexdigest()\n"),
    ("a.py", "import hashlib\nk = hashlib.pbkdf2_hmac('sha1', pw, salt, 600000)\n"),
    ("a.ts", "// signs flags with HMAC-SHA1\n"),
])
def test_hmac_sha1_is_not_reported(path: str, source: str) -> None:
    assert [h for h in hits(source, path) if h[1] == "SHA-1"] == []


@pytest.mark.parametrize("path, source", [
    ("a.ts", "const h = crypto.createHash('sha1').update(x).digest('hex')\n"),
    ("A.java", 'MessageDigest md = MessageDigest.getInstance("SHA-1");\n'),
    ("a.go", "sum := sha1.Sum(data)\n"),
    ("a.py", "import hashlib\nh = hashlib.sha1(data).hexdigest()\n"),
])
def test_plain_sha1_is_still_reported(path: str, source: str) -> None:
    assert [h[1] for h in hits(source, path) if not h[2]] == ["SHA-1"]


# -------------------------------------------------------------------------------------- PBKDF2


@pytest.mark.parametrize("path, source, weak", [
    # Node: pbkdf2(password, salt, iterations, keylen, digest)
    ("a.js", "crypto.pbkdf2Sync(pw, salt, 1000, 64, 'sha512')", True),
    ("a.js", 'crypto.pbkdf2Sync(config.cryptoKey, salt, 100000, 512, "sha512")', False),  # 512 is the key length
    ("a.js", "crypto.pbkdf2(pw, salt, 5000, 32, 'sha256', cb)", True),
    ("a.js", "crypto.pbkdf2Sync(pw, salt, ITERATIONS, 64, 'sha512')", False),  # unknown: not a number
    # Python: hashlib.pbkdf2_hmac(name, password, salt, iterations); PyCryptodome PBKDF2(pw, salt, dkLen, count)
    ("a.py", "k = hashlib.pbkdf2_hmac('sha256', pw, salt, 1000)", True),
    ("a.py", "k = hashlib.pbkdf2_hmac('sha256', pw, salt, 600_000)", False),
    ("a.py", "k = hashlib.pbkdf2_hmac('sha256', pw, salt, 1_000)", True),
    ("a.py", "k = hashlib.pbkdf2_hmac('sha256', pw, salt, 32)", True),
    ("a.py", "k = PBKDF2(pw, salt, 32, count=1000)", True),
    ("a.py", "k = PBKDF2(pw, salt, 64, 200000)", False),
    ("a.py", "kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=1000)", True),
    ("a.py", "kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600000)", False),
    # Java PBEKeySpec(password, salt, iterations, keyLength); Go pbkdf2.Key(password, salt, iter, keyLen, h)
    ("A.java", "KeySpec spec = new PBEKeySpec(pw, salt, 1000, 256);", True),
    ("A.java", "KeySpec spec = new PBEKeySpec(pw, salt, 310000, 256);", False),
    ("a.go", "dk := pbkdf2.Key(pw, salt, 4096, 32, sha256.New)", True),
    ("a.go", "dk := pbkdf2.Key(pw, salt, 600000, 32, sha256.New)", False),
])
def test_pbkdf2_reads_the_iteration_count(path: str, source: str, weak: bool) -> None:
    found = [h for h in hits(source + "\n", path) if h[1] == "Weak-KDF"]
    assert bool(found) is weak


# ------------------------------------------------------------------------------- likely noise


def test_likely_noise_marks_comments_tests_and_mentions() -> None:
    src = "import hashlib\n# old = hashlib.sha1(b'x')\nh = hashlib.md5(b'x')\nlabel = 'MD5 digest'\n"
    marks = {c.line_start: (c.detector, c.likely_noise) for c in scan_text("app.py", src)}
    # commented-out call, real call, mention in a string
    assert marks == {2: ("regex", True), 3: ("ast", False), 4: ("mention", True)}
    in_tests = scan_text("tests/test_app.py", src)
    assert [c.likely_noise for c in in_tests] == [True, True, True]


def test_likely_noise_ranks_last_even_with_a_higher_score(tmp_path: Path) -> None:
    (tmp_path / "tests").mkdir()
    # RSA in a test file (score about 6.3) would outrank AES-128 in product code (3.0) on score alone.
    (tmp_path / "tests" / "test_keys.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        + "".join(f"k{i} = rsa.generate_private_key(65537, 2048)\n" for i in range(3)))
    (tmp_path / "app.py").write_text("cipher = 'aes-128-cbc'\n")
    result = scan_repo_detailed(tmp_path, max_candidates=2)
    assert result.all_candidates[0].rank_score < result.all_candidates[1].rank_score
    assert [(c.file_path, c.likely_noise) for c in result.candidates] == [("app.py", False),
                                                                        ("tests/test_keys.py", True)]
    assert [c.likely_noise for c in result.all_candidates] == [False, True, True, True]


@pytest.mark.parametrize(("path", "expected"), [
    ("tests/test_auth.py", True), ("src/test_utils.py", True), ("tools/test-dist.js", True),
    ("lib/auth.spec.ts", True), ("pkg/x_test.go", True), ("docs/example.js", True), ("doc/sign.go", True),
    ("key_tester.py", False), ("src/testimony.ts", False), ("src/latest-docs.ts", False), ("src/docs.ts", False),
])
def test_paths_that_do_not_ship(path: str, expected: bool) -> None:
    from quantumpatch_engine.scanner.engine import is_test_path

    assert is_test_path(path) is expected


def test_algorithm_names_in_an_api_description_are_documentation() -> None:
    from quantumpatch_engine import scan_text

    spec = ("openapi: 3.1.0\ninfo:\n  title: x\ncomponents:\n  schemas:\n    Alg:\n      type: string\n"
            "      example: 'RS256'\n      enum: ['RS256', 'ES256']\n")
    hits = scan_text("api/openapi.yml", spec)
    assert hits and all(c.likely_noise for c in hits)
    swagger = '{\n  "swagger": "2.0",\n  "definitions": {"Alg": {"enum": ["RS256"]}}\n}\n'
    assert all(c.likely_noise for c in scan_text("api/swagger.json", swagger))
    # A real config that happens to mention an API spec stays a finding.
    config = "jwt_algorithm: 'RS256'\nopenapi_docs: true\n"
    assert any(not c.likely_noise for c in scan_text("config/app.yml", config))
    nested = "docs:\n  openapi: 3.1.0\njwt_algorithm: 'RS256'\n"   # a setting, not a top-level spec version
    assert any(not c.likely_noise for c in scan_text("config/app.yml", nested))


def test_go_struct_tags_are_metadata() -> None:
    from quantumpatch_engine import scan_text
    from quantumpatch_engine.scanner import parsers

    if not parsers.available("go"):
        pytest.skip("Go grammar not installed")
    src = ('package cfg\n\ntype OIDC struct {\n'
           '\tEncAlg string `json:"enc_alg" jsonschema:"enum=RSA-OAEP,enum=ECDH-ES"`\n'
           '\tSignAlg string `json:"sign_alg" jsonschema:"default=RS256"`\n}\n\n'
           'var Default = OIDC{SignAlg: "RS256"}\n')
    shown = [(c.line_start, c.algorithm) for c in scan_text("cfg/oidc.go", src) if not c.likely_noise]
    assert all(line > 6 for line, _ in shown)                        # nothing from the tags
    assert (8, "JWT-RS256") in shown                                  # the default it really sets
