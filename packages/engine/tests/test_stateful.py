"""Stateful-data classifier: which "drop-in" swaps would break data that already exists."""

from __future__ import annotations

from pathlib import Path

import pytest

from quantumpatch_engine import DataImpact, classify_data_impact


def impact(src: str, algorithm: str, line: int, path: str = "a.py", **kw) -> DataImpact:
    return classify_data_impact(src, algorithm=algorithm, language=None, line_start=line, file_path=path, **kw)


@pytest.mark.parametrize("path, src, algorithm, line, kind, why", [
    # passwords: rehash on login
    ("a.py", "def login(user, password):\n    h = hashlib.md5(password.encode()).hexdigest()\n    return h == user.pw\n",
     "MD5", 2, "stored", "password"),
    ("A.java", ("class A {\n  String hash(String pwd) throws Exception {\n"
               "    return hex(MessageDigest.getInstance(\"SHA-1\").digest(pwd.getBytes()));\n  }\n}\n"),
     "SHA-1", 3, "stored", "password"),
    ("a.php", "<?php\n$q = \"SELECT id FROM users WHERE name = ? AND hash = MD5(?)\";\n", "MD5", 2, "stored", "SQL"),
    # saved, compared, looked up
    ("a.py", "def upload(f, db):\n    digest = hashlib.md5(f.read()).hexdigest()\n    db.save(File(digest=digest))\n",
     "MD5", 2, "stored", "saved"),
    ("a.js", ("async function claim(code) {\n  const h = crypto.createHash('sha1').update(code).digest('hex');\n"
             "  return Invite.findOne({ codeHash: h });\n}\n"), "SHA-1", 2, "stored", "look up"),
    ("a.go", ("func Check(tok string, want string) bool {\n\tsum := fmt.Sprintf(\"%x\", md5.Sum([]byte(tok)))\n"
             "\treturn subtle.ConstantTimeCompare([]byte(sum), []byte(want)) == 1\n}\n"), "MD5", 2, "stored", "compared"),
    ("a.rb", "def verify(sig, body)\n  Digest::SHA1.hexdigest(body) == sig\nend\n", "SHA-1", 2, "stored", "compared"),
    ("a.py", "def remember(user, t):\n    user.token_hash = hashlib.sha1(t).hexdigest()\n", "SHA-1", 2, "stored", "field"),
    ("a.py", "def up(f, db):\n    db.save(File(digest=hashlib.md5(f.read()).hexdigest()))\n", "MD5", 2, "stored", "same line"),
    ("a.py", "def get(x):\n    return Invite.objects.filter(code=hashlib.sha1(x).hexdigest()).first()\n", "SHA-1", 2,
     "stored", "same line"),
    ("a.py", "def keep(d, out):\n    h = hashlib.md5(d).hexdigest()\n    out.write(h)\n", "MD5", 2, "stored", "saved"),
    # ciphertext decrypted later
    ("a.py", ("def enc(k, d):\n    return DES.new(k, DES.MODE_ECB).encrypt(d)\n\ndef dec(k, c):\n"
             "    return DES.new(k, DES.MODE_ECB).decrypt(c)\n"), "DES", 2, "stored", "decrypted later"),
    # other systems fix the algorithm
    ("a.py", ("def put(body):\n    md5 = base64.b64encode(hashlib.md5(body).digest())\n"
             "    headers['Content-MD5'] = md5\n"), "MD5", 2, "external", "Content-MD5"),
    ("a.py", "def avatar(email):\n    return GRAVATAR + hashlib.md5(email.lower()).hexdigest()\n", "MD5", 2,
     "external", "gravatar"),
    ("a.py", "key = rsa.generate_private_key(65537, 2048)\n", "RSA", 1, "external", "other parties"),
    # nothing kept
    ("a.py", "def etag(body):\n    tag = hashlib.md5(body).hexdigest()\n    resp.headers['ETag'] = tag\n",
     "MD5", 2, "none", ""),
    ("a.py", "def key(url):\n    cache_key = hashlib.md5(url.encode()).hexdigest()\n    return cache_key\n",
     "MD5", 2, "none", "cache"),
    ("a.py", "def page(url, redis, html):\n    cache_key = hashlib.md5(url).hexdigest()\n\n\n\n    redis.set(cache_key, html)\n",
     "MD5", 2, "none", "cache key"),
    ("a.py", "def page(url, store, html):\n    h = hashlib.md5(url).hexdigest()\n\n\n\n    cache.set(h, html)\n",
     "MD5", 2, "none", "cache"),
    ("a.py", "token = random.random()\n", "Weak-PRNG", 1, "none", ""),
    ("a.conf", "ssl_protocols TLSv1 TLSv1.1;\n", "TLS-Legacy", 1, "none", ""),
    # no evidence: unknown, the codemod keeps its own checks
    ("a.py", "def f(data):\n    h = hashlib.md5()\n    h.update(data)\n    print(h.hexdigest())\n", "MD5", 2, "", ""),
    ("a.py", "def f(data, db, other):\n    h = hashlib.md5(data).hexdigest()\n    db.save(other)\n    print(h)\n",
     "MD5", 2, "", ""),
    ("a.go", "func f(b []byte) {\n\th := sha1.New()\n\th.Write(b)\n\tlog.Println(h.Sum(nil))\n}\n", "SHA-1", 2, "", ""),
])
def test_classify(path: str, src: str, algorithm: str, line: int, kind: str, why: str) -> None:
    r = impact(src, algorithm, line, path)
    assert r.kind == kind, r
    assert why.lower() in r.reason.lower(), r.reason
    assert r.blocks_auto_fix == (kind in {"stored", "external"})
    if r.blocks_auto_fix:
        assert r.plan and r.evidence or algorithm == "RSA"


def test_password_plan_is_rehash_on_login() -> None:
    r = impact("def f(password):\n    return hashlib.md5(password).hexdigest()\n", "MD5", 2)
    assert "Rehash on login" in r.plan
    assert "Dual-read" in impact("c = DES.new(k).encrypt(d)\np = DES.new(k).decrypt(c)\n", "DES", 1).plan


def test_a_helper_is_judged_by_its_callers(tmp_path: Path) -> None:
    helper = "import hashlib\n\ndef digest(value):\n    return hashlib.md5(value).hexdigest()\n"
    (tmp_path / "util.py").write_text(helper)
    assert impact(helper, "MD5", 4, "util.py").kind == ""  # without the repo: unknown
    assert impact(helper, "MD5", 4, "util.py", repo_root=tmp_path).kind == ""  # never called
    (tmp_path / "views.py").write_text("from util import digest\n\ndef show(x):\n    print(digest(x))\n")
    assert impact(helper, "MD5", 4, "util.py", repo_root=tmp_path).kind == ""  # printed only
    (tmp_path / "auth.py").write_text("from util import digest\n\ndef login(u, password):\n"
                                      "    return digest(password) == u.hash\n")
    r = impact(helper, "MD5", 4, "util.py", repo_root=tmp_path)
    assert r.kind == "stored" and "auth.py:4" in r.reason and "Rehash on login" in r.plan
    (tmp_path / "auth.py").write_text("from util import digest\n\ndef claim(code):\n"
                                      "    h = digest(code)\n    return Invite.objects.filter(code=h).first()\n")
    r = impact(helper, "MD5", 4, "util.py", repo_root=tmp_path)
    assert r.kind == "stored" and "auth.py:4" in r.reason


def test_out_of_range_and_unknown_algorithms() -> None:
    assert impact("x = 1\n", "MD5", 9).kind == ""
    assert impact("x = 1\n", "Something", 1).kind == ""


# Patterns found by the held-out repository (mybb), written as generic cases.
@pytest.mark.parametrize("path, src, algorithm, line, kind, why", [
    # a digest as a key is matched with keys made elsewhere; CSS text mentioning "color" decides nothing
    ("a.php", "<?php\n$add = array(\n  md5('.alert') => array('class' => '.alert', 'values' => 'color: red;'),\n);\n",
     "MD5", 3, "stored", "key"),
    ("a.py", "def index(rows):\n    return {hashlib.md5(r.name).hexdigest(): r for r in rows}\n", "MD5", 2, "stored", "key"),
    ("a.php", "<?php\nfunction parse($names) {\n  foreach($names as $n) {\n    $id = md5($n);\n    $seen[$id] = 1;\n  }\n}\n",
     "MD5", 4, "stored", "look up"),
    # saved through a multi-line array
    ("a.php", ("<?php\nfunction log_search($db) {\n  $sid = md5(uniqid(microtime(), true));\n  $row = array(\n"
              "    \"sid\" => $db->escape_string($sid),\n    \"time\" => TIME_NOW,\n  );\n"
              "  $db->insert_query(\"searchlog\", $row);\n}\n"), "MD5", 3, "stored", "saved with $row"),
    # sent to another service
    ("a.php", ("<?php\nfunction stats($id) {\n  $info['clientid'] = sha1($id);\n"
              "  fetch_remote_file('https://stats.example/?'.http_build_query($info));\n}\n"), "SHA-1", 3, "external",
     "another service"),
    # a protocol that hashes a password is the protocol's choice, not a stored password hash
    ("a.php", ("<?php\nfunction cram_md5_response($password, $challenge) {\n  $a = 1;\n  $b = 2;\n  $c = 3;\n  $d = 4;\n"
              "  $e = 5;\n  return md5($password.$challenge);\n}\n"), "MD5", 8, "external", "cram_md5"),
    # braces inside regex strings don't end the function early
    ("a.js", "function css(t) {\n  const re = /[}]/;\n  const k = md5(t);\n  parsed[k] = 1;\n}\n", "MD5", 3, "stored",
     "look up"),
    ("a.php", ("<?php\nfunction s($db) {\n  $sid = md5(uniqid());\n  $row = array(\"sid\" => $sid);\n"
              "  $db->insert_query(\"t\", $row);\n}\n"), "MD5", 3, "stored", "saved with $row"),
])
def test_patterns_from_the_held_out_repo(path: str, src: str, algorithm: str, line: int, kind: str, why: str) -> None:
    r = impact(src, algorithm, line, path)
    assert r.kind == kind, r
    assert why.lower() in r.reason.lower(), r.reason


# --------------------------------------------------------------------------- wired into the scan, codemods, SARIF

def test_scans_move_unsafe_swaps_to_tier_2c_and_codemods_decline_them(tmp_path: Path) -> None:
    from quantumpatch_engine import (
        build_sarif,
        codemod_fix,
        scan_repo_detailed,
        scan_text,
    )

    saved = "def up(f, db):\n    digest = hashlib.md5(f.read()).hexdigest()\n    db.save(File(digest=digest))\n"
    printed = "def f(data):\n    h = hashlib.md5(data).hexdigest()\n    print(h)\n"
    (c,) = [c for c in scan_text("a.py", saved) if c.line_start == 2]
    assert (c.fix_tier, c.data_impact) == ("tier_2_review", "stored") and "Dual-write" in c.data_impact_plan
    (c2,) = [c for c in scan_text("b.py", printed) if c.line_start == 2]
    assert (c2.fix_tier, c2.data_impact) == ("tier_1_auto", "")

    r = codemod_fix(saved, algorithm="MD5", language=None, line_start=2, file_path="a.py")
    assert not r.applied and "Tier-2c" in r.reason and "Dual-write" in r.migration_plan
    assert codemod_fix(printed, algorithm="MD5", language=None, line_start=2, file_path="b.py").applied

    # a helper is judged by its callers only in a whole-repository scan
    (tmp_path / "util.py").write_text("import hashlib\n\ndef digest(value):\n    return hashlib.md5(value).hexdigest()\n")
    (tmp_path / "auth.py").write_text("from util import digest\n\ndef claim(code):\n    h = digest(code)\n"
                                      "    return Invite.objects.filter(code=h).first()\n")
    (hit,) = [c for c in scan_repo_detailed(tmp_path).all_candidates if c.algorithm == "MD5"]
    assert (hit.fix_tier, hit.data_impact) == ("tier_2_review", "stored") and "auth.py:4" in hit.data_impact_reason

    finding = c.to_finding("scan1")
    assert finding.data_impact == "stored" and finding.data_impact_plan
    props = build_sarif([finding])["runs"][0]["results"][0]["properties"]
    assert props["data_impact"] == "stored" and props["migration_plan"].startswith("Dual-write")
    assert "data_impact" not in build_sarif([c2.to_finding("scan1")])["runs"][0]["results"][0]["properties"]
