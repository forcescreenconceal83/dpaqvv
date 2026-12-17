# Scanner benchmarks

How accurate is the deterministic scanner? `run.py` scans a few real repositories, each pinned to an
exact commit in [`corpus.yaml`](corpus.yaml), and compares every hit with hand-written labels in
[`labels/`](labels). Latest numbers: [RESULTS.md](RESULTS.md).

```bash
pip install -e "packages/engine[parsers]"
python packages/engine/benchmarks/run.py                     # needs git and internet the first time
python packages/engine/benchmarks/run.py --update-results    # rewrite RESULTS.md
```

- **Precision:** of the hits, the share that are real. Low precision = noise that wastes people's time.
- **Recall:** of the real uses listed in the labels, the share the scanner found. Low recall = weak
  crypto that slips through.
- **Recall@15:** the same, counting only the top 15 hits, which is all the AI analyst is shown.
- **Shown, Precision shown, Recall shown:** the same, counting only hits not marked `likely_noise`
  (comment, test file, mention-only), which is what users see by default. If "Recall shown" drops
  below "Recall", a real use is being hidden as noise.

## Data impact (Tier 2c)

`data_impact.py` measures the stateful-data classifier the same way. Each `data_impact/<repo>.yaml`
pins a repository and labels every shown hash or cipher finding `block` (swapping it would break stored
or external data) or `safe`. Recall is the share of `block` findings the classifier blocks, precision
the share of blocked findings that should be. It exits 1 when a finding has no label.

```bash
python packages/engine/benchmarks/data_impact.py
```

mybb was held out while the classifier was written: at freeze it blocked 12 of 89 unsafe swaps (13%
recall, 92% precision); after fixing the general causes it found (digests used as keys, values saved
through arrays, string contents deciding "cache", protocol hints a few lines away) 84 of 89 (94%, 95%).

## When the scanner changes

Every hit must have a label, or the run fails. After changing rules or detectors:

1. Run `run.py`. If it lists unlabelled hits, run it with `--write-unlabeled`: they're added to
   `labels/<repo>.yaml` with `verdict: "?"`.
2. Look at each one in the repo (cloned under `~/.cache/quantumpatch-bench`) and set `real` or `noise`,
   with a short `why`.
3. Run `--update-results` and commit the labels with RESULTS.md, so the PR shows how precision and
   recall moved.

A label whose line no longer produces a hit is fine: if it's `real`, it now counts as a miss.

With the parsers installed, `run.py` scans the corpus twice, with and without Tree-sitter, and
RESULTS.md shows both totals. Labels must cover the hits of both runs.

## Held-out repositories

The repos used while writing a detector flatter it: its rules were shaped by them. So when a new
detector is written, one new repo is kept out until the code is frozen, then labelled, and its result
recorded below **before** fixing anything it reveals. After that it joins the regular corpus, and the
next detector needs a new one.

| Detector | Held-out repo | Shown | Precision shown | Recall | Recall shown |
|---|---|---:|---:|---:|---:|
| JS/TS Tree-sitter analyzer (2026-12) | openid-client | 34 (regex only: 40) | 15% (regex only: 12%) | 100% | 83% |
| Test folders from the project's test setup (2026-12) | web-push | 6 | 67% | 80% | 80% |
| Java/Kotlin Tree-sitter analyzer (2026-12) | auth0-android | 19 (regex only: 8) | 79% (regex only: 88%) | 100% (regex only: 47%) | 100% |
| Go Tree-sitter analyzer (2026-12) | certmagic | 10 (regex only: 11) | 100% (regex only: 73%) | 100% (regex only: 80%) | 100% |
| C# Tree-sitter analyzer (2026-12) | auth0-dotnet | 281 (regex only: 281) | 0% (regex only: 0%) | 0% (regex only: 0%) | 0% |
| C/C++ Tree-sitter analyzer (2026-12) | paho-mqtt-c | 11 (regex only: 10) | 55% (regex only: 50%) | 86% (regex only: 71%) | 86% |
| Full inventory at scale, Phase C exit check (2026-12) | authelia v4.39.15 | 299 | 16% | not measured | not measured |

What openid-client showed: 28 of the 29 false positives shown were test code in folders the scanner
doesn't recognise (`tap/`, `conformance/`, `tools/test-dist.js`), and error text built by a factory
(`throw CodedTypeError("...")`) wasn't treated as a message. Factory-made errors and `test-*` file names
were fixed afterwards (now 28 shown, 18%). Recognising test folders from what a project's `package.json`
test scripts run came next (scanner/layout.py): openid-client went to 5 shown, all real.

What web-push showed: its tests are in `test/`, so the new detector had nothing to add there, but its
test script (`mocha test/test*`) exposed a bug (a glob was cut at the wildcard, giving `test/test`; now
cut back to the folder). Its other false positives are a curve name taken for the wrong algorithm:
`createECDH('prime256v1')` is reported as ECDSA too, which is wrong where the key agreement happens and
right where the same call only generates a VAPID signing key. Telling them apart needs following the
keys, so it's left. The older `aesgcm` Web Push encoding (AES-128-GCM) is a miss.

What auth0-android showed: with regex only, recall was 47% (7 of 15) because the SDK stores JCA
transformations and protocol arrays in constants (`LEGACY_PKCS1_RSA_TRANSFORMATION`,
`RSA_TRANSFORMATION`, `ALGORITHM_RSA`, `TLS_V12_ONLY`) and uses Android `KeyProperties`. The frozen
Java/Kotlin Tree-sitter analyzer raised recall to 100% (15 of 15) and recall@15 from 47% to 87%,
while keeping `RSA/ECB/OAEPWithSHA-1AndMGF1Padding` out of `AES-ECB`. Its 4 false positives shown
are `KeyProperties.BLOCK_MODE_ECB` on an RSA `KeyGenParameterSpec` (not AES-ECB), two `Cipher.getInstance`
calls duplicating the `OAEPParameterSpec` SHA-1 config already reported above, and a `secp256r1` curve
param duplicating the EC `KeyPairGenerator` on the preceding line.

What certmagic showed: with regex only, precision shown was 73% (11 shown, 8 real) and recall was
80% (8 of 10) because import paths and Go type expressions (`*ecdsa.PrivateKey`) triggered `\bECDSA\b`
and `x509.ParsePKCS1PrivateKey` / `x509.ParseECPrivateKey` were missed. The frozen Go Tree-sitter
analyzer reached 100% precision shown (10 of 10), 100% recall (10 of 10) and 100% recall@15, while
rightly skipping `crypto/rand` and non-secret `math/rand/v2` jitter/shuffling uses.

What auth0-dotnet showed: `.csproj` test-project detection caught all 4 test projects (0 test hits
shown), XML doc comments and description mentions were suppressed, and the C# Tree-sitter analyzer
itself produced 0 false positives across 5,001 files. All 281 shown hits come from the generic regex
rules (`jwt.rs256`, `jwt.es256`, `asym.ecdsa`, `hash.sha1`) matching auto-generated Management API
DTO enum string constants in `src/Auth0.ManagementApi/Types/*Enum.cs` (e.g. `public const string
Rs256 = "RS256";`, describing Auth0 server-side options rather than executing crypto). The single
real use (`AsymmetricSignedDecoder.cs:10`) passes the SDK's own custom `JwtSignatureAlgorithm.RS256`
enum to `: base(...)`, which neither regex nor Tree-sitter recognises. It highlights a clear future
improvement: quieting string-constant DTO/enum declarations that are never passed to a crypto API.

What paho-mqtt-c showed: the frozen C/C++ Tree-sitter analyzer caught Windows CryptoAPI
`CryptCreateHash(..., CALG_SHA1, ...)` (`src/SHA1.c:28`) that regex missed, raising recall from
71% (5 of 7) to 86% (6 of 7), precision shown from 50% to 55%, and recall@15 from 43% to 71%, while
suppressing `#include "SHA1.h"`, all non-secret `rand()` calls (reconnect jitter, WebSocket masking
fallback), and all 76 test/fixture hits. Its 5 false positives shown are 2 logging lookup-table
entries (`SSL3_VERSION`, `TLS1_VERSION` in `SSLSocket_get_version_string`), plus 3 `SHA1_Init(`
regex matches on a header prototype, a wrapper signature, and a `#ifdef SHA1_TEST` self-test block.
Its 1 miss is `TLSv1_2_client_method()` (OpenSSL < 1.1 TLS 1.2 pin, `src/SSLSocket.c:599`).

What authelia showed (Phase C's exit check: a full inventory of a large polyglot repo; Go, TypeScript and
YAML, about 211k lines, commit `b1d9a49`): the scan takes 28 s (23 s regex only) and 66 MB, finds 1,077
hits, and its SARIF and CBOM hold all 856 that aren't comments or mentions, each a unique CBOM
occurrence. Only the 299 shown were labelled (recall wasn't measured, and it isn't in the corpus: that
would need all 1,077 labelled). 47 are real (key generation and parsing, signature and curve choices,
accepted legacy TLS versions, SHA-1 ETags and `x5t` thumbprints). The noise: 111 algorithm names in
`api/openapi.yml` examples and enums, 77 test keys and configs in `internal/configuration/test_resources/`,
23 in the integration-test environment `internal/suites/`, and 41 in Go source: string constants that
name algorithms (`SigningAlgRSAUsingSHA256 = "RS256"`), struct tags (`jsonschema:"enum=ECDH-ES,..."`),
CLI help and error text, and curve comparisons. Fixed afterwards: API descriptions (OpenAPI, Swagger,
AsyncAPI) are marked likely noise, folder names built on "test" (`test_resources`, `test-data`,
`integration_tests`, `testutil`) are test folders, and Go struct tags are quiet: 105 shown, 45%, with the
main benchmark unchanged. Left for later: algorithm-named string constants (a constant is also where an
app picks its algorithm, so it needs care) and `suites/`, which isn't a test folder by name.

## Labelling rules

A hit or a use is **real** when it belongs in a crypto inventory or needs migrating:

- code that runs a weak or quantum-vulnerable algorithm in the product or its build/release scripts
  (signing tokens with RS256, hashing passwords with MD5, release checksums with MD5);
- the place an algorithm is chosen or configured (a JWT `algorithm`, a passkey algorithm list, TLS settings);
- key and certificate material in the repo (a PEM key, a certificate and what it's signed with);
- importing a library whose only job is a weak algorithm (`require('md5')`);
- weak randomness (`random`, `Math.random`) **only when the value is a secret**: a password,
  token, API key, OTP, session id or key.

Everything else the scanner flags is **noise**:

- comments, docs and lesson text, and words in names (mention-only matches);
- tests and test fixtures, which aren't shipped (the product code they test is what counts);
- commented-out code;
- uses that aren't weak: HMAC-SHA1, bcrypt, SHA-256 checksums, random numbers that aren't secrets;
- an algorithm name used as data rather than to do crypto (comparing a token header with `'RS256'`).

One use = one place that performs, configures or stores crypto. Calls that just pass an existing key or
token along aren't counted again.

**Finding misses (recall):** after labelling the hits, search the repo for crypto APIs and key material
(hash, cipher, sign/verify, key generation, JWT, PEM headers, random) outside tests and vendored code. Add
each real use the scanner missed with `found_by: review`. Note what you deliberately didn't count in a
comment at the end of the file.

Labels are judgement calls, so each one says why. Disagree? Change it in a PR and say why.
