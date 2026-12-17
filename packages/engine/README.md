# QuantumPatch Engine

Pure Python Post-Quantum Cryptography (PQC) analysis library powering the QuantumPatch CLI, GitHub Action, MCP server, and SaaS API.

Licensed under **Apache-2.0** (see [LICENSE](https://github.com/Abbas-coding/quantumpatch/blob/main/packages/engine/LICENSE)).

## Public API

Import from `quantumpatch_engine` only. Everything in its `__all__` is the public API that the
CLI, the MCP server and the agent plugins build on. Submodules (`quantumpatch_engine.scanner.engine`,
`quantumpatch_engine.llm`, …) are internal and can change in any release.

```python
from pathlib import Path
from quantumpatch_engine import detect_language, scan_text

language = detect_language(Path("app.py"))          # "python", or None for files the engine skips
for hit in scan_text("app.py", source, language, include_mentions=False):
    print(hit.line_start, hit.algorithm, hit.fix_tier, hit.recommended_target)
```

| Area | Names |
|---|---|
| Scanning | `scan_text`, `scan_repo`, `scan_repo_detailed`, `scan_git_diff`, `get_git_diff_changed_lines`, `detect_test_layout`, `TestLayout`, `detect_language`, `audit_repo_dependencies`, `validate_github_repo_url`, `Candidate`, `ScanResult`, `ALGOS` |
| Results and reports | `Finding`, `FixTier`, `Severity`, `ScanStatus`, `ScanDetail`, `ScanMetrics`, `compute_readiness_score`, `rescore_findings`, `build_cbom`, `generate_cbom`, `build_sarif`, `build_executive_report`, `CRYPTO_TARGET_MATRIX` |
| Fixes and verification | `apply_deterministic_tier1_fix`, `verify_file`, `verify_patch`, `make_unified_diff`, `safe_resolve_path` |
| Policy | `PolicyConfig`, `load_policy`, `apply_policy`, `evaluate_gates`, `render_starter_policy_yaml` (+ `PolicyGates`, `PolicyGateResult`, `PolicySuppression`) |
| TLS | `probe_tls`, `probe_tls_sync`, `TLSProbeError` |

**A scanner hit (`Candidate`)** has, among others: `file_path` (relative, `/`-separated),
`line_start`/`line_end`, `language`, `algorithm`, `detector` (`"ast"`, `"key"` for a parsed key
or certificate, `"regex"`, or `"mention"`: a low-confidence keyword in a comment or name), `in_comment`, `in_test_file`,
`likely_noise`, `confidence`, `fix_tier`, `recommended_target`, `standard_ref` and `severity`.

`likely_noise` is true for hits in a comment (including `/* */` blocks and docstrings), in a test
file, or that only mention an algorithm's name. Hide these by default: in the benchmark 601 of 602
were noise (the real one: a JWE `'RSA-OAEP'` default caught only as a mention). They stay in the
results so a full inventory can still include them, and they rank after all other hits.
`Candidate.to_finding(scan_id)` turns it into a `Finding`, the stored and reported form.

`fingerprint` (on `Candidate` and `Finding`) identifies a finding across commits: it is built from
the file, the algorithm and the line's code, not the line number (`compute_fingerprint`), so it
survives code moving and changes when the line itself changes. Use it to match suppressions and
to recognise a finding in a later scan. SARIF output carries it as `partialFingerprints`, and the
CBOM as each occurrence's `bom-ref`.

**Rules for changing it** (enforced by `tests/test_public_api.py`):
- Adding names or fields is always fine.
- Removing or renaming a public name or a `Candidate`/`Finding` field breaks other packages:
  keep the old one working, or agree the change with whoever maintains the CLI, MCP and plugins.
- `import quantumpatch_engine` must stay light (no LLM libraries), because hooks and the CLI
  import it on every run.

## What the scanner finds

- **Python:** parsed with `ast`. Weak hashes and ciphers, RSA/EC/DSA/DH key generation, JWT
  algorithms, Django weak password hashers, legacy TLS constants, weak randomness that reaches a
  secret (assigned to it, returned from a function named like one, or stored under a key named
  like one), and fast hashes such as SHA-256 applied to a password.
- **JS/TS, Java/Kotlin, Go, C#, C/C++, PHP, Ruby:** regex rules for the same families, plus WebAuthn/passkey
  algorithm lists (COSE identifiers), XML Signature / XML Encryption algorithm URIs (SAML) and
  PBKDF2 iteration counts.
- **Installing the parsers:** not on PyPI yet, so install from a checkout of this repository:
  `pip install "./packages/engine[parsers]"`. (Installing `quantumpatch-engine` by name from PyPI
  would fetch whatever someone else registered under that name.)
- **JS/TS with the parsers installed** (the `parsers` extra): each file is
  also read as a Tree-sitter syntax tree. That follows imports and aliases
  (`import { createHash as h } from "node:crypto"`) and constants (`const ALG = "md5"`, enum members,
  config-object fields, `process.env.X || "md5"` defaults); reads WebCrypto parameter objects and
  library APIs by the module they come from (`xml-encryption`, `node-forge`, `node-rsa`, `elliptic`,
  `tweetnacl`, `@noble/curves`, libsodium, `jsonwebtoken`, `jose`); reports `Math.random()` that ends up
  in a secret; and marks as mentions the strings that are only compared against (`alg === "RS256"`,
  `case "sha1":`), logged, thrown as error text, or used as a TypeScript type. These hits have
  detector `"ast"`. Without the parsers, or with `QP_PARSERS=off`, the regex rules run alone.
- **Java/Kotlin with the parsers installed** (the `parsers` extra): each
  `.java` and `.kt` file is also read as a Tree-sitter syntax tree (`scanner/jvm_ast.py`). That
  follows imports, static imports, Kotlin `as` aliases, wildcards, constants (`final`, `const val`,
  `companion object`, `?:` defaults) and enum entries; reads JCA factories and specs (`MessageDigest`,
  `Cipher` without confusing `RSA/ECB` with `AES-ECB`, `Signature`, `KeyPairGenerator`, `KeyFactory`,
  `KeyAgreement`, `KeyGenerator` `.init(128)`, `SecretKeyFactory`, `Mac` quieting `HmacSHA1`,
  `SSLContext`, `PBEKeySpec`, `ECGenParameterSpec`, `setEnabledProtocols`); detects Apache
  `DigestUtils`, Guava `Hashing`, Spring Security weak encoders, Auth0 `java-jwt`, JJWT, Nimbus,
  BouncyCastle, OkHttp `TlsVersion` and Android `KeyProperties`; flags fast hashes over passwords
  and weak PRNGs into secrets; and marks strings in comparisons, `switch`/`when` labels, logs,
  exceptions and deprecation/suppression annotations as mentions.
- **Go with the parsers installed** (the `parsers` extra): each `.go` file is
  also read as a Tree-sitter syntax tree (`scanner/go_ast.py`). That follows import aliases, dot
  imports and `/vN` module paths (ignoring blank imports and distinguishing `crypto/rand` from
  `math/rand` and `math/rand/v2`); tracks constants, hash writers, 16-byte AES keys and `rand.New`
  instances per function; reads `crypto/*`, `golang.org/x/crypto/*`, `tls.Config` versions and
  cipher suites, `crypto/x509` signature constants, `golang-jwt/jwt`, `go-jose`, `jwx/jwa` and
  `goxmldsig`; quiets `hmac.New(sha1.New, ...)`, `pbkdf2.Key(..., sha1.New)`, safe TLS versions,
  comparisons, `switch` labels, `strings` checks, logs and errors.
- **C# with the parsers installed** (the `parsers` extra): each `.cs` file is
  also read as a Tree-sitter syntax tree (`scanner/csharp_ast.py`). That follows `using` aliases,
  `using static`, constants and per-method tracking (`SHA256.Create`/`ComputeHash(password)`,
  `Aes.Create` with `CipherMode.ECB` or `KeySize = 128` including object initializers, and
  `new Random()` instances); reads `System.Security.Cryptography`, `Rfc2898DeriveBytes`,
  `KeyDerivation.Pbkdf2`, `SslProtocols` / `SecurityProtocolType` (quieting `Tls12 | Tls13`),
  `SecurityAlgorithms`, `JWT.Algorithms`, `Jose` and BouncyCastle.NET; never flags
  `RandomNumberGenerator` or `HMACSHA1`; and quiets `using` directives, types, comparisons, `switch`
  statements/expressions, logs, exceptions and `[Obsolete]`/`[SuppressMessage]` attributes (keeping
  code inside `$"...{expr}"` interpolations).
- **C/C++ with the parsers installed** (the `parsers` extra): each `.c`,
  `.h`, `.cc`, `.cpp`, `.cxx`, `.hh`, `.hpp` and `.hxx` file is also read as a Tree-sitter syntax
  tree (`scanner/c_ast.py`; `.h` headers parse with `tree-sitter-cpp` so both C and C++ headers
  work). That resolves `#define` macros, `const`/`constexpr` values and adjacent string
  concatenation; detects OpenSSL/BoringSSL/LibreSSL (`EVP_*`, `RSA_*`, `EC_KEY_*`, `PKCS5_PBKDF2_*`,
  TLS protocol versions, `SSL_OP_NO_TLSv1_3` and non-negated weak cipher lists), mbedTLS, GnuTLS,
  Apple CommonCrypto, Windows CryptoAPI/BCrypt, libgcrypt, Crypto++, `jwt-cpp` and `libjwt`;
  quiets `HMAC(EVP_sha1(), ...)`, PBKDF2-SHA1, safe `SSL_CTX_set_min_proto_version(..., TLS1_2_VERSION)`,
  `SSL_OP_NO_SSLv*`/`SSL_OP_NO_TLSv1*`, negated `!RC4`/`!MD5` cipher specs, `#include`s, types,
  comparisons, `case` strings, logs and `throw` messages; and flags `rand()`/`std::mt19937` only
  when flowing into secrets (never `RAND_bytes` or `std::random_device`).
- **Keys and certificates** (`.pem`, `.key`, `.crt`, `.cer`, `.csr`, `.pub`, `id_rsa`, `authorized_keys`,
  and PEM blocks or SSH keys embedded in any file): the DER inside is read to report the real key
  type and size, a certificate's key and signature hash, and DH/DSA parameters. Encrypted private
  keys and post-quantum keys aren't reported.
- **Configs (`scanner/configs.py`):** structured parsers for **nginx** (`ssl_protocols`, `ssl_ciphers`
  ignoring negated `!RC4`/`!MD5`/`!3DES` exclusions, classical-only `ssl_ecdh_curve`, `ssl_dhparam`),
  **Terraform / HCL** (`.tf`/`.tfvars`/`.hcl`: AWS/GCP/Azure TLS policies, minimum TLS floors, KMS
  and Key Vault RSA/ECDSA specs, `tls_private_key`), and **Kubernetes / Helm YAML** (cert-manager
  `Certificate` keys, Ingress `ssl-protocols`/`ssl-ciphers`, Traefik/Istio `TLSOption`/`Gateway`
  versions and cipher suites).
- **Manifests & lockfiles (`audit_repo_dependencies`, `scanner/manifests.py`):** classifies crypto
  dependencies (`pqc_ready`, `hybrid_capable`, `classical_only`, `deprecated_unsafe`) across Python
  (`requirements.txt`, `pyproject.toml`), Node (`package.json`, `package-lock.json`), Go (`go.mod`),
  Rust (`Cargo.toml`, `Cargo.lock`), Swift (`Package.swift`, `Package.resolved`), .NET (`*.csproj`),
  Maven (`pom.xml`), and Gradle (`build.gradle`, `build.gradle.kts`).

Comments (including `/* */` blocks and docstrings), test files, examples and docs, and bare mentions
of an algorithm's name are reported with `likely_noise` set.

**Which files are tests** comes from folder and file names (`test/`, `__tests__/`, `*.spec.ts`,
`x_test.go`, Gradle's `androidTest/`...) and, for a whole repo, from its own test setup
(`detect_test_layout`, scanner/layout.py): the folders and files that `package.json` test scripts run
(found by script name or by the runner they call), pytest `testpaths`, Playwright `testDir`, Maven
`pom.xml` test source/resource directories (`build-helper-maven-plugin` `add-test-source`), and
Gradle `build.gradle` / `build.gradle.kts` custom test source sets, .NET `*.csproj` test projects
(`<IsTestProject>true</IsTestProject>`, SDK `PackageReference` or legacy .NET Framework
`Reference`), and CMake `CMakeLists.txt` test subdirectories and CTest/GTest/Catch2 targets. A folder a
build, release or start script uses, that holds the package's entry points, that the main tsconfig
compiles, that is a Maven/Gradle `main` source directory, that is a production `.csproj`, or that
is a CMake `src/`/`include/`/`lib/` folder is never counted as tests. `scan_repo_detailed` and `scan_git_diff` use it and list
what they found in `ScanResult.test_paths` (path -> reason); for a single file, pass
`scan_text(..., test_layout=...)`. How well this works on real code is measured in
[benchmarks/](benchmarks/README.md).

## Fixing Tier-1 findings: codemods first

`codemod_fix(content, algorithm=..., language=..., line_start=..., fingerprint=..., repo_root=...)`
rewrites one finding with a fixed rule (no AI) and returns a `CodemodResult`: `applied`, the new
`content`, the `rule` and a `summary`, or a `reason` when it declines. It changes only the finding's
line (located by fingerprint, so earlier fixes that shift lines don't matter), and afterwards checks
that the finding is gone, nothing new appeared and Python still parses.

It covers MD5/SHA-1 -> SHA-256 (Python, Node, CryptoJS, Java/Kotlin, Go with automatic import
updates, C# `Create`/`HashData`, PHP, Ruby), legacy TLS versions (nginx, Node, Go including
`VersionSSL30`, Java/Kotlin, C# `SslProtocols`/`SecurityProtocolType`, Python `TLSVersion`) and weak
randomness (Python `random`, Java `Random`). It declines, with the
reason, when the swap isn't safe on its own: a password is hashed (use Argon2id or bcrypt), a hash
helper is called with a password elsewhere in the repository (`repo_root`), a protocol expects MD5
(Content-MD5, ETag, `.md5` files), ciphers, AES key sizes and KDF costs (key sizes or stored data
change), Python `ssl.PROTOCOL_*` (client or server?), and Go hashes using `[16]byte`/`[20]byte`,
custom/dot import aliases, or a shadowed `sha256` identifier.
Declined findings go to the AI remediator or a person.

## Data that outlives the swap: Tier 2c

Swapping MD5 for SHA-256 compiles, and still breaks the product when the old algorithm's output is
still around: password hashes in a users table, a digest saved or used as a lookup key, ciphertext in a
database, or a value another system checks (S3 Content-MD5, Gravatar, CRAM-MD5).
`classify_data_impact(content, algorithm=..., line_start=..., file_path=..., repo_root=...)` reads the
code around a finding and returns a `DataImpact`: `kind` is `"stored"`, `"external"`, `"none"` (cache
keys, ETags, weak randomness, TLS settings) or `""` (no evidence), with a `reason`, the `evidence`
lines and a migration `plan` (rehash on login, dual-write, dual-read, coordinate with the other side).
With `repo_root` a helper function is judged by its callers.

Scans set `Candidate.data_impact`, `data_impact_reason` and `data_impact_plan`, and a Tier-1 finding
that is `"stored"` or `"external"` becomes `tier_2_review` (Tier 2c: never auto-patched).
`codemod_fix` declines it with the reason and returns the plan in `CodemodResult.migration_plan`.
SARIF carries the three fields as result properties. Accuracy is measured by
`benchmarks/data_impact.py` (see [benchmarks/](benchmarks/README.md)).

## Tier 2: which migrations can become automatic (2a / 2b / 2c)

Tier-2 findings get a class (`tier2_class` on candidates and findings, `assess_tier2()` for one finding):

- **2a, `config`** (preview): a TLS key-exchange group list that pins classical groups: nginx `ssl_ecdh_curve` /
  `ssl_conf_command Groups`, Go `CurvePreferences`, OpenSSL `Groups` / `Curves`. Go 1.24+ and OpenSSL 3.5+
  offer the hybrid post-quantum group `X25519MLKEM768` by default, and an explicit list switches that off.
  `hybrid_kex_fix()` puts `X25519MLKEM768` first and keeps every existing group for older peers.
- **2b, `in_repo`** (beta: an AI writes the change): a signature protocol this repository both signs and verifies (Go: golang-jwt, lestrrat-go/jwx,
  `ed25519` / `ecdsa` / `rsa`; `analyze_protocols()`), with no published verification keys (JWKS, `.well-known`,
  public-key routes) and no certificates. Preconditions: both ends found, keys not published, signatures expire,
  Go 1.27+ (`crypto/mldsa`), tests next to the verifying code, policy. The fix is written by an AI agent under a
  fixed rollout (`tier2_agent.py`): verification accepts the old algorithm AND ML-DSA, ML-DSA signing sits behind
  a switch that is off, a new key, standard library only, tests added. Guardrails (`check_patch`) reject anything
  else, and the sandbox must build and test it; it then gets its own pull request. Flipping the switch is a
  person's decision.
- **2c, `cross_boundary`**: stored data or another system depends on it (see Tier 2c above), or it is key or
  certificate material. Never automatic.

Each 2a finding lists its **preconditions** (`tier2_preconditions`: id, label, met / unmet / unknown, detail,
how to unlock): the library supports the hybrid group (Go 1.24+ from `go.mod`'s `go` / `toolchain` lines,
OpenSSL 3.5+ declared in the policy, since the server's OpenSSL isn't visible in a repository), TLS 1.3 isn't
excluded, Go's `tlsmlkem=0` isn't set, and **the repository's `quantumpatch.yaml` allows it**. Tier-2
pull requests are off by default:

```yaml
tier2:
  auto_pr: true                  # default false
  allowed_classes: [config]      # config (2a), in_repo (2b); cross_boundary (2c) is refused
  runtime:
    openssl: "3.5"               # where nginx / OpenSSL-configured servers run
```

The web app applies a 2a fix only when every precondition is met, then verifies it like Tier 1 (syntax,
re-scan, sandbox) and reverts it if that fails; otherwise the fix is a review diff that says what's missing.
More platforms (Java, Node.js, Caddy, HAProxy, Envoy, Apache, cloud load-balancer policies) come later.

## Verifying fixes: syntax everywhere, then a sandbox

The verifier checks each patched file: Python with `py_compile`, JavaScript with `node --check`, JSON,
YAML and TOML with their parsers, and every language with a Tree-sitter grammar (TypeScript/TSX, Java,
Kotlin, Go, C#, C/C++) for parse errors. A patch fails only for errors the original file didn't have,
so grammar blind spots (macros, templates) never blame a fix. It then re-scans the file.

`run_sandbox(repo_root, changed_files)` goes further: it builds, typechecks and tests the whole patched
tree in Docker, **with no network, ever** (`--network none`, all capabilities dropped,
`no-new-privileges`, read-only root, the code mounted read-only, user `nobody`, memory / CPU / process
and time limits, capped output), on copies of the repository. Checks: Python `compileall`, Go
`build` / `vet` / `test`, `node --check` on changed JavaScript. Every failing check is re-run on the
original code (`git archive HEAD`): failing there too is *inconclusive* (often a dependency the sandbox
can't download), passing there means the patch broke it (*failed*). It returns a `SandboxReport`
(`passed`, `failed`, `inconclusive` or `unavailable` without Docker) with each check's result and output.
`docker_available()` says whether a daemon answers. Images can be changed with `QP_SANDBOX_PYTHON_IMAGE`,
`QP_SANDBOX_GO_IMAGE` and `QP_SANDBOX_NODE_IMAGE`.

Running containers means talking to a Docker daemon, and access to a daemon is root on its host. Run
the sandbox where Docker already belongs (a developer machine, CI, a dedicated worker), or point
`DOCKER_HOST` at a rootless daemon; never mount the host's `/var/run/docker.sock` into the web backend.

`apply_deterministic_tier1_fix` is the older entry point; give it `line_start`/`fingerprint`,
`language`, `file_path` and `repo_root` to get the same per-finding behaviour.
