# QuantumPatch CLI (`quantumpatch`)

Deterministic Post-Quantum Cryptography (PQC) scanner, policy gate, CycloneDX 1.6 CBOM exporter, SARIF 2.1.0 generator, Tier-1 auto-remediator, and live TLS `X25519MLKEM768` probe.

## Install

Not on PyPI yet, so install it from GitHub. You need Python 3.11+ and git.

With [uv](https://docs.astral.sh/uv/) (its own isolated environment, `quantumpatch` on your `PATH`):

```bash
uv tool install --with "quantumpatch-engine[parsers] @ git+https://github.com/Abbas-coding/quantumpatch.git#subdirectory=packages/engine" \
  "quantumpatch @ git+https://github.com/Abbas-coding/quantumpatch.git#subdirectory=packages/cli"
```

Or with pip, inside a virtual environment:

```bash
pip install "quantumpatch-engine[parsers] @ git+https://github.com/Abbas-coding/quantumpatch.git#subdirectory=packages/engine" \
  "quantumpatch @ git+https://github.com/Abbas-coding/quantumpatch.git#subdirectory=packages/cli"
```

## Usage

Start with `quantumpatch scan .` in a repository: no account, no AI, and nothing leaves your machine. It only reads.

```bash
quantumpatch scan .                     # what's there, most urgent first
quantumpatch fix . --dry-run            # which safe (Tier 1) fixes would be made
quantumpatch fix .                      # make them; review with `git diff`
quantumpatch init .                     # add a policy file: quantumpatch.yaml
```

Everything else:

```bash
quantumpatch scan . --format sarif --out results.sarif --cbom-out cbom.json
quantumpatch scan . --diff origin/main...HEAD --fail-on-tier1    # only what a branch changed
quantumpatch cbom . --out cbom.json --validate
quantumpatch deps .
quantumpatch tls-probe cloudflare.com --require-pqc
```

**Exit codes:** `0` fine, `1` a policy gate failed (the reasons are printed) or something went wrong, `2` wrong usage. So
`scan` can fail a CI job by itself: with gates from `quantumpatch.yaml`, or `--fail-on-tier1`, `--fail-on-severity`,
`--fail-on-wave` and `--min-score`.

**Hidden by default:** hits in tests, comments and documentation. `--include-noise` shows them.

## Docker image

Build the multi-stage, non-root CLI image from the repository root:

```bash
docker build -f packages/cli/Dockerfile -t quantumpatch-cli:local .
```

Run an offline scan against any local repository mounted read-only:

```bash
docker run --rm --network none -v "$PWD:/workspace:ro" quantumpatch-cli:local scan /workspace
```

The container runs as unprivileged user `quantumpatch` (UID `10001`), uses a digest-pinned Python base image, bundles the Tree-sitter parsers offline, and has no network-dependent entrypoint.
