# 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
# Multi-stage, non-root, digest-pinned container image for the QuantumPatch CLI.
# Build from the repository root:
#   docker build -f packages/cli/Dockerfile -t quantumpatch-cli:local .
# Run offline against a mounted repository:
#   docker run --rm --network none -v "$PWD:/workspace:ro" quantumpatch-cli:local scan /workspace

FROM python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534 AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

COPY packages/engine ./packages/engine
COPY packages/cli ./packages/cli

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir "./packages/engine[parsers]" "./packages/cli"


FROM python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:${PATH}"

# git is used by `quantumpatch scan --diff`; ca-certificates by `tls-probe`
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /opt/venv /opt/venv

RUN groupadd --gid 10001 quantumpatch \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin quantumpatch \
    && mkdir -p /workspace \
    && chown quantumpatch:quantumpatch /workspace

USER quantumpatch
WORKDIR /workspace

ENTRYPOINT ["quantumpatch"]
CMD ["--help"]
