# free signals: https://194-242-56-10.sslip.io/m/gh
FROM python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

# git is required for repository cloning/diffing; nodejs is used by verifier syntax checks
RUN apt-get update \
    && apt-get install -y --no-install-recommends git nodejs ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install decoupled core engine package first, then backend dependencies
COPY packages/engine ./packages/engine
COPY backend/requirements.txt ./backend/requirements.txt
# pip goes afterwards: the running app never installs anything, and pip carries its own copies of other packages
RUN pip install "./packages/engine[parsers]" -r ./backend/requirements.txt \
    && pip uninstall --yes --root-user-action=ignore pip

COPY backend ./backend

# /data/repos holds cloned repositories (a volume in docker-compose.yml); it must be
# owned by the app user so a freshly created volume is writable.
RUN useradd --create-home --shell /bin/bash quantumpatch \
    && mkdir -p /data/repos \
    && chown -R quantumpatch:quantumpatch /app /data/repos
USER quantumpatch

WORKDIR /app/backend
EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
