# syntax=docker/dockerfile:1
# AI Harness Platform (Release 1) - Hardened Production Container Image
#
# Supply-chain policy:
#   1. Pin an approved, vulnerability-scanned internal mirror base image digest:
#        docker build \
#          --build-arg BASE_IMAGE=<internal-registry>/python:3.12-slim@sha256:<64-hex> \
#          --build-arg USE_HASH_LOCK=true .
#   2. Generate requirements.lock with `pip-compile --generate-hashes requirements.lock.in`
#      so production builds install strictly via `pip install --require-hashes`.

ARG BASE_IMAGE=python:3.12-slim-bookworm@sha256:0000000000000000000000000000000000000000000000000000000000000000
FROM ${BASE_IMAGE}

ARG USE_HASH_LOCK=false

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONFAULTHANDLER=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    TMPDIR=/tmp

RUN groupadd --gid 10001 harness \
    && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /app --shell /usr/sbin/nologin harness

WORKDIR /app

COPY --chown=root:root pyproject.toml /app/pyproject.toml
COPY --chown=root:root requirements.lock* /app/
COPY --chown=root:root src/ /app/src/
COPY --chown=root:root schema/ /app/schema/
COPY --chown=root:root deploy/ /app/deploy/

RUN if [ "${USE_HASH_LOCK}" = "true" ]; then \
        test -f /app/requirements.lock \
        && pip install --no-cache-dir --require-hashes -r /app/requirements.lock \
        && pip install --no-cache-dir --no-deps . ; \
    else \
        pip install --no-cache-dir ".[postgres]" ; \
    fi \
    && chmod -R u=rwX,go=rX /app

# 8443: HTTPS API listener (gateway traffic)
# 9108: Worker internal Prometheus metrics and health probes
# 9109: API internal Prometheus metrics and health probes
EXPOSE 8443 9108 9109

USER 10001:10001

ENTRYPOINT ["harness"]
CMD ["api"]
