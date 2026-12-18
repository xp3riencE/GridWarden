# syntax=docker/dockerfile:1
#
# GridWarden security gateway image.
#   docker build -t gridwarden .
#   docker run -p 8080:8080 -v gridwarden-data:/data gridwarden
#
# Stage 1 builds a self-contained virtualenv; stage 2 copies only that venv into a clean,
# minimal runtime image that runs as an unprivileged user.

ARG PYTHON_IMAGE=python:3.13-slim

# ------------------------------------------------------------------------------ builder
FROM ${PYTHON_IMAGE} AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:${PATH}"

WORKDIR /build
# Only what the wheel build needs (see .dockerignore).
COPY pyproject.toml README.md LICENSE ./
COPY src ./src

# Non-editable install with the S3 extra (boto3) so the image works with MinIO / AWS S3.
RUN pip install --upgrade pip \
    && pip install ".[s3]"

# ------------------------------------------------------------------------------ runtime
FROM ${PYTHON_IMAGE} AS runtime

LABEL org.opencontainers.image.title="GridWarden" \
      org.opencontainers.image.description="AI-powered protection layer for cloud object storage" \
      org.opencontainers.image.licenses="MIT"

ENV PATH="/opt/venv/bin:${PATH}" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    GW_DATA_DIR=/data \
    GW_HOST=0.0.0.0 \
    GW_PORT=8080

# Unprivileged system user with a fixed UID/GID (handy for volume permissions).
RUN groupadd --system --gid 10001 gridwarden \
    && useradd --system --uid 10001 --gid gridwarden --home-dir /nonexistent --no-create-home \
       --shell /usr/sbin/nologin gridwarden \
    && mkdir -p /data \
    && chown gridwarden:gridwarden /data \
    && chmod 0700 /data

COPY --from=builder /opt/venv /opt/venv

WORKDIR /app
USER gridwarden:gridwarden

# SQLite database, master key (if GW_MASTER_KEY is unset), admin token, models, local objects.
VOLUME ["/data"]
EXPOSE 8080

# python:slim has no curl; use the standard library. 200 = services are up (models may still be
# training in the background - the gateway is protected by the rules meanwhile).
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
    CMD ["python", "-c", "import os, sys, urllib.request; port = os.environ.get('GW_PORT', '8080'); r = urllib.request.urlopen(f'http://127.0.0.1:{port}/healthz', timeout=4); sys.exit(0 if r.status == 200 else 1)"]

CMD ["gridwarden", "serve"]
