# syntax=docker/dockerfile:1.7

# ==============================================================================
# Stage 1: Builder (Fast dependency & wheel compilation with uv)
# ==============================================================================
FROM python:3.12-slim-bookworm AS builder

COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /usr/local/bin/

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    gcc \
    g++ \
    git \
    libffi-dev \
    libmagic-dev \
    liblzo2-dev \
    zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

RUN uv venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

WORKDIR /build

COPY pyproject.toml README.md ./
COPY src/ ./src/

# Install production dependencies, YARA, and flash filesystem extractors via uv
RUN --mount=type=cache,target=/root/.cache/uv \
    uv pip install --python /opt/venv/bin/python ".[yara]" jefferson ubi_reader


# ==============================================================================
# Stage 2: Production Runtime (Minimal footprint + native firmware & QEMU tools)
# ==============================================================================
FROM python:3.12-slim-bookworm AS runtime

LABEL org.opencontainers.image.title="firmware-analyzer-platform" \
      org.opencontainers.image.description="Containerized firmware extraction, SCA, and static/QEMU analysis engine" \
      org.opencontainers.image.licenses="GPL-3.0-or-later"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    FA_MODE="api" \
    FA_WORKDIR="/work" \
    FA_RUNS_DIR="/work/runs"

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    file \
    libmagic1 \
    liblzo2-2 \
    squashfs-tools \
    p7zip-full \
    unzip \
    xz-utils \
    cpio \
    binwalk \
    mtd-utils \
    qemu-user-static \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 10001 analyzer && \
    useradd --uid 10001 --gid analyzer --shell /bin/bash --create-home analyzer && \
    mkdir -p /work/runs /app/src /app/configs /app/tests && \
    chown -R analyzer:analyzer /work /app

COPY --from=builder /opt/venv /opt/venv

WORKDIR /app

COPY --chown=analyzer:analyzer configs/ ./configs/
COPY --chown=analyzer:analyzer src/ ./src/
COPY --chown=analyzer:analyzer docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

USER analyzer

VOLUME ["/work"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD if [ "$FA_MODE" = "api" ]; then curl -fsS http://localhost:8080/healthz || exit 1; else exit 0; fi

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]


# ==============================================================================
# Stage 3: Development Runtime (Extends runtime with uv, test, lint & debug tools)
# ==============================================================================
FROM runtime AS dev

USER root

COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /usr/local/bin/

ENV FA_ENV="development" \
    FA_LOG_LEVEL="DEBUG" \
    FA_LOG_FORMAT="console" \
    UV_LINK_MODE=copy

RUN apt-get update && apt-get install -y --no-install-recommends \
    procps \
    iproute2 \
    strace \
    jq \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy both pyproject.toml and README.md so hatchling editable install succeeds
COPY pyproject.toml README.md ./

RUN --mount=type=cache,target=/root/.cache/uv \
    uv pip install --python /opt/venv/bin/python -e ".[dev,yara]" ipython && \
    chown -R analyzer:analyzer /app /work

USER analyzer

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]