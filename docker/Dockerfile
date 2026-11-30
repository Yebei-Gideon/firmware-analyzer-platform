# docker/Dockerfile
# syntax=docker/dockerfile:1.7

# ==============================================================================
# Stage 1: Builder (Cached APT + Cached uv third-party dependency layer)
# ==============================================================================
FROM python:3.12-slim-bookworm AS builder

COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /usr/local/bin/

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PROJECT_ENVIRONMENT=/opt/venv

# Bump APT_CACHE_EPOCH manually ONLY when you want to force fresh apt-get update
ARG APT_CACHE_EPOCH=2026-11-30

RUN rm -f /etc/apt/apt.conf.d/docker-clean && \
    echo 'Binary::apt::APT::Keep-Downloaded-Packages "true";' > /etc/apt/apt.conf.d/keep-cache

RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    gcc \
    g++ \
    git \
    libffi-dev \
    libmagic-dev \
    liblzo2-dev \
    zlib1g-dev

RUN uv venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

WORKDIR /build

# 1. Install third-party dependencies + hatchling FIRST (cached unless pyproject.toml changes)
COPY pyproject.toml README.md ./
RUN mkdir -p src/firmware_analyzer && touch src/firmware_analyzer/__init__.py
RUN --mount=type=cache,target=/root/.cache/uv,sharing=locked \
    uv pip install --python /opt/venv/bin/python hatchling ".[yara]" jefferson ubi_reader

# 2. Install local source package without re-resolving or downloading anything
COPY src/ ./src/
RUN --mount=type=cache,target=/root/.cache/uv,sharing=locked \
    uv pip install --python /opt/venv/bin/python --no-deps --no-build-isolation .


# ==============================================================================
# Stage 2: Production Runtime (Cached system tools & Espressif QEMU)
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

ARG APT_CACHE_EPOCH=2026-11-30

RUN rm -f /etc/apt/apt.conf.d/docker-clean && \
    echo 'Binary::apt::APT::Keep-Downloaded-Packages "true";' > /etc/apt/apt.conf.d/keep-cache

RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    file \
    libmagic1 \
    liblzo2-2 \
    libgcrypt20 \
    libglib2.0-0 \
    libpixman-1-0 \
    libsdl2-2.0-0 \
    libslirp0 \
    squashfs-tools \
    p7zip-full \
    unzip \
    xz-utils \
    cpio \
    binwalk \
    mtd-utils \
    qemu-user-static \
    qemu-system-misc

# Install standalone esp32_image_parser.py CLI (cached layer)
RUN curl -fsSL "https://raw.githubusercontent.com/tenable/esp32_image_parser/master/esp32_image_parser.py" \
      -o /usr/local/bin/esp32_image_parser.py && \
    chmod +x /usr/local/bin/esp32_image_parser.py

# Install Espressif QEMU (qemu-system-xtensa for ESP32 / ESP32-S3, cached layer)
ARG ESP_QEMU_VER=esp-develop-9.0.0-20240606
RUN ARCH="$(uname -m)" && \
    if [ "$ARCH" = "x86_64" ]; then QEMU_ARCH="x86_64-linux-gnu"; else QEMU_ARCH="aarch64-linux-gnu"; fi && \
    DOWNLOAD_URL="$(curl -fsSL https://api.github.com/repos/espressif/qemu/releases/latest \
      | grep -oE "https://[^\"]+qemu-xtensa-softmmu-[^\"]+${QEMU_ARCH}\.tar\.xz" \
      | head -n 1)" && \
    if [ -z "$DOWNLOAD_URL" ]; then \
      DOWNLOAD_URL="https://github.com/espressif/qemu/releases/download/${ESP_QEMU_VER}/qemu-xtensa-softmmu-${ESP_QEMU_VER}-${QEMU_ARCH}.tar.xz"; \
    fi && \
    echo "Downloading Espressif QEMU from: ${DOWNLOAD_URL}" && \
    curl -fsSL "${DOWNLOAD_URL}" -o /tmp/esp-qemu.tar.xz && \
    tar -xJf /tmp/esp-qemu.tar.xz -C /usr/local --strip-components=1 && \
    rm -f /tmp/esp-qemu.tar.xz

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

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD if [ "$FA_MODE" = "api" ]; then curl -fsS http://localhost:8080/healthz || exit 1; else exit 0; fi

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]


# ==============================================================================
# Stage 3: Development Runtime (Extends runtime with cached dev tools)
# ==============================================================================
FROM runtime AS dev

USER root

COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /usr/local/bin/

ENV FA_ENV="development" \
    FA_LOG_LEVEL="DEBUG" \
    FA_LOG_FORMAT="console" \
    UV_LINK_MODE=copy

RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt,sharing=locked \
    apt-get update && apt-get install -y --no-install-recommends \
    procps \
    iproute2 \
    strace \
    jq

WORKDIR /app

COPY pyproject.toml README.md ./

RUN --mount=type=cache,target=/root/.cache/uv,sharing=locked \
    uv pip install --python /opt/venv/bin/python editables pytest ruff mypy watchfiles ipython && \
    uv pip install --python /opt/venv/bin/python --no-deps --no-build-isolation -e . && \
    chown -R analyzer:analyzer /app /work

USER analyzer

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]