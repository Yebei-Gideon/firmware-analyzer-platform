# Firmware Analyzer Platform

[![Python 3.12+](https://img.shields.io/badge/python-3.12+-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg)](https://fastapi.tiangolo.com)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](./LICENSE)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED.svg)](https://docs.docker.com/compose/)

A modular **firmware Software Composition Analysis (SCA) and binary security platform** built with **Python 3.12+ and
Docker**. It supports both:

- **CLI Usage (`fa`):** Local triage, air-gapped/offline environments, and CI/CD security gates.
- **Async REST API (`FastAPI` + `RQ`):** Scalable multi-worker submissions, live progress tracking, and presigned
  artifact retrieval.

The platform performs **containerized recursive firmware extraction**, runs **pluggable static analyzers**
(Strings/Secrets, ELF hardening, YARA, SBOM generation, OSV/NVD CVE matching), and executes **best-effort QEMU user-mode
emulation** across multiple CPU architectures. All outputs are stored durably in **S3-compatible object storage (
RustFS)**.

> **Legal Notice:** Intended strictly for authorized security research, vulnerability management, and defensive
> auditing.

---

## Table of Contents

- [Key Capabilities](#key-capabilities)
- [Quick Start (Docker Compose)](#quick-start-docker-compose)
- [CLI Usage](#cli-usage)
- [API Reference](#api-reference)
- [Configuration](#configuration)
- [System Architecture & Repository Layout](#system-architecture--repository-layout)
- [Pipeline Execution Flow & Workspace Schema](#pipeline-execution-flow--workspace-schema)
- [Security & Isolation Model](#security--isolation-model)
- [Development & Contributing](#development--contributing)
- [Project Roadmap](#project-roadmap)
- [License & Disclaimer](#license--disclaimer)

---

## Key Capabilities

1. **Async API & Worker Pipeline (`FastAPI` + `RQ` + `Redis`)**
    - Non-blocking `POST /v1/analyses` returning `202 Accepted` with a deterministic `run_id`.
    - Real-time status polling and structured progress events (`QUEUED` → `RUNNING` → `SUCCEEDED` / `FAILED`).
    - Direct artifact downloads via HTTP `302` redirects to presigned RustFS/S3 URLs.
2. **Format-Aware Recursive Extraction**
    - Shannon entropy scanning to detect encrypted or high-entropy packed blobs early.
    - `libmagic` identification routing to specialized extractors: **SquashFS** (`unsquashfs`), **JFFS2** (`jefferson`),
      **UBI/UBIFS** (`ubireader`), standard archives (`7z`/`tar`/`zip`), and signature carving fallback (`binwalk`).
3. **Static Security & SCA Analyzers**
    - **SBOM & Dependency Discovery:** Parses package databases (`opkg`, `dpkg`, `apk`, `rpm`) and extracts version
      signatures from compiled binaries into **CycloneDX 1.5** inventories (`sbom.cdx.json`).
    - **Vulnerability Matching:** Queries local/offline **OSV** (primary) and **NVD** (secondary, rate-limited)
      databases using CPEs and PURLs.
    - **ELF Hardening Audit:** Inspects binary mitigations (`NX`, `PIE`, `RELRO`, `Stack Canaries`, `FORTIFY_SOURCE`),
      CPU architectures, and dynamic symbols via `LIEF`.
    - **Secrets & Rules Engine:** YAML-driven regex + entropy scanning for hardcoded credentials, private keys, and
      network IOCs (redacted by default), plus optional **YARA** rule scanning.
4. **Best-Effort QEMU User-Mode Emulation**
    - Automatic architecture detection (`arm`, `aarch64`, `mips`, `mipsel`, `i386`, `x86_64`).
    - Executes a controlled probe inside an isolated `chroot` via `qemu-*-static` (without executing vendor init
      scripts) to capture runtime signals.
5. **Fail-Open Durability**
    - Mid-pipeline crashes still persist and upload partial `result.json`, `errors/error.json`, `errors/traceback.txt`,
      `logs/run.log`, and `manifest.json`.

---

## Quick Start (Docker Compose)

### 1. Configure Environment

```bash
cp .env.example .env

```

### 2. Launch the Stack

**Production Stack:**

```bash
docker compose -f docker/compose.yml up -d --build

```

**Development Stack (Hot-Reload + Exposed RustFS Console & Redis):**

```bash
docker compose -f docker/compose.yml -f docker/compose.dev.yml up --build

```

Services exposed locally:

* **FastAPI Interactive Docs:** `http://localhost:8080/docs`
* **Health Check:** `http://localhost:8080/healthz`
* **RustFS Web Console:** `http://localhost:9001` *(enabled in `compose.dev.yml`)*
* **RustFS S3 API:** `http://localhost:9000`
* **Redis:** `localhost:6379` *(enabled in `compose.dev.yml`)*

### 3. Submit a Sample Firmware

```bash
# Submit binary for async analysis
curl -X POST http://localhost:8080/v1/analyses \
  -F "firmware=@./tests/fixtures/firmware_samples/sample.bin"

# Poll run status and progress events
curl http://localhost:8080/v1/analyses/<run_id>

# Retrieve canonical result JSON
curl http://localhost:8080/v1/analyses/<run_id>/result

# Download any artifact via presigned S3 redirect
curl -L http://localhost:8080/v1/analyses/<run_id>/artifacts/sbom.cdx.json -o sbom.cdx.json

```

---

## CLI Usage

The CLI invokes the exact same `FirmwareAnalysisEngine` as the API worker:

```bash
# Run full local analysis
fa analyze ./firmware.bin --config configs/default.yml --output ./out

# Validate configuration YAML against Pydantic schema
fa validate-config configs/default.yml

# Start API server directly
fa serve --host 0.0.0.0 --port 8080

```

---

## API Reference

| Method | Endpoint                                 | Description                                                                             |
|--------|------------------------------------------|-----------------------------------------------------------------------------------------|
| `GET`  | `/healthz`                               | Liveness probe for API service                                                          |
| `GET`  | `/readyz`                                | Readiness probe verifying Redis & RustFS connectivity                                   |
| `POST` | `/v1/analyses`                           | Upload firmware binary (`multipart/form-data`); returns `202 Accepted` + `run_id`       |
| `GET`  | `/v1/analyses/{run_id}`                  | Retrieve current state (`QUEUED`, `RUNNING`, `SUCCEEDED`, `FAILED`) and progress events |
| `GET`  | `/v1/analyses/{run_id}/result`           | Retrieve canonical `result.json` (or `202` while still running)                         |
| `GET`  | `/v1/analyses/{run_id}/artifacts/{name}` | Return `302 Found` redirect to a time-limited presigned RustFS/S3 URL                   |

---

## Configuration

Runtime behavior is controlled via `configs/default.yml` and overridden by environment variables:

| Environment Variable         | Default                 | Description                                                      |
|------------------------------|-------------------------|------------------------------------------------------------------|
| `FA_WORKDIR`                 | `/work`                 | Base shared workspace directory for API and worker               |
| `FA_RUNS_DIR`                | `/work/runs`            | Directory containing per-run isolated workspaces                 |
| `REDIS_URL`                  | `redis://redis:6379/0`  | Redis connection URI for RQ job queue                            |
| `FA_QUEUE_NAME`              | `firmware-analyzer`     | Name of the RQ worker queue                                      |
| `S3_ENDPOINT_URL`            | `http://rustfs:9000`    | S3-compatible RustFS internal endpoint                           |
| `S3_PUBLIC_ENDPOINT_URL`     | `http://localhost:9000` | External endpoint used when signing client download URLs         |
| `S3_BUCKET`                  | `firmware-analyzer`     | Bucket name for durable run artifacts                            |
| `S3_FORCE_PATH_STYLE`        | `true`                  | Enforce path-style S3 addressing (`http://host:9000/bucket/key`) |
| `AWS_ACCESS_KEY_ID`          | `rustfsadmin`           | RustFS/S3 access key                                             |
| `AWS_SECRET_ACCESS_KEY`      | `rustfsadmin123`        | RustFS/S3 secret key                                             |
| `FA_PRESIGN_EXPIRES_SECONDS` | `3600`                  | TTL in seconds for generated presigned artifact URLs             |
| `NVD_API_KEY`                | -                       | Optional API key for higher NVD v2 rate limits                   |

---

## System Architecture & Repository Layout

### Hexagonal Architecture (Ports & Adapters)

The codebase enforces strict dependency inversion so that the core analysis engine has zero coupling to FastAPI, Typer,
Redis, or RustFS:

```text
┌─────────────────────────────────────────────────────────────┐
│                    Driving Adapters (UI/IO)                 │
│        CLI (Typer)          │       REST API (FastAPI)      │
└──────────────┬──────────────┴───────────────┬───────────────┘
               │                              │
               ▼                              ▼
┌─────────────────────────────────────────────────────────────┐
│                   Application Layer (Core)                  │
│   FirmwareAnalysisEngine  │  AnalysisContext  │  Pipeline   │
└──────────────┬──────────────────────────────┬───────────────┘
               │                              │
               ▼                              ▼
┌─────────────────────────────┐  ┌────────────────────────────┐
│        Domain Layer         │  │   Driven Adapters (Infra)  │
│  Models, Config, Events     │  │ Extractors, Analyzers, S3, │
│  (Zero external deps)       │  │ RQ Queue, OSV/NVD Clients  │
└─────────────────────────────┘  └────────────────────────────┘

```

**Dependency Rules:**

1. `domain/` imports **only** the Python standard library and `pydantic`.
2. `application/` imports **only** `domain/` and `common/`. It defines abstract protocols (`Extractor`, `AnalyzerStep`,
   `VulnProvider`, `ArtifactStore`).
3. `adapters/` implements those interfaces using third-party libraries (`LIEF`, `boto3`, `rq`, `httpx`) and external CLI
   tools.
4. `cli/` and `api/` act as thin entrypoints that construct an `AnalysisContext` and invoke `FirmwareAnalysisEngine`.

### Directory Tree

```text
firmware-analyzer-platform/
├── pyproject.toml                  # Build config, dependencies, Ruff/Pytest/Mypy settings
├── README.md                       # Complete platform documentation
├── LICENSE                         # GNU GPLv3
├── .gitignore                      # Python, virtualenvs, /work, and .env ignores
├── .dockerignore                   # Docker build context exclusions
├── .env.example                    # Template environment variables
│
├── docker/
│   ├── Dockerfile                  # Multi-stage runtime image (Python + native tools + QEMU)
│   ├── Dockerfile.dev              # Dev image with pytest, ruff, mypy
│   ├── compose.yml                 # Production stack: api, worker, redis, rustfs, rustfs-init
│   ├── compose.dev.yml             # Dev overrides: live volume mounts, hot-reload, debug ports
│   └── entrypoint.sh               # Mode router: FA_MODE=api | worker | cli | shell
│
├── scripts/
│   ├── build_image.sh              # Build & tag runtime container
│   ├── run_cli.sh                  # Wrapper to run CLI inside container
│   └── sync_vuln_db.py             # Offline OSV/NVD SQLite cache builder
│
├── configs/
│   ├── default.yml                 # Default AnalysisConfig (timeouts, limits, toggles)
│   └── logging.yml                 # Structured JSON / console logging configuration
│
├── src/
│   └── firmware_analyzer/
│       ├── __init__.py
│       ├── version.py              # Single source of truth for version string
│       │
│       ├── common/                 # Cross-cutting utilities
│       │   ├── logging.py          # Context-aware logger (binds run_id to logs)
│       │   ├── errors.py           # Domain exception hierarchy (ExtractionError, etc.)
│       │   ├── paths.py            # Safe path resolution & Zip-Slip prevention
│       │   ├── hashing.py          # Chunked SHA256/MD5 streaming calculators
│       │   ├── subprocess_runner.py# Hardened subprocess wrapper (timeout, memory limits)
│       │   └── time.py             # UTC ISO-8601 timestamps & monotonic timers
│       │
│       ├── domain/                 # Pure data structures & schemas
│       │   ├── models.py           # AnalysisResult, Finding, Component, CVE, RunRecord
│       │   ├── config.py           # Pydantic AnalysisConfig & sub-configs
│       │   └── events.py           # StepStarted, StepCompleted, ProgressEvent
│       │
│       ├── application/            # Orchestration & interfaces
│       │   ├── engine.py           # FirmwareAnalysisEngine (executes steps + fail-open)
│       │   ├── context.py          # AnalysisContext (paths, config, logger, stores)
│       │   ├── interfaces.py       # Protocol classes for Extractors/Analyzers/Stores
│       │   ├── pipeline.py         # Ordered pipeline builder with progress weights
│       │   └── result_store.py     # Local filesystem state & manifest manager
│       │
│       ├── adapters/               # Concrete implementations
│       │   ├── extractors/
│       │   │   ├── base.py         # BaseExtractor with depth & size guards
│       │   │   ├── magic_detector.py # libmagic + entropy classifier
│       │   │   ├── squashfs.py     # unsquashfs wrapper
│       │   │   ├── jffs2.py        # jefferson wrapper
│       │   │   ├── ubi.py          # ubireader_extract_files wrapper
│       │   │   ├── archive.py      # 7z / tar / zip extractor
│       │   │   └── binwalk.py      # Recursive signature carving fallback
│       │   ├── analyzers/
│       │   │   ├── hash_inventory.py # File tree & SHA256 inventory
│       │   │   ├── strings.py      # Regex secret/IOC scanner with redaction
│       │   │   ├── elf.py          # LIEF ELF headers, symbols & checksec audit
│       │   │   ├── yara.py         # Optional YARA rule matcher
│       │   │   ├── sbom.py         # Package DB + binary version string extractor
│       │   │   └── emulation_qemu_user.py # QEMU user-mode chroot probe
│       │   ├── vulnerability/
│       │   │   ├── osv.py          # OSV API / local SQLite client
│       │   │   ├── nvd.py          # NVD API v2 client with rate-limiting
│       │   │   └── matchers.py     # PURL/CPE normalization & version range matcher
│       │   ├── reporting/
│       │   │   ├── json_reporter.py# Canonical result.json serializer
│       │   │   ├── sarif_reporter.py # SARIF v2.1.0 export for GitHub/CI
│       │   │   └── cyclonedx_reporter.py # CycloneDX 1.5 SBOM export
│       │   ├── storage/
│       │   │   └── s3_artifact_store.py # boto3 RustFS/S3 uploader & presigner
│       │   └── queue/
│       │       └── rq_queue.py     # Redis RQ job enqueuer
│       │
│       ├── api/                    # FastAPI REST service
│       │   ├── main.py             # App factory, lifespan, exception handlers
│       │   ├── deps.py             # Dependency injection providers
│       │   ├── schemas.py          # HTTP Request/Response DTOs
│       │   ├── worker.py           # RQ worker boot script
│       │   ├── tasks.py            # RQ task entrypoint: process_run(run_id)
│       │   ├── routes/
│       │   │   ├── health.py       # /healthz and /readyz
│       │   │   ├── analyses.py     # POST /v1/analyses, GET status & result
│       │   │   └── artifacts.py    # GET /v1/analyses/{id}/artifacts/{path}
│       │   └── auth/
│       │       └── api_key.py      # X-API-Key header dependency
│       │
│       ├── cli/                    # Typer CLI application
│       │   ├── main.py             # Root Typer app (`fa`)
│       │   ├── commands/
│       │   │   ├── analyze.py      # `fa analyze`
│       │   │   ├── serve.py        # `fa serve`
│       │   │   └── validate.py     # `fa validate-config`
│       │   └── output.py           # Rich terminal tables & progress bars
│       │
│       └── rules/                  # Embedded detection rules
│           ├── strings_rules.yml   # Secret & credential regex rules
│           └── yara/
│               └── default.yar     # Malware, backdoor & crypto constants rules
│
├── tests/
│   ├── conftest.py                 # Shared fixtures (temp workspaces, mock S3)
│   ├── unit/                       # Fast, isolated tests (no external binaries)
│   ├── integration/                # End-to-end pipeline tests with real tools
│   ├── fixtures/
│   │   ├── firmware_samples/       # Synthetic SquashFS/tar test images
│   │   └── elf_samples/            # Small compiled ARM/MIPS/x86 test ELFs
│   └── golden/
│       └── expected_reports/       # Normalized JSON snapshots for regression tests
│
└── .github/
    └── workflows/
        ├── ci.yml                  # Lint (Ruff), Typecheck (Mypy), Unit Tests (Pytest)
        └── codeql.yml              # Security static analysis

```

---

## Pipeline Execution Flow & Workspace Schema

### Execution Steps

1. **Workspace Initialization:** `AnalysisContext` creates `/work/runs/<run_id>/` and computes input SHA256.
2. **Entropy & Magic Triage:** Computes Shannon entropy across blocks; if entropy exceeds `7.95` across >90% of blocks,
   flags image as likely encrypted (`EncryptedFirmwareWarning`) and skips heavy carving.
3. **Recursive Extraction:** Runs format-specific extractors up to `max_extraction_depth` (default: `4`), enforcing
   symlink and path traversal sanitization.
4. **Static Analyzers:**

* `HashInventoryAnalyzer` → builds file manifest and SHA256 inventory
* `ElfAnalyzer` → extracts CPU architecture, `checksec` flags, and dynamic libraries
* `StringsAnalyzer` → extracts redacted secrets, URLs, IPs, and private keys
* `YaraAnalyzer` → runs `.yar` rulesets
* `SbomAnalyzer` → parses `/usr/lib/opkg/status`, `/var/lib/dpkg/status`, `/lib/apk/db/installed`, and binary version
  strings


5. **Vulnerability Correlation:** Maps discovered `Component` records to CPEs/PURLs and queries `OSV` / `NVD` providers.
6. **QEMU User-Mode Probe (Optional):** Copies matching `qemu-<arch>-static` into `extracted/`, executes bounded probe
   inside `chroot`, cleans up binary, and records output.
7. **Reporting & Fail-Open Upload:** Writes `result.json`, `sbom.cdx.json`, `manifest.json`, and uploads all artifacts
   to `s3://<bucket>/runs/<run_id>/` even if an intermediate step raised an exception.

### Runtime Workspace Layout

```text
/work/runs/<run_id>/
├── run.json                        # Mutable state & progress event log
├── inputs/
│   └── firmware.bin                # Original uploaded binary
├── extracted/                      # Unpacked root filesystem(s)
├── artifacts/
│   ├── result.json                 # Canonical analysis report
│   ├── sbom.cdx.json               # CycloneDX 1.5 SBOM
│   ├── manifest.json               # Index of all artifacts (size, sha256, mime)
│   ├── errors/
│   │   ├── error.json              # Structured failure metadata (if failed)
│   │   └── traceback.txt           # Stack trace (if failed)
│   └── emulation/
│       ├── emulation.log           # QEMU stdout/stderr
│       └── summary.json            # Parsed runtime findings
└── logs/
    └── run.log                     # Full structured execution log

```

---

## Security & Isolation Model

Because the platform processes untrusted, potentially malicious, or corrupted firmware binaries, security isolation is
enforced across every layer:

* **Malicious Archives (Zip Bombs / Path Traversal):** Mitigated via strict extraction size quotas, recursion depth
  limits (`max_extraction_depth`), and `common.paths.safe_join()` canonical path validation.
* **Host Execution via Emulation:** QEMU user-mode emulation (`qemu-*-static`) runs inside an isolated `chroot` within
  the worker container (`cap_drop: ["ALL"]`, `cap_add: ["SYS_CHROOT"]`, non-root UID `10001`). Vendor `/etc/init.d` and
  startup scripts are **never** executed automatically in v1.
* **Resource Exhaustion (DoS):** Every external binary invocation (`unsquashfs`, `binwalk`, `jefferson`, `qemu`) runs
  under `common.subprocess_runner` with hard wall-clock timeouts and stdout/stderr byte caps.
* **Network Segmentation:** The `worker` container operates on an isolated internal Docker bridge (`backend_net`),
  blocking direct external inbound traffic and restricting egress.
* **Credential Leakage in Reports:** The strings analyzer redacts matched secrets/keys by default before persisting
  `result.json` or uploading artifacts to RustFS/S3.
* **Reporting Vulnerabilities:** Please report security issues in this platform privately via GitHub Security Advisories
  rather than opening public issues with exploit details.

---

## Development & Contributing

### Local Environment Setup

```bash
# 1. Create virtual environment and install dev dependencies
python3.12 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# 2. Start backing infrastructure services (Redis + RustFS)
docker compose -f docker/compose.yml -f docker/compose.dev.yml up -d redis rustfs rustfs-init

# 3. Run FastAPI server and RQ worker locally
uvicorn firmware_analyzer.api.main:app --reload --port 8080
python -m firmware_analyzer.api.worker

```

### Code Quality & Testing

All contributions must pass strict type checking (`mypy --strict`), linting (`ruff`), and test suites:

```bash
ruff check src tests
ruff format --check src tests
mypy src
pytest tests/unit
pytest --cov=firmware_analyzer --cov-report=term-missing

```

### Extending the Platform

* **Adding a Static Analyzer:** Implement the `AnalyzerStep` protocol (`name: str`,
  `run(self, ctx: AnalysisContext, result: AnalysisResult) -> None`) in `src/firmware_analyzer/adapters/analyzers/`,
  register it in `application/pipeline.py`, and add unit tests under `tests/unit/analyzers/`.
* **Adding a Filesystem Extractor:** Subclass `BaseExtractor` in `src/firmware_analyzer/adapters/extractors/` to inherit
  depth/quota guards and register its `libmagic` signature in `magic_detector.py`.
* **Architecture Guardrails:** Never import `fastapi`, `typer`, `boto3`, or `redis` in `domain/` or `application/`.
  Always invoke subprocesses via `common.subprocess_runner.run_command()` without `shell=True`.

---

## Project Roadmap

* **Phase 0 - Foundation:** `pyproject.toml`, `domain/config.py`, `domain/models.py`, `common/subprocess_runner.py`,
  `common/paths.py`, and Docker/RustFS stack.
* **Phase 1 - MVP Engine (`v0.1.0`):** Shannon entropy triage, `SquashFS` / `Archive` / `Binwalk` extractors, `LIEF` ELF
  hardening analyzer, redacted `Strings` scanner, `fa analyze` CLI, and golden snapshot tests.
* **Phase 2 - SBOM & CVE Matching (`v0.2.0`):** Package DB parsers (`opkg`, `dpkg`, `apk`, `rpm`), compiled binary
  version heuristics (`BusyBox`, `OpenSSL`, `Dropbear`), CycloneDX 1.5 export, and OSV/NVD correlation.
* **Phase 3 - Async API & RustFS Durability (`v0.3.0`):** `S3ArtifactStore` with path-style presigned redirects,
  fail-open artifact uploads, FastAPI `/v1/analyses` endpoints, and RQ worker pipeline.
* **Phase 4 - QEMU Emulation & YARA (`v1.0.0`):** Multi-arch `qemu-*-static` chroot probe, `yara-python` rule scanner,
  SARIF v2.1.0 CI export, and `JFFS2` / `UBI` flash extractors.
* **Phase 5 - Post-v1 (`v1.x – v2.0`):** Bare-metal/RTOS function hashing (Ghidra headless), vendor security backport
  detection, PostgreSQL run indexing, and multi-tenant RBAC/quotas.

---

## License & Disclaimer

### License

This project is licensed under the **GNU General Public License v3.0 (GPL-3.0)** - see
the [LICENSE](https://www.google.com/search?q=./LICENSE) file for full details.

### Disclaimer

This software is provided for educational and authorized security testing purposes only. Users are solely responsible
for complying with applicable laws and obtaining authorization before analyzing proprietary firmware images.
