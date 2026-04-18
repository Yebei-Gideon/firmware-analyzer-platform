# Firmware Analyzer Platform

A modern **firmware analysis platform** built with **Python + Docker** that supports both:

- **CLI** usage (local, CI, offline workflows)
- **Async API service** (FastAPI) for scalable submissions and retrieval

The platform performs **containerized firmware extraction**, runs multiple **static analyzers** (strings/ELF/YARA/SBOM/vulnerability matching), and includes **QEMU user-mode emulation (best-effort)** across multiple architectures. Analysis outputs are stored as durable **artifacts in S3-compatible object storage (MinIO)** and downloaded via **presigned URL redirects**.

> Intended for authorized security research only.

---

## Table of Contents

- [Why this project](#why-this-project)
- [Key features (v1)](#key-features-v1)
- [Tech stack](#tech-stack)
- [High-level architecture](#high-level-architecture)
- [Repository structure (root)](#repository-structure-root)
- [Runtime workspace layout](#runtime-workspace-layout)
- [API overview](#api-overview)
- [CLI overview](#cli-overview)
- [Docker quick start (recommended)](#docker-quick-start-recommended)
- [Configuration](#configuration)
- [Artifacts and MinIO/S3 storage](#artifacts-and-minios3-storage)
- [QEMU user-mode emulation (v1)](#qemu-user-mode-emulation-v1)
- [Failure behavior (fail-open artifacts)](#failure-behavior-fail-open-artifacts)
- [Security & safety](#security--safety)
- [Testing](#testing)
- [Roadmap](#roadmap)
- [License & disclaimer](#license--disclaimer)

---

## Why this project

Firmware analysis often becomes a one-off script that is hard to scale, hard to test, and hard to integrate with teams. This project aims to provide:

- **A reusable analysis engine** (library-first design)
- A **thin CLI** and a **thin API** that call the same engine
- **Async-by-default** analysis with run tracking
- Durable, shareable **artifacts** stored in MinIO/S3
- A modern, extensible codebase that supports future analyzers and plugins

---

## Key features (v1)

### 1) Async API (FastAPI + RQ + Redis)
- `POST /v1/analyses` uploads a firmware file and returns a `run_id` (202 Accepted)
- Worker processes analysis asynchronously
- `GET /v1/analyses/{run_id}` returns status + progress events
- `GET /v1/analyses/{run_id}/result` returns final (or partial) `result.json`
- `GET /v1/analyses/{run_id}/artifacts/{name}` returns **302 redirect** to a presigned MinIO/S3 URL

### 2) Containerized extraction (format-aware + fallback)
- File type detection via `libmagic`
- Extraction strategies (best-effort):
  - SquashFS → `unsquashfs`
  - JFFS2 → `jefferson`
  - UBI → `ubireader_extract_files`
  - ZIP/7z/tar.* → archive tools
  - fallback: `binwalk` (configurable)

### 3) Static analyzers
- **Strings analyzer (rules-driven)**
  - credentials/secrets patterns (**redacted evidence by default**)
  - URLs/IPs/emails/ports
  - crypto material (PEM headers, key-like blobs)
  - suspicious commands and paths
- **ELF analyzer**
  - architecture detection
  - entry point
  - imports/exports (best effort)
  - security mitigations (NX/PIE/RELRO/canary/fortify — best effort)
- **YARA analyzer** (optional; runs if enabled and dependency installed)
- **SBOM/component identification (heuristic v1)**
  - finds component/version hints in extracted files
- **Vulnerability matching**
  - OSV (primary) + NVD (secondary; rate-limited)
- **Hash inventory**
  - streaming SHA256 for extracted files (size-limited, configurable)

### 4) QEMU user-mode emulation (must-have, v1)
- Best-effort emulation via `qemu-*-static` + `chroot`
- Supported architectures (v1):
  - ARM (`qemu-arm-static`)
  - ARM64 (`qemu-aarch64-static`)
  - MIPS (`qemu-mips-static`)
  - MIPSEL (`qemu-mipsel-static`)
  - i386 (`qemu-i386-static`)
  - x86_64 (`qemu-x86_64-static`)
- Executes a controlled probe script (not a full boot) to gather runtime-like signals where possible
- Produces emulation artifacts (log + summary JSON; optional pcap)

### 5) Durable artifacts in MinIO/S3
- Results and logs are uploaded to MinIO/S3 under `runs/{run_id}/...`
- Artifact downloads are provided via presigned URL redirects

### 6) Fail-open artifacts (even on failures)
Even if analysis fails mid-pipeline, the system still uploads:
- `result.json` (partial)
- `errors/error.json`
- `logs/run.log`
- `manifest.json`

---

## Tech stack

### Python / app
- **Python 3.12+**
- **FastAPI** (API)
- **Typer** (CLI)
- **Pydantic v2** (schemas/config)
- **RQ + Redis** (async job queue)
- **boto3** (MinIO/S3 artifact storage)
- **python-magic** + system **libmagic** (file type detection)

### External firmware tools (in worker container)
- `binwalk`, `unsquashfs` (squashfs-tools), `jefferson`, `ubireader`, `7z`, `unzip`, etc.

### Emulation
- `qemu-user-static` (qemu-*-static binaries)
- optional: `tcpdump` for pcap capture

---

## High-level architecture

### Services (Docker Compose)
- **api**: FastAPI service
- **worker**: RQ worker that runs the analysis engine
- **redis**: queue backend
- **minio**: S3-compatible artifact store
- **minio-init**: one-shot bucket creation

### Data flow
1. Client uploads firmware to API
2. API creates a run workspace on `/work/runs/<run_id>`
3. API enqueues `{run_id}` to Redis/RQ
4. Worker consumes job, runs analysis pipeline, writes local artifacts
5. Worker uploads artifacts to MinIO and writes `manifest.json`
6. API serves run status and redirects artifact downloads to MinIO presigned URLs

---

## Repository structure (root)

This repository is intentionally organized so **CLI and API share the same engine**:

```
firmware-analyzer/
├─ pyproject.toml
├─ README.md
├─ LICENSE
├─ .gitignore
├─ .env.example
├─ docker/
│  ├─ Dockerfile              # runtime image (API + worker + CLI)
│  ├─ Dockerfile.dev          # optional dev image (linters/tests)
│  ├─ compose.yml             # api + worker + redis + minio
│  └─ entrypoint.sh           # dispatch FA_MODE=api|worker|cli
├─ scripts/
│  ├─ build_image.sh
│  ├─ run_cli.sh
│  └─ run_api.sh
├─ configs/
│  ├─ default.yml             # default AnalysisConfig (non-secret)
│  └─ logging.yml             # logging config (json / console)
├─ src/
│  └─ firmware_analyzer/
│     ├─ __init__.py
│     ├─ version.py
│     ├─ common/
│     │  ├─ logging.py              # structured logging + per-run logs
│     │  ├─ errors.py               # shared exception types
│     │  ├─ paths.py                # workspace and artifact path helpers
│     │  ├─ hashing.py              # streaming hashes
│     │  ├─ subprocess_runner.py    # safe subprocess runner with timeouts
│     │  └─ time.py                 # timestamps/durations
│     ├─ domain/
│     │  ├─ models.py               # Finding, ArtifactRef, AnalysisResult, RunRecord, etc.
│     │  ├─ config.py               # AnalysisConfig (Pydantic)
│     │  └─ events.py               # progress events / metrics
│     ├─ application/
│     │  ├─ engine.py               # FirmwareAnalysisEngine (pipeline runner)
│     │  ├─ context.py              # AnalysisContext (workspace, config, stores)
│     │  ├─ interfaces.py           # AnalyzerStep, Extractor, VulnProvider, Reporter, stores
│     │  ├─ pipeline.py             # default pipeline composition (with weights)
│     │  └─ result_store.py         # persist results (fs); read manifest/results
│     ├─ adapters/
│     │  ├─ extractors/
│     │  │  ├─ base.py
│     │  │  ├─ magic_detector.py
│     │  │  ├─ squashfs.py
│     │  │  ├─ jffs2.py
│     │  │  ├─ ubi.py
│     │  │  ├─ archive.py           # zip/7z/tar
│     │  │  └─ binwalk.py
│     │  ├─ analyzers/
│     │  │  ├─ strings.py
│     │  │  ├─ elf.py
│     │  │  ├─ yara.py
│     │  │  ├─ sbom.py              # optional but recommended
│     │  │  ├─ hash_inventory.py
│     │  │  └─ emulation_qemu_user.py   # QEMU user-mode probe step (v1)
│     │  ├─ vulnerability/
│     │  │  ├─ osv.py
│     │  │  ├─ nvd.py
│     │  │  └─ matchers.py
│     │  ├─ reporting/
│     │  │  ├─ json_reporter.py
│     │  │  ├─ pdf_reporter.py
│     │  │  └─ sarif_reporter.py
│     │  ├─ storage/
│     │  │  └─ s3_artifact_store.py     # MinIO/S3 artifact store + presign
│     │  └─ queue/
│     │     └─ rq_queue.py              # enqueue run_id -> RQ job
│     ├─ api/
│     │  ├─ main.py                # FastAPI app entrypoint
│     │  ├─ deps.py                # dependency injection
│     │  ├─ schemas.py             # request/response DTOs
│     │  ├─ worker.py              # RQ worker entrypoint (kept under api/ to match repo layout)
│     │  ├─ tasks.py               # process_run(run_id) task function
│     │  ├─ routes/
│     │  │  ├─ health.py
│     │  │  ├─ analyses.py         # create/status/get results
│     │  │  └─ artifacts.py        # 302 redirects to presigned URLs
│     │  └─ auth/
│     │     ├─ api_key.py          # optional API key auth
│     │     └─ rbac.py             # optional RBAC
│     ├─ cli/
│     │  ├─ main.py                # Typer CLI root
│     │  ├─ commands/
│     │  │  ├─ analyze.py
│     │  │  ├─ serve.py
│     │  │  └─ validate.py
│     │  └─ output.py
│     └─ rules/
│        ├─ strings_rules.yml
│        └─ yara/
│           └─ default.yar
├─ tests/
│  ├─ unit/
│  ├─ integration/
│  ├─ fixtures/
│  │  ├─ firmware_samples/
│  │  └─ elf_samples/
│  └─ golden/
│     └─ expected_reports/
└─ .github/
   └─ workflows/
      ├─ ci.yml
      └─ codeql.yml
```

---

## Runtime workspace layout

The API and worker share a mounted volume at `/work` (configurable). Each run has a deterministic workspace:

```
/work/runs/<run_id>/
├─ run.json                      # status + progress events
├─ inputs/
│  └─ firmware.bin
├─ extracted/                    # extracted rootfs/tree
├─ artifacts/
│  ├─ result.json                # canonical analysis output (partial if failed)
│  ├─ manifest.json              # artifact list and metadata
│  ├─ errors/
│  │  ├─ error.json              # concise failure info (only on failure)
│  │  └─ traceback.txt           # full traceback (only on failure)
│  ├─ reports/
│  │  └─ report.pdf              # optional
│  └─ emulation/
│     ├─ emulation.log           # qemu/chroot logs
│     └─ summary.json            # parsed probe results
└─ logs/
   └─ run.log
```

Artifacts are uploaded to MinIO/S3 using stable keys like:
- `runs/<run_id>/result.json`
- `runs/<run_id>/manifest.json`
- `runs/<run_id>/logs/run.log`
- `runs/<run_id>/errors/error.json`
- `runs/<run_id>/emulation/emulation.log`

---

## API overview

### Submit analysis (async)
`POST /v1/analyses` (multipart)
- `firmware`: file
- optional: config overrides (JSON or form field, v1 design choice)

Response:
- HTTP **202**
- `{ "run_id": "...", "status_url": "...", "result_url": "..." }`

### Poll status
`GET /v1/analyses/{run_id}`
- returns `QUEUED|RUNNING|SUCCEEDED|FAILED`
- includes progress events and basic metrics if available

### Get result JSON
`GET /v1/analyses/{run_id}/result`
- returns `result.json` if run finished
- if run not finished: returns `202` (or `409`—implementation choice)

### Download an artifact (presigned redirect)
`GET /v1/analyses/{run_id}/artifacts/{artifact_name}`
- returns HTTP **302** to a presigned MinIO/S3 URL

Example:
```bash
curl -v -L \
  http://localhost:8080/v1/analyses/<run_id>/artifacts/artifacts/reports/report.pdf \
  -o report.pdf
```

> Note: `artifact_name` is the path-like name as recorded in `manifest.json`.

---

## CLI overview

The CLI is meant for:
- local analysis (one-off)
- CI pipelines
- debugging/analyzer development

Examples (planned):
```bash
fa analyze ./firmware.bin --config configs/default.yml --format json
fa serve --host 0.0.0.0 --port 8080
fa validate-config configs/default.yml
```

---

## Docker quick start (recommended)

### 1) Bring up the stack
From repo root:
```bash
docker compose -f docker/compose.yml up --build
```

This starts:
- API on `http://localhost:8080`
- MinIO console on `http://localhost:9001`
- Redis on `localhost:6379`

### 2) Verify health
```bash
curl http://localhost:8080/healthz
```

### 3) MinIO console
- Open: `http://localhost:9001`
- Credentials come from `docker/compose.yml` (or `.env`)

---

## Configuration

### Default config
- `configs/default.yml` defines defaults for:
  - timeouts
  - max workers
  - which analyzers run
  - size limits and safety controls
  - emulation settings

### Environment variables
Common env vars used by API/worker:

- `FA_WORKDIR=/work`
- `FA_RUNS_DIR=/work/runs`
- `REDIS_URL=redis://redis:6379/0`
- `FA_QUEUE_NAME=firmware-analyzer`
- `S3_ENDPOINT_URL=http://minio:9000`
- `S3_BUCKET=firmware-analyzer`
- `AWS_ACCESS_KEY_ID=...`
- `AWS_SECRET_ACCESS_KEY=...`
- `FA_PRESIGN_EXPIRES_SECONDS=3600`

---

## Artifacts and MinIO/S3 storage

### Manifest
Every run writes and uploads a `manifest.json` that lists:
- artifact names
- S3 key
- size, sha256
- content type
- timestamps

The API uses this manifest to serve artifact downloads.

### Presigned URL redirect
Artifact downloads are served as HTTP **302 redirects** to presigned URLs. This:
- keeps API bandwidth low
- supports large artifacts cleanly
- works well with browsers and scripts (`curl -L`)

---

## QEMU user-mode emulation (v1)

### What v1 emulation does
- Detects likely architecture based on extracted ELF headers
- Runs a controlled probe inside a chroot using `qemu-*-static`
- Collects best-effort output and emits findings

### What v1 emulation does NOT do
- It does **not** reliably boot arbitrary firmware images (system-mode boot requires kernels/initrds and device modeling)
- It does **not** run vendor init scripts by default (safety)

---

## Failure behavior (fail-open artifacts)

If any step fails:
- run status becomes `FAILED`
- `result.json` is still written (partial) and uploaded
- `errors/error.json` + `errors/traceback.txt` are created and uploaded
- `logs/run.log` is uploaded

This makes failures diagnosable and supports partial results.

---

## Security & safety

Firmware analysis can be dangerous. Recommended safety practices:
- Run analysis inside containers (default)
- Prefer isolated docker networks for worker execution
- Enforce strict timeouts and max file sizes
- Redact secrets in findings evidence by default
- Do not execute firmware init scripts automatically in v1 emulation

---

## Testing

Recommended test strategy:
- **Unit tests**: helpers, store implementations, schema validation
- **Golden tests**: normalized `result.json` outputs for fixture firmware archives
- **Integration tests**: run pipeline steps on small fixtures in CI (optional)

Folder structure:
- `tests/unit/`
- `tests/integration/`
- `tests/fixtures/`
- `tests/golden/`

---

## Roadmap

- **v1**
  - containerized extraction
  - strings/ELF/YARA/hash analyzers
  - SBOM heuristics + OSV + NVD matching
  - QEMU user-mode emulation probe
  - async API + CLI
  - MinIO artifacts with presigned redirects
- **v1.x**
  - SARIF output
  - stronger component identification
  - better vulnerability severity parsing
  - retention/cleanup policies
- **v2**
  - optional system-mode emulation attempts when kernel/initrd available
  - DB-backed run indexing (Postgres)
  - multi-tenant auth and quotas

---
<!--
## License & disclaimer

### License


### Disclaimer
This tool is provided for educational and authorized security research. You are responsible for ensuring you have permission to analyze any firmware you submit.
-->
