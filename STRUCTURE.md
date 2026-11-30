# Repository Structure & System Architecture

This document defines the codebase organization, architectural boundaries, and runtime data layouts for the **Firmware
Analyzer Platform**.

---

## 1. Architectural Pattern: Hexagonal (Ports & Adapters)

The codebase enforces strict dependency inversion so that the core analysis engine has zero coupling to FastAPI, Typer,
Redis, or MinIO:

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

### Dependency Rules

1. `domain/` imports **only** the Python standard library and `pydantic`.
2. `application/` imports **only** `domain/` and `common/`. It defines abstract protocols/interfaces (`Extractor`,
   `AnalyzerStep`, `VulnProvider`, `ArtifactStore`).
3. `adapters/` implements those interfaces using third-party libraries (`LIEF`, `boto3`, `rq`, `httpx`) and external CLI
   tools.
4. `cli/` and `api/` act as thin entrypoints that construct an `AnalysisContext` and invoke `FirmwareAnalysisEngine`.

---

## 2. Directory Tree Blueprint

```text
firmware-analyzer-platform/
├── pyproject.toml                  # Build config, dependencies, Ruff/Pytest/Mypy settings
├── README.md                       # Project overview & quick start
├── STRUCTURE.md                    # Architecture & repository layout
├── ROADMAP.md                      # Phased milestones & feature backlog
├── CONTRIBUTING.md                 # Developer setup, coding standards & contribution guide
├── SECURITY.md                     # Threat model, sandboxing & vulnerability policy
├── LICENSE                         # GNU GPLv3
├── .gitignore                      # Python, virtualenvs, /work, and .env ignores
├── .env.example                    # Template environment variables
│
├── docker/
│   ├── Dockerfile                  # Multi-stage runtime image (Python + native tools + QEMU)
│   ├── Dockerfile.dev              # Dev image with pytest, ruff, mypy
│   ├── compose.yml                 # Local stack: api, worker, redis, minio, minio-init
│   └── entrypoint.sh               # Mode router: FA_MODE=api | worker | cli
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
│       │   │   └── s3_artifact_store.py # boto3 MinIO/S3 uploader & presigner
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

## 3. Pipeline Execution Flow

1. **Workspace Initialization:** `AnalysisContext` creates `/work/runs/<run_id>/` and verifies input SHA256.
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

---

## 4. Runtime Workspace & S3 Key Schema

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
