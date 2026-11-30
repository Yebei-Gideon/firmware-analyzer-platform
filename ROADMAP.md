# Project Roadmap

This roadmap outlines the phased delivery plan for the **Firmware Analyzer Platform**, prioritizing a working vertical
slice early before adding advanced binary analysis and distributed scaling.

---

## Phase 0: Repository Skeleton & Dev Tooling (Foundation)

- [ ] Initialize `pyproject.toml` with `src/` layout, Ruff, Mypy, and Pytest.
- [ ] Implement `domain/config.py` (`AnalysisConfig`) and `domain/models.py` (`AnalysisResult`, `Finding`, `Component`).
- [ ] Implement `common/subprocess_runner.py` with strict timeouts, stdout/stderr truncation, and memory guards.
- [ ] Implement `common/paths.py` with Zip-Slip and symlink escape protection.
- [ ] Set up `docker/Dockerfile` and `docker/compose.yml` (API, Worker, Redis, MinIO).

---

## Phase 1: MVP Extraction & Static Analysis Engine (v0.1.0)

- [ ] **Magic & Entropy Pre-Check:** Implement Shannon entropy analyzer to flag encrypted firmware images.
- [ ] **Core Extractors:** Implement `SquashFS`, `Archive` (`tar`/`zip`/`7z`), and `Binwalk` fallback extractors.
- [ ] **ELF Analyzer:** Parse ELF headers, CPU architecture, dynamic imports, and hardening flags (`NX`, `PIE`, `RELRO`,
  `Canary`) via `LIEF`.
- [ ] **Strings & Secrets Analyzer:** Implement YAML-driven regex rules with automatic secret redaction.
- [ ] **CLI MVP (`fa analyze`):** Run full pipeline locally and write `result.json` + `manifest.json`.
- [ ] **Golden Tests:** Add synthetic SquashFS fixture and snapshot test for `result.json`.

---

## Phase 2: SBOM Generation & CVE Matching (v0.2.0)

- [ ] **Package DB Parsers:** Extract exact package names/versions from OpenWrt (`opkg`), Debian/Ubuntu (`dpkg`), Alpine
  (`apk`), and `rpm`.
- [ ] **Binary Version Heuristics:** Match version signatures for core embedded binaries (`BusyBox`, `OpenSSL`,
  `Dropbear`, `Dnsmasq`, `Lighttpd`, `uClibc`/`musl`).
- [ ] **CycloneDX Export:** Generate standard `sbom.cdx.json` artifacts.
- [ ] **OSV & NVD Integration:** Query OSV batch API and local SQLite vulnerability cache; attach CVSS scores and
  severity ratings to `Finding` objects.

---

## Phase 3: Async API, MinIO Artifacts & Fail-Open Pipeline (v0.3.0)

- [ ] **S3/MinIO Store:** Implement `S3ArtifactStore` with multipart upload and presigned URL generation.
- [ ] **Fail-Open Engine:** Guarantee upload of partial `result.json`, `error.json`, and `run.log` on step exceptions.
- [ ] **FastAPI Endpoints:** Implement `POST /v1/analyses`, `GET /v1/analyses/{id}`, `GET /v1/analyses/{id}/result`, and
  `GET /v1/analyses/{id}/artifacts/{name}`.
- [ ] **RQ Worker Integration:** Connect API submissions to Redis/RQ background workers.

---

## Phase 4: QEMU User-Mode Emulation & YARA (v1.0.0)

- [ ] **QEMU User-Mode Adapter:** Auto-select `qemu-<arch>-static`, bind-mount minimal `/dev` & `/proc` in isolated
  namespace, execute bounded binary/probe checks.
- [ ] **YARA Analyzer:** Integrate `yara-python` with default rules for backdoors, hardcoded keys, and crypto constants.
- [ ] **SARIF Reporter:** Export findings in SARIF v2.1.0 format for GitHub Code Scanning / CI integration.
- [ ] **Flash Filesystems:** Add `JFFS2` (`jefferson`) and `UBI/UBIFS` (`ubireader`) extractors.

---

## Phase 5: Post-v1 Enhancements (v1.x – v2.0)

- [ ] **Bare-Metal / RTOS Support:** Integrate headless Ghidra script or function-constant hashing (AES S-boxes, CRC
  tables) for stripped non-Linux binaries.
- [ ] **Backport Detection:** Reduce false positives by checking symbol tables/patches on vendor-modified
  OpenSSL/BusyBox binaries.
- [ ] **PostgreSQL Run Index:** Replace filesystem `run.json` scanning with indexed SQL queries for search, filtering,
  and dashboard pagination.
- [ ] **Multi-Tenant Auth & Quotas:** API key management, RBAC, and workspace retention/GC cron workers.

```