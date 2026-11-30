# Security Policy & Isolation Model

Because the **Firmware Analyzer Platform** processes untrusted, potentially malicious, or corrupted firmware binaries,
security isolation is a core architectural requirement.

---

## 1. Threat Model & Mitigations

Analyzing arbitrary firmware introduces several risks on the host system:

- **Malicious Archives (Zip Bombs / Path Traversal):** Mitigated via strict extraction size quotas, recursion depth
  limits (`max_extraction_depth`), and `common.paths.safe_join()` canonical path validation.
- **Host Execution via Emulation:** QEMU user-mode emulation (`qemu-*-static`) runs inside an isolated `chroot` within
  the worker container. Vendor `/etc/init.d` and startup scripts are **never** executed automatically in v1.
- **Resource Exhaustion (DoS):** Every external binary invocation (`unsquashfs`, `binwalk`, `jefferson`, `qemu`) runs
  under `common.subprocess_runner` with hard wall-clock timeouts and stdout/stderr byte caps.
- **Credential Leakage in Reports:** The strings analyzer redacts matched secrets/keys by default before persisting
  `result.json` or uploading artifacts to S3/MinIO.

---

## 2. Deployment Hardening Recommendations

When deploying the API and worker stack in shared or production environments:

1. **Network Isolation:** Run the `worker` container on an isolated Docker network with egress restricted only to Redis,
   MinIO, and (if enabled) OSV/NVD endpoints. Block worker access to internal metadata services (`169.254.169.254`) and
   RFC1918 corporate networks.
2. **Non-Root Execution & Capabilities:** Run containers with dropped Linux capabilities (`cap_drop: ["ALL"]`) and
   read-only root filesystems where possible, mounting only `/work` and `/tmp` as writable volumes.
3. **API Authentication:** Enable API key authentication (`api/auth/api_key.py`) and place FastAPI behind a
   TLS-terminating reverse proxy with request body size limits (`client_max_body_size`).
4. **Artifact Retention:** Configure MinIO/S3 lifecycle policies to automatically expire old `runs/<run_id>/` prefixes.

---

## 3. Reporting a Vulnerability

If you discover a security vulnerability in this platform (such as a sandbox escape, path traversal in an extractor, or
authentication bypass):

1. **Do not** open a public GitHub issue with exploit details.
2. Report the issue privately to the repository maintainers via GitHub Security Advisories (or private security
   contact).
3. Include a clear description of the vulnerability, affected component/version, and steps to reproduce.

We aim to acknowledge reports within 48 hours and release a patched version as quickly as possible.

```