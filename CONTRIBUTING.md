# Contributing Guide

Thank you for your interest in contributing to the **Firmware Analyzer Platform**. This guide covers local development
setup, code quality standards, testing expectations, and instructions for adding new extractors or analyzers.

---

## 1. Local Development Setup

### Prerequisites

- **Python 3.12+**
- **Docker & Docker Compose** (for running Redis, MinIO, and native Linux extraction tools)
- Native system library `libmagic` (`brew install libmagic` on macOS, `apt-get install libmagic1` on Debian/Ubuntu)

### Environment Setup

```bash
# 1. Clone and create virtual environment
python3.12 -m venv .venv
source .venv/bin/activate

# 2. Install package in editable mode with dev dependencies
pip install -e ".[dev]"

# 3. Start backing infrastructure services (Redis + MinIO)
docker compose -f docker/compose.yml up -d redis minio minio-init

```

### Running Services Locally

```bash
# Start FastAPI server with auto-reload
uvicorn firmware_analyzer.api.main:app --reload --port 8080

# Start RQ background worker
python -m firmware_analyzer.api.worker

# Run CLI against a local binary
fa analyze tests/fixtures/firmware_samples/sample.bin

```

---

## 2. Code Quality & Architecture Standards

1. **Strict Typing:** All new modules must pass `mypy --strict`. Use Pydantic v2 models for structured domain data and
   `typing.Protocol` for adapter interfaces.
2. **Linting & Formatting:** Code is formatted and linted with **Ruff** (`line-length = 100`). Run checks before
   submitting:

```bash
ruff check src tests
ruff format --check src tests
mypy src

```

3. **Hexagonal Boundaries:**

* Never import `fastapi`, `typer`, `boto3`, or `redis` inside `src/firmware_analyzer/domain/` or
  `src/firmware_analyzer/application/`.
* Always execute external binaries via `common.subprocess_runner.run_command()` with explicit timeouts—never call
  `subprocess.run(..., shell=True)`.
* Always resolve extracted file paths via `common.paths.safe_join()` to prevent directory traversal (Zip-Slip)
  vulnerabilities.

---

## 3. Testing Requirements

```bash
# Run fast unit tests
pytest tests/unit

# Run full suite with coverage
pytest --cov=firmware_analyzer --cov-report=term-missing

```

* **Unit Tests (`tests/unit/`):** Must execute quickly without requiring Docker, network access, or external firmware
  binaries. Mock S3, Redis, and subprocess calls.
* **Integration Tests (`tests/integration/`):** Test real extraction and QEMU steps inside the container environment.
* **Golden Tests (`tests/golden/`):** Any change to `AnalysisResult` schema or core analyzer output format requires
  updating and reviewing the normalized snapshot fixtures.

---

## 4. Extending the Platform

### Adding a New Static Analyzer

1. Create `src/firmware_analyzer/adapters/analyzers/<analyzer_name>.py`.
2. Implement the `AnalyzerStep` protocol defined in `firmware_analyzer.application.interfaces`:

```python
from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.domain.models import AnalysisResult


class CustomAnalyzer:
    name = "custom_analyzer"

    def run(self, ctx: AnalysisContext, result: AnalysisResult) -> None:
        # Inspect ctx.extracted_dir
        # Append Finding or Component instances to result
        ...

```

3. Register the step in `src/firmware_analyzer/application/pipeline.py` with an appropriate progress weight.
4. Add configuration toggles to `AnalysisConfig` in `src/firmware_analyzer/domain/config.py` and `configs/default.yml`.
5. Add unit tests in `tests/unit/analyzers/test_<analyzer_name>.py`.

### Adding a New Filesystem Extractor

1. Create `src/firmware_analyzer/adapters/extractors/<format_name>.py`.
2. Inherit from `BaseExtractor` (`adapters/extractors/base.py`) to inherit recursion depth guards, output size quotas,
   and path sanitization.
3. Register the extractor and its `libmagic` / signature matcher in `adapters/extractors/magic_detector.py`.

---

## 5. Pull Request Process

1. Create a feature branch from `main` (`feat/<short-name>` or `fix/<short-name>`).
2. Ensure all CI checks (`ruff`, `mypy`, `pytest`) pass locally.
3. Update `README.md` or `STRUCTURE.md` if you add configuration keys, API endpoints, or new directories.
4. Submit a pull request describing the motivation, architectural impact, and test coverage.

```