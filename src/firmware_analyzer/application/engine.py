import hashlib
import json
import math
import subprocess
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import magic

from firmware_analyzer.adapters.storage.s3_artifact_store import S3ArtifactStore
from firmware_analyzer.common.config import get_settings


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def run_analysis_pipeline(run_id: str) -> dict[str, Any]:
    settings = get_settings()
    run_dir = Path(settings.fa_runs_dir) / run_id
    input_bin = run_dir / "inputs" / "firmware.bin"
    extracted_dir = run_dir / "extracted"
    artifacts_dir = run_dir / "artifacts"
    extracted_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    run_meta_path = run_dir / "run.json"
    _update_status(run_meta_path, run_id, "RUNNING")

    try:
        raw_sample = input_bin.read_bytes()[:262144]
        mime_type = magic.from_file(str(input_bin), mime=True)
        entropy = round(_shannon_entropy(raw_sample), 4)

        # Extract using unsquashfs if SquashFS, otherwise fallback to 7z
        if "squashfs" in magic.from_file(str(input_bin)).lower():
            subprocess.run(
                ["unsquashfs", "-f", "-d", str(extracted_dir / "rootfs"), str(input_bin)],
                check=True,
                timeout=60,
            )
        else:
            subprocess.run(
                ["7z", "x", "-y", f"-o{extracted_dir}", str(input_bin)],
                check=False,
                timeout=60,
            )

        extracted_files = [
            str(p.relative_to(extracted_dir)) for p in extracted_dir.rglob("*") if p.is_file()
        ]

        result: dict[str, Any] = {
            "run_id": run_id,
            "status": "SUCCEEDED",
            "environment": settings.fa_env,
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "input": {
                "size_bytes": input_bin.stat().st_size,
                "sha256": _sha256(input_bin),
                "mime_type": mime_type,
                "shannon_entropy": entropy,
            },
            "extraction": {
                "extracted_file_count": len(extracted_files),
                "files": sorted(extracted_files)[:100],
            },
        }

        result_file = artifacts_dir / "result.json"
        result_file.write_text(json.dumps(result, indent=2))

        store = S3ArtifactStore(settings)
        s3_key = f"runs/{run_id}/result.json"
        store.upload_file(result_file, s3_key)

        manifest = {
            "run_id": run_id,
            "artifacts": {
                "result.json": {
                    "s3_key": s3_key,
                    "sha256": _sha256(result_file),
                    "size_bytes": result_file.stat().st_size,
                }
            },
        }
        manifest_file = artifacts_dir / "manifest.json"
        manifest_file.write_text(json.dumps(manifest, indent=2))
        store.upload_file(manifest_file, f"runs/{run_id}/manifest.json")

        _update_status(run_meta_path, run_id, "SUCCEEDED")
        return result

    except Exception as exc:
        _update_status(run_meta_path, run_id, "FAILED", error=str(exc))
        raise


def _update_status(meta_path: Path, run_id: str, status: str, error: str | None = None) -> None:
    payload: dict[str, Any] = {
        "run_id": run_id,
        "status": status,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    if error:
        payload["error"] = error
    meta_path.write_text(json.dumps(payload, indent=2))
