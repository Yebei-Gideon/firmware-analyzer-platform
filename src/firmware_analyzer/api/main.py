# src/firmware_analyzer/api/main.py
import json
import uuid
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse, RedirectResponse
from redis import Redis
from rq import Queue

from firmware_analyzer.adapters.storage.s3_artifact_store import S3ArtifactStore
from firmware_analyzer.api.tasks import process_run
from firmware_analyzer.common.config import get_settings
from firmware_analyzer.common.errors import PathTraversalError
from firmware_analyzer.common.paths import safe_join
from firmware_analyzer.version import __version__

app = FastAPI(title="Firmware Analyzer Platform", version=__version__)


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


@app.get("/readyz")
def readyz() -> dict[str, str]:
    settings = get_settings()
    try:
        Redis.from_url(settings.redis_url).ping()
        S3ArtifactStore(settings).healthcheck()
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Dependency not ready: {exc}") from exc
    return {"status": "ready", "storage": "rustfs", "queue": "redis"}


@app.get("/v1/analyses")
def list_analyses(limit: int = 25) -> list[dict[str, Any]]:
    settings = get_settings()
    runs_root = Path(settings.fa_runs_dir)
    if not runs_root.exists():
        return []

    records: list[dict[str, Any]] = []
    for run_dir in sorted(runs_root.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        meta_file = run_dir / "run.json"
        if not meta_file.is_file():
            continue
        try:
            data = json.loads(meta_file.read_text())
            result_file = run_dir / "artifacts" / "result.json"
            if result_file.is_file():
                res_data = json.loads(result_file.read_text())
                data["filename"] = (res_data.get("input") or {}).get("filename", "firmware.bin")
            records.append(data)
            if len(records) >= limit:
                break
        except Exception:
            continue
    return records


@app.post("/v1/analyses", status_code=202)
async def create_analysis(firmware: UploadFile = File(...)) -> dict[str, str]:
    settings = get_settings()
    run_id = uuid.uuid4().hex
    run_dir = Path(settings.fa_runs_dir) / run_id
    (run_dir / "inputs").mkdir(parents=True, exist_ok=True)

    original_name = Path(firmware.filename or "firmware.bin").name
    dest = run_dir / "inputs" / "firmware.bin"
    dest.write_bytes(await firmware.read())

    (run_dir / "run.json").write_text(
        json.dumps({"run_id": run_id, "filename": original_name, "status": "QUEUED"})
    )

    timeout = getattr(settings, "fa_job_timeout_seconds", 900)
    q = Queue(settings.fa_queue_name, connection=Redis.from_url(settings.redis_url))
    q.enqueue(process_run, run_id, job_timeout=timeout)

    return {
        "run_id": run_id,
        "status_url": f"/v1/analyses/{run_id}",
        "result_url": f"/v1/analyses/{run_id}/result",
    }


@app.get("/v1/analyses/{run_id}")
def get_status(run_id: str) -> dict[str, Any]:
    settings = get_settings()
    meta_file = Path(settings.fa_runs_dir) / run_id / "run.json"
    if not meta_file.exists():
        raise HTTPException(status_code=404, detail="Run not found")
    return json.loads(meta_file.read_text())


@app.get("/v1/analyses/{run_id}/result")
def get_result(run_id: str) -> dict[str, Any]:
    settings = get_settings()
    result_file = Path(settings.fa_runs_dir) / run_id / "artifacts" / "result.json"
    if not result_file.exists():
        raise HTTPException(status_code=202, detail="Analysis still in progress or failed")
    return json.loads(result_file.read_text())


@app.get("/v1/analyses/{run_id}/manifest")
def get_manifest(run_id: str) -> dict[str, Any]:
    settings = get_settings()
    manifest_file = Path(settings.fa_runs_dir) / run_id / "artifacts" / "manifest.json"
    if not manifest_file.exists():
        raise HTTPException(status_code=404, detail="Manifest not found")
    return json.loads(manifest_file.read_text())


@app.get("/v1/analyses/{run_id}/artifacts/{artifact_name:path}")
def download_artifact(run_id: str, artifact_name: str):
    settings = get_settings()
    artifacts_dir = Path(settings.fa_runs_dir) / run_id / "artifacts"
    try:
        local_artifact = safe_join(artifacts_dir, artifact_name)
    except PathTraversalError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if local_artifact.is_file():
        return FileResponse(path=local_artifact, filename=local_artifact.name)

    s3_key = f"runs/{run_id}/{artifact_name}"
    url = S3ArtifactStore(settings).presign_get(s3_key)
    return RedirectResponse(url=url, status_code=302)


@app.get("/v1/analyses/{run_id}/extracted/{file_path:path}")
def download_extracted_file(run_id: str, file_path: str) -> FileResponse:
    settings = get_settings()
    extracted_root = Path(settings.fa_runs_dir) / run_id / "extracted"
    try:
        target = safe_join(extracted_root, file_path)
    except PathTraversalError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if not target.is_file() or target.is_symlink():
        raise HTTPException(status_code=404, detail="Extracted file not found")

    return FileResponse(path=target, filename=target.name)
