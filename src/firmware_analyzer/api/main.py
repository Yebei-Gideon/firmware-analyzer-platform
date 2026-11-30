# src/firmware_analyzer/api/main.py
import asyncio
import io
import json
import mimetypes
import shutil
import tarfile
import uuid
from pathlib import Path
from typing import Any

import yaml
from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel
from redis import Redis
from rq import Queue
from rq.registry import FailedJobRegistry, StartedJobRegistry

from firmware_analyzer.adapters.storage.s3_artifact_store import S3ArtifactStore
from firmware_analyzer.api.tasks import process_run
from firmware_analyzer.common.config import get_settings
from firmware_analyzer.common.errors import PathTraversalError
from firmware_analyzer.common.paths import directory_size_bytes, safe_join
from firmware_analyzer.domain.config import AnalysisConfig
from firmware_analyzer.version import __version__

app = FastAPI(title="Firmware Analyzer Platform", version=__version__)

DEFAULTS_CONFIG_PATH = Path("/app/configs/defaults.yml")


class ConfigUpdatePayload(BaseModel):
    yaml_content: str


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


@app.get("/v1/system")
def system_overview() -> dict[str, Any]:
    """Live telemetry across Redis RQ queues, workspace disk usage, and config."""
    settings = get_settings()
    conn = Redis.from_url(settings.redis_url)
    q = Queue(settings.fa_queue_name, connection=conn)
    started = StartedJobRegistry(queue=q)
    failed = FailedJobRegistry(queue=q)

    runs_root = Path(settings.fa_runs_dir)
    total_runs = len([d for d in runs_root.iterdir() if d.is_dir()]) if runs_root.exists() else 0
    work_bytes = directory_size_bytes(runs_root) if runs_root.exists() else 0

    return {
        "version": __version__,
        "queue_name": settings.fa_queue_name,
        "queued_jobs": len(q),
        "running_jobs": len(started),
        "failed_jobs": len(failed),
        "failed_job_ids": failed.get_job_ids()[:10],
        "total_runs_on_disk": total_runs,
        "workspace_bytes": work_bytes,
        "s3_bucket": settings.s3_bucket,
        "s3_endpoint": settings.s3_endpoint_url,
    }


@app.get("/v1/config")
def get_defaults_config() -> dict[str, Any]:
    """Return parsed and raw YAML of configs/defaults.yml."""
    if not DEFAULTS_CONFIG_PATH.exists():
        raise HTTPException(status_code=404, detail="defaults.yml not found")
    raw_yaml = DEFAULTS_CONFIG_PATH.read_text(encoding="utf-8")
    parsed = AnalysisConfig.from_yaml(DEFAULTS_CONFIG_PATH).model_dump(mode="json")
    return {"path": str(DEFAULTS_CONFIG_PATH), "yaml_content": raw_yaml, "parsed": parsed}


@app.put("/v1/config")
def update_defaults_config(payload: ConfigUpdatePayload) -> dict[str, Any]:
    """Validate and persist updated YAML to configs/defaults.yml."""
    try:
        raw_dict = yaml.safe_load(payload.yaml_content)
        if not isinstance(raw_dict, dict):
            raise ValueError("Configuration root must be a YAML mapping.")
        validated = AnalysisConfig.model_validate(raw_dict)
    except Exception as exc:
        raise HTTPException(status_code=422, detail=f"Invalid configuration YAML: {exc}") from exc

    DEFAULTS_CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    DEFAULTS_CONFIG_PATH.write_text(payload.yaml_content, encoding="utf-8")
    return {
        "saved": True,
        "yaml_content": payload.yaml_content,
        "parsed": validated.model_dump(mode="json"),
    }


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
        json.dumps(
            {
                "run_id": run_id,
                "filename": original_name,
                "status": "QUEUED",
                "progress_pct": 0,
                "events": [],
            }
        )
    )

    timeout = getattr(settings, "fa_job_timeout_seconds", 900)
    q = Queue(settings.fa_queue_name, connection=Redis.from_url(settings.redis_url))
    q.enqueue(process_run, run_id, job_timeout=timeout)

    return {
        "run_id": run_id,
        "status_url": f"/v1/analyses/{run_id}",
        "result_url": f"/v1/analyses/{run_id}/result",
    }


@app.delete("/v1/analyses/{run_id}")
def delete_analysis(run_id: str) -> dict[str, bool]:
    settings = get_settings()
    run_dir = safe_join(Path(settings.fa_runs_dir), run_id)
    if not run_dir.exists():
        raise HTTPException(status_code=404, detail="Run not found")
    shutil.rmtree(run_dir, ignore_errors=True)
    return {"deleted": True}


@app.get("/v1/analyses/{run_id}")
def get_status(run_id: str) -> dict[str, Any]:
    settings = get_settings()
    meta_file = Path(settings.fa_runs_dir) / run_id / "run.json"
    if not meta_file.exists():
        raise HTTPException(status_code=404, detail="Run not found")
    data = json.loads(meta_file.read_text())
    data.setdefault("progress_pct", 0)
    data.setdefault("events", [])
    return data


@app.get("/v1/analyses/{run_id}/logs")
def get_run_logs(run_id: str, tail: int = Query(default=500, ge=1, le=5000)) -> dict[str, Any]:
    """Fetch live or completed worker log lines from logs/run.log."""
    settings = get_settings()
    run_dir = Path(settings.fa_runs_dir) / run_id
    if not run_dir.exists():
        raise HTTPException(status_code=404, detail="Run not found")

    log_candidates = [
        run_dir / "logs" / "run.log",
        run_dir / "artifacts" / "logs" / "run.log",
    ]
    for candidate in log_candidates:
        if candidate.is_file():
            lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
            return {"run_id": run_id, "line_count": len(lines), "lines": lines[-tail:]}

    return {"run_id": run_id, "line_count": 0, "lines": []}


@app.get("/v1/analyses/{run_id}/stream")
async def stream_run_telemetry(run_id: str) -> StreamingResponse:
    """Server-Sent Events (SSE) stream of live run.json status + new run.log lines."""
    settings = get_settings()
    run_dir = Path(settings.fa_runs_dir) / run_id
    if not run_dir.exists():
        raise HTTPException(status_code=404, detail="Run not found")

    async def event_generator():
        last_offset = 0
        last_status_blob = ""
        while True:
            meta_file = run_dir / "run.json"
            status_data: dict[str, Any] = {}
            if meta_file.is_file():
                raw_meta = meta_file.read_text(encoding="utf-8", errors="replace")
                if raw_meta != last_status_blob:
                    last_status_blob = raw_meta
                    status_data = json.loads(raw_meta)
                    status_data.setdefault("progress_pct", 0)
                    status_data.setdefault("events", [])
                    yield f"event: status\ndata: {json.dumps(status_data)}\n\n"
                else:
                    status_data = json.loads(raw_meta)

            log_file = run_dir / "logs" / "run.log"
            if log_file.is_file():
                content = log_file.read_text(encoding="utf-8", errors="replace")
                if len(content) > last_offset:
                    new_chunk = content[last_offset:]
                    last_offset = len(content)
                    yield f"event: log\ndata: {json.dumps({'chunk': new_chunk})}\n\n"

            if status_data.get("status") in {"SUCCEEDED", "FAILED"}:
                yield f"event: done\ndata: {json.dumps({'status': status_data.get('status')})}\n\n"
                break

            await asyncio.sleep(0.6)

    return StreamingResponse(event_generator(), media_type="text/event-stream")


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
    run_dir = safe_join(Path(settings.fa_runs_dir), run_id)
    try:
        local_artifact = safe_join(run_dir / "artifacts", artifact_name)
        local_run_file = safe_join(run_dir, artifact_name)
    except PathTraversalError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    for candidate in (local_artifact, local_run_file):
        if candidate.is_file() and not candidate.is_symlink():
            media_type = (
                "text/plain; charset=utf-8"
                if candidate.suffix == ".log"
                else (mimetypes.guess_type(candidate.name)[0] or "application/octet-stream")
            )
            return FileResponse(
                path=candidate,
                media_type=media_type,
                filename=candidate.name,
            )

    s3_key = f"runs/{run_id}/{artifact_name}"
    store = S3ArtifactStore(settings)
    try:
        obj = store.client.get_object(Bucket=settings.s3_bucket, Key=s3_key)
    except Exception as exc:
        raise HTTPException(status_code=404, detail=f"Artifact '{artifact_name}' not found") from exc

    filename = Path(artifact_name).name
    media_type = (
        "text/plain; charset=utf-8"
        if filename.endswith(".log")
        else (obj.get("ContentType") or mimetypes.guess_type(filename)[0] or "application/octet-stream")
    )
    headers = {"Content-Disposition": f'attachment; filename="{filename}"'}
    if obj.get("ContentLength") is not None:
        headers["Content-Length"] = str(obj["ContentLength"])

    return StreamingResponse(
        content=obj["Body"].iter_chunks(chunk_size=65536),
        media_type=media_type,
        headers=headers,
    )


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


@app.get("/v1/analyses/{run_id}/extracted-preview/{file_path:path}")
def preview_extracted_file(
        run_id: str,
        file_path: str,
        max_bytes: int = Query(default=32768, ge=256, le=262144),
) -> dict[str, Any]:
    """Return a safe UTF-8 text preview or formatted hex dump + printable strings for any extracted file."""
    settings = get_settings()
    extracted_root = Path(settings.fa_runs_dir) / run_id / "extracted"
    try:
        target = safe_join(extracted_root, file_path)
    except PathTraversalError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if not target.is_file() or target.is_symlink():
        raise HTTPException(status_code=404, detail="Extracted file not found")

    total_size = target.stat().st_size
    with target.open("rb") as fh:
        sample = fh.read(max_bytes)

    is_binary = b"\x00" in sample[:4096]
    if not is_binary:
        return {
            "relative_path": file_path,
            "size_bytes": total_size,
            "truncated": total_size > len(sample),
            "mode": "text",
            "content": sample.decode("utf-8", errors="replace"),
        }

    # Format clean 16-byte canonical hex + ASCII dump for binary files
    hex_lines: list[str] = []
    for offset in range(0, min(len(sample), 8192), 16):
        chunk = sample[offset: offset + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk).ljust(47)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        hex_lines.append(f"{offset:08x}  {hex_part}  |{ascii_part}|")

    return {
        "relative_path": file_path,
        "size_bytes": total_size,
        "truncated": total_size > 8192,
        "mode": "hex",
        "content": "\n".join(hex_lines),
    }


@app.get("/v1/analyses/{run_id}/extracted-archive")
def download_extracted_archive(run_id: str) -> StreamingResponse:
    """Stream the entire extracted firmware workspace as a .tar.gz archive."""
    settings = get_settings()
    extracted_root = Path(settings.fa_runs_dir) / run_id / "extracted"
    if not extracted_root.exists():
        raise HTTPException(status_code=404, detail="Extracted directory not found")

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        tar.add(extracted_root, arcname=f"firmware-{run_id[:12]}-extracted")
    buf.seek(0)

    headers = {
        "Content-Disposition": f'attachment; filename="firmware-{run_id[:12]}-extracted.tar.gz"'
    }
    return StreamingResponse(buf, media_type="application/gzip", headers=headers)
