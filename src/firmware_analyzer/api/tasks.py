# src/firmware_analyzer/api/tasks.py
import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rq.exceptions import AbandonedJobError

from firmware_analyzer.adapters.storage.s3_artifact_store import S3ArtifactStore
from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.application.pipeline import build_default_engine
from firmware_analyzer.common.config import get_settings
from firmware_analyzer.domain.config import AnalysisConfig


def _mark_cancelled_if_active(
    run_dir: Path,
    store: S3ArtifactStore,
    run_id: str,
) -> None:
    meta_file = run_dir / "run.json"
    if not meta_file.is_file():
        return
    try:
        data = json.loads(meta_file.read_text(encoding="utf-8", errors="replace"))
        if data.get("status") not in {"SUCCEEDED", "FAILED", "CANCELLED"}:
            data["status"] = "CANCELLED"
            data["error"] = "Analysis stopped by user."
            events = data.setdefault("events", [])
            events.append({
                "step": "pipeline",
                "status": "CANCELLED",
                "progress_pct": data.get("progress_pct", 0),
                "message": "Analysis stopped by user.",
                "timestamp": datetime.now(timezone.utc).isoformat(),
            })
            meta_file.write_text(json.dumps(data, indent=2), encoding="utf-8")
            store.put_json(f"runs/{run_id}/run.json", data)
    except Exception:
        pass


def _sync_live_state_loop(
    run_dir: Path, store: S3ArtifactStore, run_id: str, stop_event: threading.Event,
) -> None:
    """Mirror run.json and logs/run.log to S3 so separate API containers see live
    progress."""
    last_meta = ""
    last_log_size = -1
    while not stop_event.wait(1.5):
        meta_file = run_dir / "run.json"
        if meta_file.is_file():
            try:
                raw = meta_file.read_text(encoding="utf-8", errors="replace")
                if raw != last_meta:
                    last_meta = raw
                    store.upload_file(
                        meta_file,
                        f"runs/{run_id}/run.json",
                        "application/json",
                    )
            except Exception:
                pass

        log_file = run_dir / "logs" / "run.log"
        if log_file.is_file():
            try:
                sz = log_file.stat().st_size
                if sz != last_log_size:
                    last_log_size = sz
                    store.upload_file(
                        log_file,
                        f"runs/{run_id}/logs/run.log",
                        "text/plain; charset=utf-8",
                    )
            except Exception:
                pass


def process_run(run_id: str) -> dict[str, Any]:
    settings = get_settings()
    store = S3ArtifactStore(settings)
    run_dir = Path(settings.fa_runs_dir) / run_id
    (run_dir / "inputs").mkdir(parents=True, exist_ok=True)
    meta_file = run_dir / "run.json"

    # Hydrate run.json from S3 if worker runs on a separate container/disk from API
    s3_meta = store.get_json(f"runs/{run_id}/run.json")
    if s3_meta is not None:
        if s3_meta.get("status") == "CANCELLED":
            return {"run_id": run_id, "status": "CANCELLED"}
        meta_file.write_text(json.dumps(s3_meta, indent=2), encoding="utf-8")
    elif meta_file.is_file():
        try:
            meta = json.loads(meta_file.read_text(encoding="utf-8", errors="replace"))
            if meta.get("status") == "CANCELLED":
                return {"run_id": run_id, "status": "CANCELLED"}
        except Exception:
            pass

    # Hydrate input firmware binary from S3 if not present locally
    input_bin = run_dir / "inputs" / "firmware.bin"
    if not input_bin.is_file():
        store.download_file(f"runs/{run_id}/inputs/firmware.bin", input_bin)

    cfg = AnalysisConfig.from_yaml(Path("/app/configs/defaults.yml"))
    ctx = AnalysisContext(
        run_id=run_id,
        run_dir=run_dir,
        config=cfg,
        artifact_store=store,
    )

    stop_sync = threading.Event()
    sync_thread = threading.Thread(
        target=_sync_live_state_loop,
        args=(run_dir, store, run_id, stop_sync),
        daemon=True,
    )
    sync_thread.start()

    try:
        result = build_default_engine().execute(ctx)
        return result.model_dump(mode="json")
    except (AbandonedJobError, KeyboardInterrupt, SystemExit):
        _mark_cancelled_if_active(run_dir, store, run_id)
        return {"run_id": run_id, "status": "CANCELLED"}
    finally:
        stop_sync.set()
        sync_thread.join(timeout=2.0)
        if meta_file.is_file():
            try:
                store.upload_file(
                    meta_file,
                    f"runs/{run_id}/run.json",
                    "application/json",
                )
            except Exception:
                pass
        log_file = run_dir / "logs" / "run.log"
        if log_file.is_file():
            try:
                store.upload_file(
                    log_file,
                    f"runs/{run_id}/logs/run.log",
                    "text/plain; charset=utf-8",
                )
            except Exception:
                pass
