# src/firmware_analyzer/api/tasks.py
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rq.exceptions import AbandonedJobError

from firmware_analyzer.adapters.storage.s3_artifact_store import S3ArtifactStore
from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.application.pipeline import build_default_engine
from firmware_analyzer.common.config import get_settings
from firmware_analyzer.domain.config import AnalysisConfig


def _mark_cancelled_if_active(run_dir: Path) -> None:
    meta_file = run_dir / "run.json"
    if not meta_file.is_file():
        return
    try:
        data = json.loads(meta_file.read_text(encoding="utf-8", errors="replace"))
        if data.get("status") not in {"SUCCEEDED", "FAILED", "CANCELLED"}:
            data["status"] = "CANCELLED"
            data["error"] = "Analysis stopped by user."
            events = data.setdefault("events", [])
            events.append(
                {
                    "step": "pipeline",
                    "status": "CANCELLED",
                    "progress_pct": data.get("progress_pct", 0),
                    "message": "Analysis stopped by user.",
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }
            )
            meta_file.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except Exception:
        pass


def process_run(run_id: str) -> dict[str, Any]:
    settings = get_settings()
    run_dir = Path(settings.fa_runs_dir) / run_id
    meta_file = run_dir / "run.json"

    # Bail out immediately if cancelled while sitting in queue
    if meta_file.is_file():
        try:
            meta = json.loads(meta_file.read_text(encoding="utf-8", errors="replace"))
            if meta.get("status") == "CANCELLED":
                return {"run_id": run_id, "status": "CANCELLED"}
        except Exception:
            pass

    cfg = AnalysisConfig.from_yaml(Path("/app/configs/defaults.yml"))
    ctx = AnalysisContext(
        run_id=run_id,
        run_dir=run_dir,
        config=cfg,
        artifact_store=S3ArtifactStore(settings),
    )

    try:
        result = build_default_engine().execute(ctx)
        return result.model_dump(mode="json")
    except (AbandonedJobError, KeyboardInterrupt, SystemExit):
        _mark_cancelled_if_active(run_dir)
        return {"run_id": run_id, "status": "CANCELLED"}
