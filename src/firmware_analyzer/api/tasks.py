# src/firmware_analyzer/api/tasks.py
from pathlib import Path
from typing import Any

from firmware_analyzer.adapters.storage.s3_artifact_store import S3ArtifactStore
from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.application.pipeline import build_default_engine
from firmware_analyzer.common.config import get_settings
from firmware_analyzer.domain.config import AnalysisConfig


def process_run(run_id: str) -> dict[str, Any]:
    settings = get_settings()
    cfg = AnalysisConfig.from_yaml(Path("/app/configs/defaults.yml"))
    ctx = AnalysisContext(
        run_id=run_id,
        run_dir=Path(settings.fa_runs_dir) / run_id,
        config=cfg,
        artifact_store=S3ArtifactStore(settings),
    )
    result = build_default_engine().execute(ctx)
    return result.model_dump(mode="json")
