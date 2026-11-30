# src/firmware_analyzer/application/context.py
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from firmware_analyzer.application.interfaces import ArtifactStore
from firmware_analyzer.domain.config import AnalysisConfig
from firmware_analyzer.domain.models import ProgressEvent, RunRecord, RunStatus


@dataclass
class AnalysisContext:
    run_id: str
    run_dir: Path
    config: AnalysisConfig
    artifact_store: ArtifactStore | None = None
    logger: logging.Logger = field(default_factory=lambda: logging.getLogger("firmware_analyzer"))

    @property
    def input_file(self) -> Path:
        return self.run_dir / "inputs" / "firmware.bin"

    @property
    def extracted_dir(self) -> Path:
        return self.run_dir / "extracted"

    @property
    def artifacts_dir(self) -> Path:
        return self.run_dir / "artifacts"

    @property
    def logs_dir(self) -> Path:
        return self.run_dir / "logs"

    @property
    def run_record_path(self) -> Path:
        return self.run_dir / "run.json"

    def init_workspace(self) -> None:
        self.extracted_dir.mkdir(parents=True, exist_ok=True)
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)
        self.logs_dir.mkdir(parents=True, exist_ok=True)

    def load_run_record(self) -> RunRecord:
        if self.run_record_path.exists():
            return RunRecord.model_validate_json(self.run_record_path.read_text())
        return RunRecord(run_id=self.run_id)

    def record_progress(
            self,
            step: str,
            status: str,
            progress_pct: int,
            message: str = "",
            run_status: RunStatus | None = None,
            error: str | None = None,
    ) -> None:
        record = self.load_run_record()
        if run_status is not None:
            record.status = run_status
        if error is not None:
            record.error = error
        record.progress_pct = progress_pct
        record.updated_at = datetime.now(timezone.utc)
        record.events.append(
            ProgressEvent(
                step=step,
                status=status,
                progress_pct=progress_pct,
                message=message,
            )
        )
        self.run_record_path.write_text(record.model_dump_json(indent=2))
