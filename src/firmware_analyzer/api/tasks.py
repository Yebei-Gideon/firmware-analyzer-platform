# src/firmware_analyzer/api/tasks.py
from typing import Any
from firmware_analyzer.application.engine import run_analysis_pipeline


def process_run(run_id: str) -> dict[str, Any]:
    return run_analysis_pipeline(run_id)
