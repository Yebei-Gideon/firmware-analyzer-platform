# src/firmware_analyzer/application/engine.py
from __future__ import annotations

import json
import logging
import os
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

import magic

from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.application.interfaces import AnalyzerStep
from firmware_analyzer.common.hashing import compute_file_hashes, compute_shannon_entropy
from firmware_analyzer.domain.models import (
    AnalysisResult,
    ArtifactEntry,
    ArtifactManifest,
    InputMetadata,
    RunStatus,
)


class FirmwareAnalysisEngine:
    def __init__(self, steps: list[AnalyzerStep]) -> None:
        self.steps = steps

    def execute(self, ctx: AnalysisContext) -> AnalysisResult:
        start_mono = time.monotonic()
        ctx.init_workspace()

        # Configure logger level & attach per-run file log handler
        log_level_name = os.getenv("FA_LOG_LEVEL", "INFO").upper()
        log_level = getattr(logging, log_level_name, logging.INFO)
        ctx.logger.setLevel(log_level)

        run_log_path = ctx.logs_dir / "run.log"
        file_handler = logging.FileHandler(run_log_path, encoding="utf-8")
        file_handler.setLevel(log_level)
        file_handler.setFormatter(
            logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
        )
        ctx.logger.addHandler(file_handler)

        result = AnalysisResult(run_id=ctx.run_id, status=RunStatus.RUNNING)
        ctx.record_progress(
            step="init",
            status="started",
            progress_pct=5,
            message="Initializing analysis workspace",
            run_status=RunStatus.RUNNING,
        )

        try:
            result.input = self._inspect_input(ctx)
            ctx.logger.info(
                "Input triage complete: filename=%s size=%d mime=%s entropy=%.4f",
                result.input.filename,
                result.input.size_bytes,
                result.input.mime_type,
                result.input.shannon_entropy,
            )
            ctx.record_progress(
                step="triage",
                status="completed",
                progress_pct=15,
                message=f"Identified {result.input.mime_type} (entropy={result.input.shannon_entropy})",
            )

            enabled_steps = [s for s in self.steps if s.is_enabled(ctx)]
            total_weight = sum(s.weight for s in enabled_steps) or 1
            completed_weight = 0

            for step in enabled_steps:
                pct = 15 + int((completed_weight / total_weight) * 75)
                ctx.logger.info("Starting pipeline step '%s'", step.name)
                ctx.record_progress(step=step.name, status="running", progress_pct=pct)
                try:
                    step.run(ctx, result)
                    completed_weight += step.weight
                    ctx.logger.info("Completed pipeline step '%s'", step.name)
                    ctx.record_progress(
                        step=step.name,
                        status="completed",
                        progress_pct=15 + int((completed_weight / total_weight) * 75),
                    )
                except Exception as step_exc:
                    ctx.logger.exception("Step '%s' failed: %s", step.name, step_exc)
                    result.step_errors[step.name] = str(step_exc)
                    completed_weight += step.weight

            result.status = RunStatus.SUCCEEDED
            result.completed_at = datetime.now(timezone.utc)
            result.duration_seconds = round(time.monotonic() - start_mono, 3)
            ctx.logger.info("Analysis completed in %.3fs", result.duration_seconds)
            file_handler.flush()

            self._finalize_and_upload(ctx, result, run_log_path)
            ctx.record_progress(
                step="finalize",
                status="completed",
                progress_pct=100,
                message="Analysis completed",
                run_status=RunStatus.SUCCEEDED,
            )
            return result

        except Exception as fatal_exc:
            ctx.logger.exception("Fatal pipeline failure for run %s", ctx.run_id)
            result.status = RunStatus.FAILED
            result.completed_at = datetime.now(timezone.utc)
            result.duration_seconds = round(time.monotonic() - start_mono, 3)
            file_handler.flush()

            self._write_failure_artifacts(ctx, fatal_exc)
            self._finalize_and_upload(ctx, result, run_log_path)
            ctx.record_progress(
                step="finalize",
                status="failed",
                progress_pct=100,
                message=str(fatal_exc),
                run_status=RunStatus.FAILED,
                error=str(fatal_exc),
            )
            return result

        finally:
            ctx.logger.removeHandler(file_handler)
            file_handler.close()

    def _inspect_input(self, ctx: AnalysisContext) -> InputMetadata:
        sha256, md5 = compute_file_hashes(ctx.input_file)
        entropy = compute_shannon_entropy(ctx.input_file)
        mime_type = magic.from_file(str(ctx.input_file), mime=True)
        desc = magic.from_file(str(ctx.input_file))

        orig_filename = ctx.input_file.name
        if ctx.run_record_path.is_file():
            try:
                raw_meta = json.loads(ctx.run_record_path.read_text(encoding="utf-8"))
                if raw_meta.get("filename"):
                    orig_filename = Path(str(raw_meta["filename"])).name
            except Exception:
                pass

        return InputMetadata(
            filename=orig_filename,
            size_bytes=ctx.input_file.stat().st_size,
            sha256=sha256,
            md5=md5,
            mime_type=mime_type,
            file_description=desc,
            shannon_entropy=entropy,
            likely_encrypted=entropy >= ctx.config.extraction.high_entropy_threshold,
        )

    def _write_failure_artifacts(self, ctx: AnalysisContext, exc: Exception) -> None:
        err_dir = ctx.artifacts_dir / "errors"
        err_dir.mkdir(parents=True, exist_ok=True)
        (err_dir / "error.json").write_text(
            json.dumps({"error_type": type(exc).__name__, "message": str(exc)}, indent=2)
        )
        (err_dir / "traceback.txt").write_text(traceback.format_exc())

    def _finalize_and_upload(
            self, ctx: AnalysisContext, result: AnalysisResult, run_log_path: Path
    ) -> None:
        result_path = ctx.artifacts_dir / "result.json"
        result_path.write_text(result.model_dump_json(indent=2))

        manifest = ArtifactManifest(run_id=ctx.run_id)
        candidates: list[tuple[str, Path, str]] = [
            ("result.json", result_path, "application/json"),
            ("logs/run.log", run_log_path, "text/plain"),
        ]
        for extra in ctx.artifacts_dir.rglob("*"):
            if extra.is_file() and extra.name not in {"result.json", "manifest.json"}:
                rel = str(extra.relative_to(ctx.artifacts_dir))
                ctype = "application/json" if extra.suffix == ".json" else "text/plain"
                candidates.append((rel, extra, ctype))

        for name, local_path, ctype in candidates:
            if not local_path.exists():
                continue
            sha256, _ = compute_file_hashes(local_path)
            s3_key = f"runs/{ctx.run_id}/{name}"
            manifest.artifacts[name] = ArtifactEntry(
                name=name,
                s3_key=s3_key,
                size_bytes=local_path.stat().st_size,
                sha256=sha256,
                content_type=ctype,
            )
            if ctx.artifact_store is not None:
                ctx.artifact_store.upload_file(local_path, s3_key, ctype)

        manifest_path = ctx.artifacts_dir / "manifest.json"
        manifest_path.write_text(manifest.model_dump_json(indent=2))
        if ctx.artifact_store is not None:
            ctx.artifact_store.upload_file(
                manifest_path, f"runs/{ctx.run_id}/manifest.json", "application/json"
            )
