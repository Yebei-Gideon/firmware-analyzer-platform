# src/firmware_analyzer/adapters/extractors/ubi.py
from __future__ import annotations

from pathlib import Path

from firmware_analyzer.adapters.extractors.base import BaseExtractor
from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.common.subprocess_runner import run_command


class UbiExtractor(BaseExtractor):
    name = "ubi"

    @property
    def required_binary(self) -> str:
        return "ubireader_extract_files"

    def can_handle(self, file_path: Path, mime_type: str, magic_desc: str) -> bool:
        desc_lower = magic_desc.lower()
        return (
                "ubi image" in desc_lower
                or "ubifs" in desc_lower
                or file_path.suffix.lower() in {".ubi", ".ubifs"}
        )

    def _do_extract(self, file_path: Path, dest_dir: Path, ctx: AnalysisContext) -> bool:
        cmd = [
            "ubireader_extract_files",
            "--warn-only-block-read-errors",
            "--output-dir",
            str(dest_dir),
            str(file_path),
        ]
        res = run_command(cmd, timeout=ctx.config.extraction.timeout_seconds)
        if res.returncode == 0:
            return True
        ctx.logger.debug(
            "ubireader_extract_files failed (rc=%d): %s", res.returncode, res.stderr.strip()
        )
        return False
