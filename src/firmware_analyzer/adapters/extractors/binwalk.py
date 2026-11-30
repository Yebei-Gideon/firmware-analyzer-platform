# src/firmware_analyzer/adapters/extractors/binwalk.py
from __future__ import annotations

from pathlib import Path

from firmware_analyzer.adapters.extractors.base import BaseExtractor
from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.common.subprocess_runner import run_command


class BinwalkExtractor(BaseExtractor):
    name = "binwalk"

    @property
    def required_binary(self) -> str:
        return "binwalk"

    def can_handle(self, file_path: Path, mime_type: str, magic_desc: str) -> bool:
        # Acts as catch-all fallback when enabled in config
        return True

    def _do_extract(self, file_path: Path, dest_dir: Path, ctx: AnalysisContext) -> bool:
        if not ctx.config.extraction.enable_binwalk_fallback:
            return False

        cmd = [
            "binwalk",
            "--extract",
            "--quiet",
            "--run-as=analyzer",
            "--depth=1",
            "--directory",
            str(dest_dir),
            str(file_path),
        ]
        res = run_command(cmd, timeout=ctx.config.extraction.timeout_seconds)
        if res.returncode != 0:
            ctx.logger.debug("binwalk failed (rc=%d): %s", res.returncode, res.stderr.strip())
            return False
        return True
