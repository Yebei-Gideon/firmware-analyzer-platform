# src/firmware_analyzer/adapters/extractors/jffs2.py
from __future__ import annotations

from pathlib import Path

from firmware_analyzer.adapters.extractors.base import BaseExtractor
from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.common.subprocess_runner import run_command


class Jffs2Extractor(BaseExtractor):
    name = "jffs2"

    @property
    def required_binary(self) -> str:
        return "jefferson"

    def can_handle(self, file_path: Path, mime_type: str, magic_desc: str) -> bool:
        desc_lower = magic_desc.lower()
        return "jffs2" in desc_lower or file_path.suffix.lower() == ".jffs2"

    def _do_extract(self, file_path: Path, dest_dir: Path, ctx: AnalysisContext) -> bool:
        cmd = ["jefferson", "-f", "-d", str(dest_dir), str(file_path)]
        res = run_command(cmd, timeout=ctx.config.extraction.timeout_seconds)
        if res.returncode == 0:
            return True
        ctx.logger.debug("jefferson failed (rc=%d): %s", res.returncode, res.stderr.strip())
        return False
