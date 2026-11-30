# src/firmware_analyzer/adapters/extractors/squashfs.py
from __future__ import annotations

from pathlib import Path

from firmware_analyzer.adapters.extractors.base import BaseExtractor
from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.common.subprocess_runner import run_command


class SquashFsExtractor(BaseExtractor):
    name = "squashfs"

    @property
    def required_binary(self) -> str:
        return "unsquashfs"

    def can_handle(self, file_path: Path, mime_type: str, magic_desc: str) -> bool:
        desc_lower = magic_desc.lower()
        return "squashfs" in desc_lower or file_path.suffix.lower() in {".sqsh", ".squashfs"}

    def _do_extract(self, file_path: Path, dest_dir: Path, ctx: AnalysisContext) -> bool:
        cmd = [
            "unsquashfs",
            "-f",
            "-no-xattrs",
            "-no-progress",
            "-d",
            str(dest_dir),
            str(file_path),
        ]
        res = run_command(cmd, timeout=ctx.config.extraction.timeout_seconds)
        # unsquashfs returns 0 on clean extraction, 2 on non-fatal warnings (e.g., special device nodes)
        if res.returncode in {0, 2}:
            return True
        ctx.logger.debug("unsquashfs failed (rc=%d): %s", res.returncode, res.stderr.strip())
        return False
