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
        return True

    def _do_extract(self, file_path: Path, dest_dir: Path, ctx: AnalysisContext) -> bool:
        if not ctx.config.extraction.enable_binwalk_fallback:
            return False

        cmd = [
            "binwalk",
            "--extract",
            "--matryoshka",
            "--quiet",
            "--depth=2",
            "--directory",
            str(dest_dir),
            str(file_path),
        ]
        res = run_command(cmd, timeout=ctx.config.extraction.timeout_seconds)

        # Binwalk often exits non-zero when one sub-extractor fails even though other
        # partitions/files were successfully carved into dest_dir.
        carved_files = [
            p for p in dest_dir.rglob("*") if p.is_file() and not p.is_symlink() and p.stat().st_size > 0
        ]
        if not carved_files:
            ctx.logger.debug(
                "Binwalk produced no carved files for '%s' (rc=%s, stderr=%s)",
                file_path.name,
                res.returncode,
                (res.stderr or "")[:300],
            )
            return False

        return True
