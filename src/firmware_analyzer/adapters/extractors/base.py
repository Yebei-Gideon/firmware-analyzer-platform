# src/firmware_analyzer/adapters/extractors/base.py
from __future__ import annotations

import shutil
from abc import ABC, abstractmethod
from pathlib import Path

from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.common.paths import sanitize_extracted_tree


class BaseExtractor(ABC):
    name: str = "base"

    @abstractmethod
    def can_handle(self, file_path: Path, mime_type: str, magic_desc: str) -> bool:
        """Return True if this extractor supports the given artifact."""

    @abstractmethod
    def _do_extract(self, file_path: Path, dest_dir: Path, ctx: AnalysisContext) -> bool:
        """Execute underlying extraction tool into dest_dir."""

    def extract(self, file_path: Path, dest_dir: Path, ctx: AnalysisContext) -> bool:
        if not shutil.which(self.required_binary):
            ctx.logger.warning(
                "Extractor '%s' skipped: binary '%s' not found in PATH",
                self.name,
                self.required_binary,
            )
            return False

        dest_dir.mkdir(parents=True, exist_ok=True)
        success = self._do_extract(file_path, dest_dir, ctx)
        if not success:
            return False

        has_files = any(dest_dir.iterdir())
        if not has_files:
            return False

        max_bytes = ctx.config.extraction.max_extracted_mb * 1024 * 1024
        sanitize_extracted_tree(ctx.extracted_dir, max_bytes=max_bytes)
        return True

    @property
    @abstractmethod
    def required_binary(self) -> str:
        """Name of the CLI executable required by this extractor."""
