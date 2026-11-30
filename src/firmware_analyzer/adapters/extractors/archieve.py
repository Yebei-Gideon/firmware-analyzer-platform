# src/firmware_analyzer/adapters/extractors/archive.py
from __future__ import annotations

import tarfile
import zipfile
from pathlib import Path

from firmware_analyzer.adapters.extractors.base import BaseExtractor
from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.common.paths import safe_join
from firmware_analyzer.common.subprocess_runner import run_command

ARCHIVE_MIMES = {
    "application/zip",
    "application/x-tar",
    "application/gzip",
    "application/x-gzip",
    "application/x-bzip2",
    "application/x-xz",
    "application/x-7z-compressed",
    "application/x-cpio",
    "application/x-iso9660-image",
}


class ArchiveExtractor(BaseExtractor):
    name = "archive"

    @property
    def required_binary(self) -> str:
        return "7z"

    def can_handle(self, file_path: Path, mime_type: str, magic_desc: str) -> bool:
        if mime_type in ARCHIVE_MIMES:
            return True
        desc_lower = magic_desc.lower()
        return any(
            token in desc_lower
            for token in ("tar archive", "zip archive", "gzip compressed", "xz compressed", "cpio archive", "7-zip")
        )

    def _do_extract(self, file_path: Path, dest_dir: Path, ctx: AnalysisContext) -> bool:
        # 1. Native Python tarfile with PEP 706 data_filter (blocks path traversal & device nodes)
        if tarfile.is_tarfile(file_path):
            with tarfile.open(file_path, "r:*") as tf:
                tf.extractall(path=dest_dir, filter="data")
            return True

        # 2. Native Python zipfile with explicit safe_join validation
        if zipfile.is_zipfile(file_path):
            with zipfile.ZipFile(file_path, "r") as zf:
                for member in zf.infolist():
                    target = safe_join(dest_dir, member.filename)
                    if member.is_dir():
                        target.mkdir(parents=True, exist_ok=True)
                    else:
                        target.parent.mkdir(parents=True, exist_ok=True)
                        with zf.open(member, "r") as src, target.open("wb") as dst:
                            dst.write(src.read())
            return True

        # 3. 7z fallback for cpio, single-stream gz/xz, 7z, and compound archives
        cmd = ["7z", "x", "-y", "-bd", f"-o{dest_dir}", str(file_path)]
        res = run_command(cmd, timeout=ctx.config.extraction.timeout_seconds)
        return res.returncode == 0
