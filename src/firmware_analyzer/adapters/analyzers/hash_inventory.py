# src/firmware_analyzer/adapters/analyzers/hash_inventory.py
from __future__ import annotations

import os
from pathlib import Path

import magic

from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.common.hashing import compute_file_hashes
from firmware_analyzer.domain.models import AnalysisResult, ExtractedFileRecord

ELF_MAGIC = b"\x7fELF"


def _has_elf_magic(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            return f.read(4) == ELF_MAGIC
    except OSError:
        return False


class HashInventoryAnalyzer:
    name = "hash_inventory"
    weight = 10

    def is_enabled(self, ctx: AnalysisContext) -> bool:
        return ctx.config.analyzers.hash_inventory

    def run(self, ctx: AnalysisContext, result: AnalysisResult) -> None:
        if not ctx.extracted_dir.exists():
            return

        max_hash_bytes = ctx.config.analyzers.max_hash_file_mb * 1024 * 1024
        records: list[ExtractedFileRecord] = []

        for current_root, dirs, files in os.walk(ctx.extracted_dir, followlinks=False):
            dirs.sort()
            files.sort()
            root_path = Path(current_root)

            for entry_name in [*dirs, *files]:
                entry = root_path / entry_name
                rel_path = str(entry.relative_to(ctx.extracted_dir))

                if entry.is_symlink():
                    records.append(
                        ExtractedFileRecord(
                            relative_path=rel_path,
                            size_bytes=0,
                            sha256="",
                            mime_type="inode/symlink",
                            is_elf=False,
                            is_symlink=True,
                        )
                    )
                    continue

                if not entry.is_file():
                    continue

                try:
                    size_bytes = entry.stat().st_size
                    sha256_hex = (
                        compute_file_hashes(entry)[0]
                        if size_bytes <= max_hash_bytes
                        else "SKIPPED_SIZE_LIMIT"
                    )
                    mime_type = magic.from_file(str(entry), mime=True)
                    is_elf = _has_elf_magic(entry)

                    records.append(
                        ExtractedFileRecord(
                            relative_path=rel_path,
                            size_bytes=size_bytes,
                            sha256=sha256_hex,
                            mime_type=mime_type,
                            is_elf=is_elf,
                            is_symlink=False,
                        )
                    )
                except OSError as exc:
                    ctx.logger.debug("Skipping unreadable file '%s': %s", rel_path, exc)

        result.extracted_files = records
