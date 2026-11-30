# src/firmware_analyzer/adapters/extractors/recursive_step.py
from __future__ import annotations

import json
import shutil
from pathlib import Path

import magic

from firmware_analyzer.adapters.extractors.archive import ArchiveExtractor
from firmware_analyzer.adapters.extractors.binwalk import BinwalkExtractor
from firmware_analyzer.adapters.extractors.jffs2 import Jffs2Extractor
from firmware_analyzer.adapters.extractors.squashfs import SquashFsExtractor
from firmware_analyzer.adapters.extractors.ubi import UbiExtractor
from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.application.interfaces import Extractor
from firmware_analyzer.common.errors import PathTraversalError, QuotaExceededError
from firmware_analyzer.common.hashing import compute_file_hashes, compute_shannon_entropy
from firmware_analyzer.common.paths import directory_size_bytes
from firmware_analyzer.domain.models import AnalysisResult, Finding, FindingCategory, Severity


class RecursiveExtractionStep:
    name = "recursive_extraction"
    weight = 35

    def __init__(self, extractors: list[Extractor] | None = None) -> None:
        self.specialized_extractors: list[Extractor] = extractors or [
            SquashFsExtractor(),
            Jffs2Extractor(),
            UbiExtractor(),
            ArchiveExtractor(),
        ]
        self.fallback_extractor: Extractor = BinwalkExtractor()

    def is_enabled(self, ctx: AnalysisContext) -> bool:
        return ctx.config.extraction.enabled

    def run(self, ctx: AnalysisContext, result: AnalysisResult) -> None:
        max_depth = ctx.config.extraction.max_depth
        entropy_threshold = ctx.config.extraction.high_entropy_threshold

        # Check root input entropy before heavy unpacking
        if result.input and result.input.likely_encrypted:
            result.findings.append(
                Finding(
                    id="EXT-001",
                    title="High-Entropy / Potentially Encrypted Firmware Image",
                    category=FindingCategory.CRYPTO,
                    severity=Severity.INFO,
                    description=(
                        f"Input firmware Shannon entropy is {result.input.shannon_entropy} "
                        f"(threshold: {entropy_threshold}). Image may be encrypted or strongly compressed."
                    ),
                    file_path=result.input.filename,
                )
            )

        processed_hashes: set[str] = set()
        queue: list[tuple[Path, int]] = [(ctx.input_file, 0)]
        extractors_used: list[str] = []
        depth_reached = 0
        quota_halted = False

        while queue:
            target_file, depth = queue.pop(0)
            if depth >= max_depth or not target_file.is_file() or target_file.is_symlink():
                continue

            file_sha, _ = compute_file_hashes(target_file)
            if file_sha in processed_hashes:
                continue
            processed_hashes.add(file_sha)

            mime_type = magic.from_file(str(target_file), mime=True)
            magic_desc = magic.from_file(str(target_file))
            entropy = compute_shannon_entropy(target_file)

            out_subdir = (
                ctx.extracted_dir / "root"
                if depth == 0
                else target_file.parent / f"_extracted_{target_file.name}_{file_sha[:8]}"
            )

            try:
                extracted_by = self._extract_single(
                    target_file=target_file,
                    dest_dir=out_subdir,
                    mime_type=mime_type,
                    magic_desc=magic_desc,
                    entropy=entropy,
                    entropy_threshold=entropy_threshold,
                    is_root=(depth == 0),
                    ctx=ctx,
                )
            except QuotaExceededError as q_err:
                ctx.logger.warning("Extraction halted due to size quota: %s", q_err)
                quota_halted = True
                result.step_errors["extraction_quota"] = str(q_err)
                break
            except PathTraversalError as pt_err:
                ctx.logger.error("Blocked path traversal in %s: %s", target_file.name, pt_err)
                result.findings.append(
                    Finding(
                        id="EXT-002",
                        title="Path Traversal (Zip-Slip) Attempt Blocked",
                        category=FindingCategory.GENERAL,
                        severity=Severity.HIGH,
                        description=str(pt_err),
                        file_path=target_file.name,
                    )
                )
                continue

            if extracted_by:
                depth_reached = max(depth_reached, depth + 1)
                if extracted_by not in extractors_used:
                    extractors_used.append(extracted_by)

                for child in sorted(out_subdir.rglob("*")):
                    if child.is_file() and not child.is_symlink() and child.stat().st_size > 256:
                        queue.append((child, depth + 1))
            elif out_subdir.exists() and not any(out_subdir.iterdir()):
                shutil.rmtree(out_subdir, ignore_errors=True)

        extracted_files = [
            p for p in ctx.extracted_dir.rglob("*") if p.is_file() and not p.is_symlink()
        ]

        # Monolithic / bare-metal fallback: if no archive/filesystem was unpacked,
        # stage a copy of the original firmware binary into extracted_dir so all
        # downstream static analyzers (Strings, YARA, ELF, SBOM, OSV) still inspect it.
        staged_monolithic = False
        if not extracted_files and ctx.input_file.is_file():
            orig_name = ctx.input_file.name
            if ctx.run_record_path.is_file():
                try:
                    raw_meta = json.loads(ctx.run_record_path.read_text(encoding="utf-8"))
                    if raw_meta.get("filename"):
                        orig_name = Path(str(raw_meta["filename"])).name
                except Exception:
                    pass
            elif result.input and result.input.filename:
                orig_name = Path(result.input.filename).name

            staged_dir = ctx.extracted_dir / "_unextracted"
            staged_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ctx.input_file, staged_dir / orig_name)
            staged_monolithic = True
            extracted_files = [
                p for p in ctx.extracted_dir.rglob("*") if p.is_file() and not p.is_symlink()
            ]
            ctx.logger.info(
                "No embedded containers unpacked; staged monolithic image '%s' for static/SBOM inspection",
                orig_name,
            )

        result.extraction_summary = {
            "max_depth_configured": max_depth,
            "depth_reached": depth_reached,
            "extractors_used": extractors_used,
            "staged_monolithic_image": staged_monolithic,
            "total_extracted_files": len(extracted_files),
            "total_extracted_bytes": directory_size_bytes(ctx.extracted_dir),
            "quota_halted": quota_halted,
        }

    def _extract_single(
            self,
            *,
            target_file: Path,
            dest_dir: Path,
            mime_type: str,
            magic_desc: str,
            entropy: float,
            entropy_threshold: float,
            is_root: bool,
            ctx: AnalysisContext,
    ) -> str | None:
        # 1. Try specialized format extractors first
        for extractor in self.specialized_extractors:
            if extractor.can_handle(target_file, mime_type, magic_desc):
                ctx.logger.info(
                    "Extracting '%s' using specialized extractor '%s'",
                    target_file.name,
                    extractor.name,
                )
                if extractor.extract(target_file, dest_dir, ctx):
                    return extractor.name
                shutil.rmtree(dest_dir, ignore_errors=True)

        # 2. Fall back to Binwalk carving (skip encrypted inner blobs unless root image)
        if not is_root and entropy >= entropy_threshold:
            return None

        if self.fallback_extractor.can_handle(target_file, mime_type, magic_desc):
            ctx.logger.info("Carving '%s' with fallback extractor 'binwalk'", target_file.name)
            if self.fallback_extractor.extract(target_file, dest_dir, ctx):
                return self.fallback_extractor.name
            shutil.rmtree(dest_dir, ignore_errors=True)

        return None
