# src/firmware_analyzer/adapters/analyzers/elf.py
from __future__ import annotations

from pathlib import Path

import lief

from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.domain.models import (
    AnalysisResult,
    ElfBinaryInfo,
    ElfMitigations,
    Finding,
    FindingCategory,
    Severity,
)

ELF_MAGIC = b"\x7fELF"


class ElfAnalyzer:
    name = "elf_analyzer"
    weight = 20

    def is_enabled(self, ctx: AnalysisContext) -> bool:
        return ctx.config.analyzers.elf

    def run(self, ctx: AnalysisContext, result: AnalysisResult) -> None:
        if not ctx.extracted_dir.exists():
            return

        # Suppress noisy C++ LIEF parser warnings on malformed vendor ELFs
        lief.logging.set_level(lief.logging.LEVEL.ERROR)

        elf_infos: list[ElfBinaryInfo] = []
        candidates = self._discover_elf_paths(ctx, result)

        for rel_path, full_path in candidates:
            parsed = lief.ELF.parse(str(full_path))
            if parsed is None:
                continue

            info = self._inspect_elf(rel_path, parsed)
            elf_infos.append(info)
            self._emit_hardening_findings(info, result)

        result.elf_binaries = elf_infos

    def _discover_elf_paths(
            self, ctx: AnalysisContext, result: AnalysisResult
    ) -> list[tuple[str, Path]]:
        if result.extracted_files:
            return [
                (rec.relative_path, ctx.extracted_dir / rec.relative_path)
                for rec in result.extracted_files
                if rec.is_elf and not rec.is_symlink
            ]

        discovered: list[tuple[str, Path]] = []
        for item in sorted(ctx.extracted_dir.rglob("*")):
            if not item.is_file() or item.is_symlink():
                continue
            try:
                with item.open("rb") as f:
                    if f.read(4) == ELF_MAGIC:
                        discovered.append((str(item.relative_to(ctx.extracted_dir)), item))
            except OSError:
                continue
        return discovered

    def _inspect_elf(self, rel_path: str, binary: lief.ELF.Binary) -> ElfBinaryInfo:
        header = binary.header
        arch = header.machine_type.name
        bits = 64 if header.identity_class == lief.ELF.Header.CLASS.ELF64 else 32
        endianness = (
            "little" if header.identity_data == lief.ELF.Header.DATA.LSB else "big"
        )
        elf_type = header.file_type.name
        entry_point = hex(header.entrypoint)
        interpreter = binary.interpreter if binary.has_interpreter else None
        needed_libs = list(binary.libraries)

        mitigations = self._check_mitigations(binary)
        return ElfBinaryInfo(
            relative_path=rel_path,
            architecture=arch,
            bits=bits,
            endianness=endianness,
            elf_type=elf_type,
            entry_point=entry_point,
            interpreter=interpreter,
            needed_libraries=needed_libs,
            mitigations=mitigations,
        )

    def _check_mitigations(self, binary: lief.ELF.Binary) -> ElfMitigations:
        # 1. NX (Non-Executable Stack via GNU_STACK segment without EXECUTE flag)
        nx = False
        for seg in binary.segments:
            if seg.type == lief.ELF.Segment.TYPE.GNU_STACK:
                nx = not seg.has(lief.ELF.Segment.FLAGS.X)
                break

        # 2. PIE (Position Independent Executable: ET_DYN with DF_1_PIE or interpreter)
        is_dyn = binary.header.file_type == lief.ELF.Header.FILE_TYPE.DYN
        has_df1_pie = False
        if binary.has(lief.ELF.DynamicEntry.TAG.FLAGS_1):
            flags_1 = binary.get(lief.ELF.DynamicEntry.TAG.FLAGS_1)
            if isinstance(flags_1, lief.ELF.DynamicEntryFlags):
                has_df1_pie = flags_1.has(lief.ELF.DynamicEntryFlags.FLAG.PIE)
        pie = is_dyn and (has_df1_pie or binary.has_interpreter)

        # 3. RELRO (GNU_RELRO segment + BIND_NOW dynamic flag for Full RELRO)
        has_relro_seg = any(
            seg.type == lief.ELF.Segment.TYPE.GNU_RELRO for seg in binary.segments
        )
        has_bind_now = binary.has(lief.ELF.DynamicEntry.TAG.BIND_NOW)
        if not has_bind_now and binary.has(lief.ELF.DynamicEntry.TAG.FLAGS):
            flags = binary.get(lief.ELF.DynamicEntry.TAG.FLAGS)
            if isinstance(flags, lief.ELF.DynamicEntryFlags):
                has_bind_now = flags.has(lief.ELF.DynamicEntryFlags.FLAG.BIND_NOW)
        if not has_bind_now and binary.has(lief.ELF.DynamicEntry.TAG.FLAGS_1):
            flags_1 = binary.get(lief.ELF.DynamicEntry.TAG.FLAGS_1)
            if isinstance(flags_1, lief.ELF.DynamicEntryFlags):
                has_bind_now = flags_1.has(lief.ELF.DynamicEntryFlags.FLAG.NOW)

        if has_relro_seg and has_bind_now:
            relro = "full"
        elif has_relro_seg:
            relro = "partial"
        else:
            relro = "none"

        # 4. Stack Canary & FORTIFY_SOURCE via imported symbols
        imported_names = {sym.name for sym in binary.imported_symbols if sym.name}
        canary = "__stack_chk_fail" in imported_names or "__stack_chk_guard" in imported_names
        fortify = any(name.endswith("_chk") and name.startswith("__") for name in imported_names)

        # 5. Stripped (no .symtab static symbol table)
        stripped = len(binary.symtab_symbols) == 0

        return ElfMitigations(
            nx=nx,
            pie=pie,
            relro=relro,
            canary=canary,
            fortify=fortify,
            stripped=stripped,
        )

    def _emit_hardening_findings(self, info: ElfBinaryInfo, result: AnalysisResult) -> None:
        # Only audit executable binaries (skip shared libraries .so for PIE/interpreter checks)
        is_executable = info.elf_type == "EXEC" or info.interpreter is not None
        if not is_executable:
            return

        m = info.mitigations
        missing: list[str] = []
        if not m.nx:
            missing.append("NX")
        if not m.pie:
            missing.append("PIE")
        if m.relro == "none":
            missing.append("RELRO")
        if not m.canary:
            missing.append("Stack Canary")

        if not missing:
            return

        severity = Severity.MEDIUM if ("NX" in missing or "Stack Canary" in missing) else Severity.LOW
        result.findings.append(
            Finding(
                id=f"ELF-HARDEN-{len(result.findings) + 1:04d}",
                title=f"Missing ELF Binary Hardening Mitigations ({', '.join(missing)})",
                category=FindingCategory.BINARY_HARDENING,
                severity=severity,
                description=(
                    f"Executable '{info.relative_path}' ({info.architecture}, {info.bits}-bit) "
                    f"was compiled without: {', '.join(missing)}."
                ),
                file_path=info.relative_path,
                evidence=f"nx={m.nx}, pie={m.pie}, relro={m.relro}, canary={m.canary}, fortify={m.fortify}",
                remediation="Recompile with -fstack-protector-strong, -fPIE -pie, and -Wl,-z,relro,-z,now.",
                metadata={"architecture": info.architecture, "mitigations": m.model_dump()},
            )
        )
