# src/firmware_analyzer/adapters/analyzers/qemu_probe.py
from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import lief

from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.common.subprocess_runner import run_command
from firmware_analyzer.domain.models import (
    AnalysisResult,
    Finding,
    FindingCategory,
    Severity,
)

# Map LIEF machine_type + endianness to Debian qemu-user-static binary names
QEMU_ARCH_MAP: dict[tuple[str, str], str] = {
    ("MIPS", "big"): "qemu-mips-static",
    ("MIPS", "little"): "qemu-mipsel-static",
    ("ARM", "little"): "qemu-arm-static",
    ("ARM", "big"): "qemu-armeb-static",
    ("AARCH64", "little"): "qemu-aarch64-static",
    ("AARCH64", "big"): "qemu-aarch64_be-static",
    ("PPC", "big"): "qemu-ppc-static",
    ("PPC64", "big"): "qemu-ppc64-static",
    ("PPC64", "little"): "qemu-ppc64le-static",
    ("RISCV", "little"): "qemu-riscv64-static",
    ("X86_64", "little"): "qemu-x86_64-static",
    ("I386", "little"): "qemu-i386-static",
}

PROBE_CANDIDATES = (
    "bin/busybox",
    "usr/bin/busybox",
    "bin/sh",
    "usr/sbin/dropbear",
    "usr/bin/openssl",
)


class QemuUserProbeAnalyzer:
    name = "qemu_user_probe"
    weight = 10

    def is_enabled(self, ctx: AnalysisContext) -> bool:
        return ctx.config.analyzers.qemu_emulation

    def run(self, ctx: AnalysisContext, result: AnalysisResult) -> None:
        if not ctx.extracted_dir.exists():
            return

        target_info = self._find_probe_target(ctx.extracted_dir)
        if target_info is None:
            result.emulation = {
                "attempted": False,
                "reason": "No recognizable rootfs probe binary (busybox/sh/dropbear/openssl) found",
            }
            return

        rootfs_dir, bin_path, arch, endianness, bits = target_info
        qemu_bin = self._resolve_qemu_binary(arch, endianness, bits)
        if not qemu_bin or not shutil.which(qemu_bin):
            result.emulation = {
                "attempted": False,
                "target_binary": str(bin_path.relative_to(ctx.extracted_dir)),
                "architecture": f"{arch} ({endianness}, {bits}-bit)",
                "reason": f"No matching QEMU user-mode emulator available for {arch}/{endianness}",
            }
            return

        probe_arg = "version" if bin_path.name == "openssl" else "--help"
        cmd = [
            qemu_bin,
            "-L",
            str(rootfs_dir),
            str(bin_path),
            probe_arg,
        ]

        timeout = ctx.config.analyzers.qemu_timeout_seconds
        rel_target = str(bin_path.relative_to(ctx.extracted_dir))
        rel_rootfs = str(rootfs_dir.relative_to(ctx.extracted_dir))

        try:
            cmd_res = run_command(cmd, timeout=timeout, max_output_bytes=65536)
            combined_out = (cmd_res.stdout or cmd_res.stderr).strip()
            first_lines = "\n".join(combined_out.splitlines()[:12])

            # BusyBox / Dropbear often exit 0 or 1 on --help when execution succeeds
            succeeded = cmd_res.returncode in {0, 1} and bool(first_lines)
            result.emulation = {
                "attempted": True,
                "succeeded": succeeded,
                "emulator": qemu_bin,
                "rootfs": rel_rootfs,
                "target_binary": rel_target,
                "architecture": f"{arch} ({endianness}, {bits}-bit)",
                "returncode": cmd_res.returncode,
                "output_excerpt": first_lines,
            }

            if succeeded:
                result.findings.append(
                    Finding(
                        id="EMU-001",
                        title=f"QEMU User-Mode Execution Verified ({qemu_bin})",
                        category=FindingCategory.EMULATION,
                        severity=Severity.INFO,
                        description=(
                            f"Successfully executed '{rel_target}' under {qemu_bin} "
                            f"with target rootfs '{rel_rootfs}'."
                        ),
                        file_path=rel_target,
                        evidence=first_lines[:300],
                    )
                )
        except Exception as exc:
            ctx.logger.debug("Best-effort QEMU probe failed for %s: %s", rel_target, exc)
            result.emulation = {
                "attempted": True,
                "succeeded": False,
                "emulator": qemu_bin,
                "target_binary": rel_target,
                "error": str(exc),
            }

    def _find_probe_target(
            self, extracted_dir: Path
    ) -> tuple[Path, Path, str, str, int] | None:
        lief.logging.set_level(lief.logging.LEVEL.ERROR)

        for candidate_rel in PROBE_CANDIDATES:
            for match in sorted(extracted_dir.rglob(candidate_rel)):
                if not match.is_file() or match.is_symlink():
                    continue
                parsed = lief.ELF.parse(str(match))
                if parsed is None:
                    continue

                # Infer rootfs directory by stripping the candidate suffix
                depth = len(Path(candidate_rel).parts)
                rootfs_dir = match.parents[depth - 1]
                header = parsed.header
                arch = header.machine_type.name
                bits = 64 if header.identity_class == lief.ELF.Header.CLASS.ELF64 else 32
                is_lsb = header.identity_data == 1 or "LSB" in str(header.identity_data)
                endianness = "little" if is_lsb else "big"
                return rootfs_dir, match, arch, endianness, bits

        return None

    def _resolve_qemu_binary(self, arch: str, endianness: str, bits: int) -> str | None:
        if arch == "RISCV" and bits == 32:
            return "qemu-riscv32-static"
        if arch == "MIPS" and bits == 64:
            return "qemu-mips64-static" if endianness == "big" else "qemu-mips64el-static"
        return QEMU_ARCH_MAP.get((arch, endianness))
