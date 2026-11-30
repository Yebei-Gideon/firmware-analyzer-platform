# src/firmware_analyzer/adapters/analyzers/qemu_probe.py
from __future__ import annotations

import shutil
from pathlib import Path

from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.common.subprocess_runner import run_command
from firmware_analyzer.domain.models import (
    AnalysisResult,
    ElfBinaryInfo,
    Finding,
    FindingCategory,
    Severity,
)

# Map (architecture, endianness) from ElfHardeningAnalyzer to qemu-*-static binary names
QEMU_ARCH_MAP: dict[tuple[str, str], str] = {
    ("ARM (32-bit)", "little"): "qemu-arm-static",
    ("ARM (32-bit)", "big"): "qemu-armeb-static",
    ("AArch64 (ARM64)", "little"): "qemu-aarch64-static",
    ("AArch64 (ARM64)", "big"): "qemu-aarch64_be-static",
    ("MIPS (32-bit)", "little"): "qemu-mipsel-static",
    ("MIPS (32-bit)", "big"): "qemu-mips-static",
    ("MIPS (64-bit)", "little"): "qemu-mips64el-static",
    ("MIPS (64-bit)", "big"): "qemu-mips64-static",
    ("x86", "little"): "qemu-i386-static",
    ("x86-64", "little"): "qemu-x86_64-static",
    ("PowerPC (32-bit)", "big"): "qemu-ppc-static",
    ("PowerPC (64-bit)", "big"): "qemu-ppc64-static",
    ("PowerPC (64-bit)", "little"): "qemu-ppc64le-static",
    ("RISC-V", "little"): "qemu-riscv64-static",
}

# Candidate probe binaries ordered by safety and reliability
PROBE_TARGETS: list[tuple[str, list[str]]] = [
    ("busybox", ["--help"]),
    ("sh", ["--help"]),
    ("dropbear", ["-h"]),
    ("openssl", ["version"]),
]


class QemuUserProbeAnalyzer:
    name = "qemu_emulation"
    weight = 10

    def is_enabled(self, ctx: AnalysisContext) -> bool:
        return ctx.config.analyzers.qemu_emulation

    def run(self, ctx: AnalysisContext, result: AnalysisResult) -> None:
        if not ctx.extracted_dir.exists() or not result.elf_binaries:
            result.emulation = {
                "attempted": False,
                "reason": "No ELF binaries available for QEMU user-mode emulation",
            }
            return

        selected = self._select_probe_target(ctx, result.elf_binaries)
        if selected is None:
            result.emulation = {
                "attempted": False,
                "reason": "No recognizable rootfs probe binary (busybox/sh/dropbear/openssl) found",
            }
            return

        elf_info, target_path, rootfs_dir, probe_args = selected
        qemu_bin_name = self._resolve_qemu_binary(elf_info)
        if not qemu_bin_name:
            result.emulation = {
                "attempted": False,
                "reason": f"Unsupported ELF architecture for QEMU user-mode: {elf_info.architecture} ({elf_info.endianness})",
                "target_binary": elf_info.relative_path,
            }
            return

        qemu_host_path = shutil.which(qemu_bin_name) or shutil.which(
            qemu_bin_name.removesuffix("-static")
        )
        if not qemu_host_path:
            result.emulation = {
                "attempted": False,
                "reason": f"QEMU emulator '{qemu_bin_name}' not installed on worker",
                "target_binary": elf_info.relative_path,
            }
            return

        rel_target_in_rootfs = "/" + str(target_path.relative_to(rootfs_dir)).replace("\\", "/")
        cmd = [qemu_host_path, "-L", str(rootfs_dir), str(target_path), *probe_args]

        proc = run_command(cmd, timeout=ctx.config.analyzers.qemu_timeout_seconds)
        combined_output = f"{proc.stdout}\n{proc.stderr}".strip()
        output_excerpt = combined_output[:600]

        is_busybox_usage = (
                target_path.name == "busybox"
                and (
                        "BusyBox v" in combined_output
                        or "Currently defined functions:" in combined_output
                        or "Usage: busybox" in combined_output
                )
        )
        succeeded = proc.returncode == 0 or is_busybox_usage

        result.emulation = {
            "attempted": True,
            "succeeded": succeeded,
            "emulator": Path(qemu_host_path).name,
            "rootfs": str(rootfs_dir.relative_to(ctx.extracted_dir)),
            "target_binary": elf_info.relative_path,
            "rootfs_exec_path": rel_target_in_rootfs,
            "args": probe_args,
            "architecture": f"{elf_info.architecture} ({elf_info.endianness}, {elf_info.bits}-bit)",
            "returncode": proc.returncode,
            "output_excerpt": output_excerpt,
        }

        if succeeded:
            result.findings.append(
                Finding(
                    id="QEMU-PROBE-0001",
                    title="QEMU User-Mode Firmware Execution Verified",
                    category=FindingCategory.EMULATION,
                    severity=Severity.INFO,
                    description=(
                        f"Successfully executed '{elf_info.relative_path}' under "
                        f"{Path(qemu_host_path).name} against extracted rootfs."
                    ),
                    file_path=elf_info.relative_path,
                    evidence=output_excerpt[:300] or None,
                )
            )

    def _select_probe_target(
            self, ctx: AnalysisContext, elf_binaries: list[ElfBinaryInfo]
    ) -> tuple[ElfBinaryInfo, Path, Path, list[str]] | None:
        elf_by_rel = {e.relative_path: e for e in elf_binaries}

        for target_name, args in PROBE_TARGETS:
            for elf in elf_binaries:
                rel = elf.relative_path.replace("\\", "/")
                if Path(rel).name != target_name:
                    continue
                full_path = ctx.extracted_dir / elf.relative_path
                if not full_path.is_file() or full_path.is_symlink():
                    continue
                rootfs_dir = self._infer_rootfs_dir(ctx.extracted_dir, full_path)
                return elf_by_rel[elf.relative_path], full_path, rootfs_dir, args

        return None

    def _infer_rootfs_dir(self, extracted_root: Path, binary_path: Path) -> Path:
        """Walk ancestors of binary_path up to extracted_root to locate the rootfs directory."""
        standard_dirs = {"bin", "sbin", "usr", "etc", "lib"}
        for parent in binary_path.parents:
            if parent == extracted_root or extracted_root in parent.parents:
                if any((parent / d).is_dir() for d in standard_dirs):
                    return parent
            if parent == extracted_root:
                break
        return extracted_root

    def _resolve_qemu_binary(self, elf: ElfBinaryInfo) -> str | None:
        arch = elf.architecture
        endian = elf.endianness.lower()

        if "AArch64" in arch or "ARM64" in arch:
            key = ("AArch64 (ARM64)", endian)
        elif "ARM" in arch:
            key = ("ARM (32-bit)", endian)
        elif "MIPS" in arch and elf.bits == 64:
            key = ("MIPS (64-bit)", endian)
        elif "MIPS" in arch:
            key = ("MIPS (32-bit)", endian)
        elif "x86-64" in arch or "x86_64" in arch:
            key = ("x86-64", endian)
        elif "x86" in arch or "80386" in arch:
            key = ("x86", endian)
        elif "PowerPC" in arch and elf.bits == 64:
            key = ("PowerPC (64-bit)", endian)
        elif "PowerPC" in arch:
            key = ("PowerPC (32-bit)", endian)
        elif "RISC-V" in arch:
            key = ("RISC-V", endian)
        else:
            return None

        return QEMU_ARCH_MAP.get(key)


QemuProbeAnalyzer = QemuUserProbeAnalyzer
