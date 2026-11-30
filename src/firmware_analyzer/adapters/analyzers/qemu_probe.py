# src/firmware_analyzer/adapters/analyzers/qemu_probe.py
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.common.errors import SubprocessTimeoutError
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
    ("RISC-V (32-bit)", "little"): "qemu-riscv32-static",
    ("RISC-V (64-bit)", "little"): "qemu-riscv64-static",
}

# Candidate Linux user-mode probe binaries ordered by safety and reliability
PROBE_TARGETS: list[tuple[str, list[str]]] = [
    ("busybox", ["--help"]),
    ("sh", ["--help"]),
    ("dropbear", ["-h"]),
    ("openssl", ["version"]),
]

# Espressif chip -> (qemu-system binary, -machine target)
ESP_QEMU_MACHINES: dict[str, tuple[str, str]] = {
    "ESP32": ("qemu-system-xtensa", "esp32"),
    "ESP32-S3": ("qemu-system-xtensa", "esp32s3"),
    "ESP32-C3": ("qemu-system-riscv32", "esp32c3"),
}


class QemuUserProbeAnalyzer:
    name = "qemu_emulation"
    weight = 10

    def is_enabled(self, ctx: AnalysisContext) -> bool:
        return ctx.config.analyzers.qemu_emulation

    def run(self, ctx: AnalysisContext, result: AnalysisResult) -> None:
        # 1. Handle Espressif bare-metal firmware via full-system QEMU
        esp_meta = result.emulation.get("esp_firmware")
        if isinstance(esp_meta, dict) and esp_meta.get("detected"):
            self._run_esp_system_probe(ctx, result, esp_meta)
            return

        # 2. Standard Linux rootfs user-mode QEMU probe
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

        try:
            proc = run_command(cmd, timeout=ctx.config.analyzers.qemu_timeout_seconds)
            returncode = proc.returncode
            combined_output = f"{proc.stdout}\n{proc.stderr}".strip()
        except SubprocessTimeoutError:
            returncode = -1
            combined_output = "Execution timed out"

        output_excerpt = combined_output[:600]

        is_busybox_usage = (
            target_path.name == "busybox"
            and (
                "BusyBox v" in combined_output
                or "Currently defined functions:" in combined_output
                or "Usage: busybox" in combined_output
            )
        )
        succeeded = returncode == 0 or is_busybox_usage

        result.emulation = {
            "attempted": True,
            "succeeded": succeeded,
            "mode": "linux-user",
            "emulator": Path(qemu_host_path).name,
            "rootfs": str(rootfs_dir.relative_to(ctx.extracted_dir)),
            "target_binary": elf_info.relative_path,
            "rootfs_exec_path": rel_target_in_rootfs,
            "args": probe_args,
            "architecture": f"{elf_info.architecture} ({elf_info.endianness}, {elf_info.bits}-bit)",
            "returncode": returncode,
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

    def _run_esp_system_probe(
        self,
        ctx: AnalysisContext,
        result: AnalysisResult,
        esp_meta: dict[str, Any],
    ) -> None:
        images = esp_meta.get("images") or []
        if not images:
            return

        primary = images[-1]
        chip = str(primary.get("chip", "ESP32"))
        source_rel = str(primary.get("source_file", ""))
        source_path = ctx.extracted_dir / source_rel

        machine_spec = ESP_QEMU_MACHINES.get(chip)
        if not machine_spec:
            result.emulation = {
                "attempted": False,
                "mode": "esp-system",
                "chip": chip,
                "esp_firmware": esp_meta,
                "reason": f"No QEMU full-system machine profile available for {chip}",
            }
            return

        qemu_bin_name, machine_name = machine_spec
        qemu_path = shutil.which(qemu_bin_name)
        if not qemu_path:
            result.emulation = {
                "attempted": False,
                "mode": "esp-system",
                "chip": chip,
                "machine": machine_name,
                "esp_firmware": esp_meta,
                "reason": (
                    f"Full-system emulator '{qemu_bin_name}' (-machine {machine_name}) "
                    "is not installed in the worker container."
                ),
            }
            return

        if not source_path.is_file():
            result.emulation = {
                "attempted": False,
                "mode": "esp-system",
                "chip": chip,
                "esp_firmware": esp_meta,
                "reason": f"Source firmware image '{source_rel}' not found on disk",
            }
            return

        flash_size_bytes = int(primary.get("flash_size_bytes") or 4 * 1024 * 1024)
        valid_flash_sizes = (2 * 1024 * 1024, 4 * 1024 * 1024, 8 * 1024 * 1024, 16 * 1024 * 1024)
        target_flash_size = next(
            (s for s in valid_flash_sizes if s >= flash_size_bytes),
            16 * 1024 * 1024,
        )

        raw = source_path.read_bytes()
        offset_str = str(primary.get("offset", "0x0"))
        image_offset = int(offset_str, 16) if offset_str.startswith("0x") else 0

        flash_buf = bytearray(b"\xFF" * target_flash_size)
        # Standalone app binary starts at 0x0 in file; place at 0x10000 for ESP32-S3 bootloader,
        # or at 0x0 if it is already a merged flash dump.
        write_pos = 0x10000 if (image_offset == 0 and len(images) == 1) else 0x0
        end_pos = min(target_flash_size, write_pos + len(raw))
        flash_buf[write_pos:end_pos] = raw[: end_pos - write_pos]

        work_dir = ctx.extracted_dir / "_esp_segments"
        work_dir.mkdir(parents=True, exist_ok=True)
        flash_img = work_dir / "_qemu_esp_flash.bin"

        try:
            flash_img.write_bytes(flash_buf)
            timeout_sec = min(ctx.config.analyzers.qemu_timeout_seconds, 8)
            cmd = [
                qemu_path,
                "-nographic",
                "-machine",
                machine_name,
                "-drive",
                f"file={flash_img},if=mtd,format=raw",
                "-serial",
                "mon:stdio",
            ]
            # Full-system QEMU runs continuously until the timeout window expires;
            # capture partial stdout/stderr directly from TimeoutExpired.
            timed_out = False
            try:
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    errors="replace",
                    timeout=timeout_sec,
                    check=False,
                )
                raw_out = f"{proc.stdout or ''}\n{proc.stderr or ''}".strip()
            except subprocess.TimeoutExpired as exc:
                timed_out = True
                out_s = (
                    exc.stdout.decode("utf-8", errors="replace")
                    if isinstance(exc.stdout, bytes)
                    else (exc.stdout or "")
                )
                err_s = (
                    exc.stderr.decode("utf-8", errors="replace")
                    if isinstance(exc.stderr, bytes)
                    else (exc.stderr or "")
                )
                raw_out = f"{out_s}\n{err_s}".strip()

            booted = bool(raw_out) and (
                "ESP-ROM:" in raw_out
                or "rst:0x" in raw_out
                or "boot:" in raw_out
                or "app_main" in raw_out
            )

            result.emulation = {
                "attempted": True,
                "succeeded": booted or bool(raw_out),
                "mode": "esp-system",
                "emulator": Path(qemu_path).name,
                "machine": machine_name,
                "chip": chip,
                "target_binary": source_rel,
                "flash_image_size": target_flash_size,
                "probe_window_seconds": timeout_sec,
                "timed_out_as_expected": timed_out,
                "uart_output_excerpt": raw_out[:4096]
                or "(No UART output emitted during boot window — likely an app-only binary without 2nd-stage bootloader)",
                "esp_firmware": esp_meta,
            }

            if raw_out:
                uart_file = work_dir / f"qemu_{machine_name}_uart.log"
                uart_file.write_text(raw_out, encoding="utf-8", errors="replace")
                result.findings.append(
                    Finding(
                        id="QEMU-ESP-0001",
                        title=f"QEMU Full-System {chip} Boot Probe Captured UART Output",
                        category=FindingCategory.EMULATION,
                        severity=Severity.INFO,
                        description=(
                            f"Booted '{source_rel}' in {Path(qemu_path).name} (-machine {machine_name}) "
                            "and captured serial UART output."
                        ),
                        file_path=source_rel,
                        evidence=raw_out[:300],
                    )
                )
        finally:
            flash_img.unlink(missing_ok=True)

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
        elif "RISC-V" in arch and elf.bits == 32:
            key = ("RISC-V (32-bit)", endian)
        elif "RISC-V" in arch:
            key = ("RISC-V (64-bit)", endian)
        else:
            return None

        return QEMU_ARCH_MAP.get(key)


QemuProbeAnalyzer = QemuUserProbeAnalyzer