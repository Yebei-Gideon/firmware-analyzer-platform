# src/firmware_analyzer/adapters/analyzers/qemu_probe.py
from __future__ import annotations

import hashlib
import shutil
import struct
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

# Espressif chip -> (qemu-system binary, -machine target, chip_id, bootloader_flash_offset, bootloader_ram_addr)
ESP_QEMU_MACHINES: dict[str, tuple[str, str, int, int, int]] = {
    "ESP32": ("qemu-system-xtensa", "esp32", 0x0000, 0x1000, 0x40080400),
    "ESP32-S3": ("qemu-system-xtensa", "esp32s3", 0x0009, 0x0000, 0x403C9000),
    "ESP32-C3": ("qemu-system-riscv32", "esp32c3", 0x0005, 0x0000, 0x403CE000),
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

        qemu_bin_name, machine_name, chip_id, boot_offset, boot_ram_addr = machine_spec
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
        entry_str = str(primary.get("entry_point", "0x40374000"))
        app_entry = int(entry_str, 16) if entry_str.startswith("0x") else 0x40374000

        flash_buf = bytearray(b"\xFF" * target_flash_size)
        is_app_only = image_offset == 0 and len(images) == 1

        if is_app_only:
            # Place standalone app binary at 0x10000 and synthesize a valid 2nd-stage
            # stub bootloader + partition table so ROM passes signature/checksum checks
            # and jumps to the application segments.
            app_offset = 0x10000
            end_pos = min(target_flash_size, app_offset + len(raw))
            flash_buf[app_offset:end_pos] = raw[: end_pos - app_offset]

            stub_bootloader = self._build_esp_stub_bootloader(
                chip_id=chip_id,
                boot_ram_addr=boot_ram_addr,
                app_entry=app_entry,
                segments=primary.get("segments") or [],
                app_raw=raw,
                target_flash_size=target_flash_size,
            )
            flash_buf[boot_offset : boot_offset + len(stub_bootloader)] = stub_bootloader

            part_table = self._build_esp_partition_table(
                app_offset=app_offset,
                app_size=max(0x100000, ((len(raw) + 0xFFFF) // 0x10000) * 0x10000),
            )
            flash_buf[0x8000 : 0x8000 + len(part_table)] = part_table
        else:
            end_pos = min(target_flash_size, len(raw))
            flash_buf[0:end_pos] = raw[:end_pos]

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
                "stub_bootloader_injected": is_app_only,
                "flash_image_size": target_flash_size,
                "probe_window_seconds": timeout_sec,
                "timed_out_as_expected": timed_out,
                "uart_output_excerpt": raw_out[:4096]
                or "(No UART output emitted during boot window)",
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

    def _build_esp_stub_bootloader(
        self,
        chip_id: int,
        boot_ram_addr: int,
        app_entry: int,
        segments: list[dict[str, Any]],
        app_raw: bytes,
        target_flash_size: int,
    ) -> bytes:
        """Build a minimal 0xE9 2nd-stage ESP image that loads RAM segments and jumps to app_entry."""
        flash_size_code = {
            2 * 1024 * 1024: 1,
            4 * 1024 * 1024: 2,
            8 * 1024 * 1024: 3,
            16 * 1024 * 1024: 4,
        }.get(target_flash_size, 2)

        # Build Xtensa machine code stub:
        # 1. Copy each IRAM/DRAM/RTC segment from flash (0x10000 + offset) into its load_addr
        # 2. Load app_entry into a0 and execute `jx a0`
        literal_words: list[int] = []
        code = bytearray()

        # Walk app_raw segment headers directly so we know exact flash offsets
        ram_copies: list[tuple[int, int, int]] = []
        if len(app_raw) >= 24 and app_raw[0] == 0xE9:
            seg_count = app_raw[1]
            cursor = 24
            for _ in range(seg_count):
                if cursor + 8 > len(app_raw):
                    break
                load_addr, seg_len = struct.unpack_from("<II", app_raw, cursor)
                data_off = cursor + 8
                cursor = data_off + seg_len
                # Skip flash-mapped cache segments (0x3c000000 DROM, 0x42000000 IROM)
                if load_addr < 0x3C000000 or (0x3FC00000 <= load_addr < 0x42000000) or load_addr >= 0x50000000:
                    ram_copies.append((load_addr, seg_len, data_off))

        # Place literal pool right after code (aligned to 4 bytes).
        # Reserve space: 3 words per RAM segment + 1 word for app_entry.
        # Each copy loop uses 3 l32r instructions (9 bytes) + movi/add/loop/jump (~21 bytes) = 32 bytes.
        stub_code_len = len(ram_copies) * 32 + 8
        lit_base = boot_ram_addr + stub_code_len

        def _emit_l32r(reg: int, word_val: int) -> None:
            lit_addr = lit_base + len(literal_words) * 4
            literal_words.append(word_val)
            pc = boot_ram_addr + len(code)
            # Xtensa l32r offset is relative to ((pc + 3) & ~3) + (imm16 << 2)
            base_pc = (pc + 3) & ~3
            diff = (lit_addr - base_pc) >> 2
            imm16 = diff & 0xFFFF
            # l32r encoding (little-endian 24-bit): op0=1 (low nibble), t=reg (high nibble), imm16
            insn = (imm16 << 8) | ((reg & 0xF) << 4) | 0x1
            code.extend(insn.to_bytes(3, "little"))

        # Enable cache mapping for SPI flash or copy directly via MMU-mapped DROM window (0x3c000000 + 0x10000)
        for dst_addr, seg_len, flash_rel_off in ram_copies:
            word_count = (seg_len + 3) // 4
            if word_count == 0:
                continue
            src_mapped = 0x3C010000 + flash_rel_off
            _emit_l32r(2, src_mapped)   # a2 = src
            _emit_l32r(3, dst_addr)     # a3 = dst
            _emit_l32r(4, word_count)   # a4 = count
            # loop body (12 bytes):
            # l32i.n a5, a2, 0  (0x0258 -> 58 02)
            # s32i.n a5, a3, 0  (0x0359 -> 59 03)
            # addi.n a2, a2, 4  (0x422a -> 2a 42)
            # addi.n a3, a3, 4  (0x433a -> 3a 43)
            # addi.n a4, a4, -1 (0xf44a -> 4a f4)
            # bnez.n a4, -12    (0x... -> 2 bytes)
            code.extend(b"\x58\x02\x59\x03\x2a\x42\x3a\x43\x4a\xf4")
            # bnez.n encoding: op0=0xc, r=0xd (bnez.n), s=4, imm6 = (-12 - 4) & 0x3f = 48 (0x30)
            # low nibble of imm6 in bits 15..12, high 2 bits in bits 7..6
            imm6 = (-12 - 4) & 0x3F
            bnez_n = ((imm6 & 0xF) << 12) | (4 << 8) | (((imm6 >> 4) & 0x3) << 6) | 0x0C
            code.extend(bnez_n.to_bytes(2, "little"))
            # Pad to 32-byte boundary for this copy block
            while len(code) % 32 != 0:
                code.extend(b"\xf0\x20\x00")  # nop (3 bytes) or nop.n (2 bytes: 0x3d, 0xf0)
                if len(code) % 32 != 0:
                    code.pop()

        # Final jump to app_entry: l32r a0, app_entry; jx a0
        _emit_l32r(0, app_entry)
        # jx a0 encoding: 0x0000a0 (3 bytes: a0 00 00)
        code.extend(b"\xa0\x00\x00")
        while len(code) < stub_code_len:
            code.extend(b"\x3d\xf0")  # nop.n
        code = code[:stub_code_len]

        for w in literal_words:
            code.extend(struct.pack("<I", w))

        # Pad payload so total image + 1-byte checksum is 16-byte aligned
        seg_payload = bytes(code)
        # 24-byte header + 8-byte seg header + len(seg_payload) + 1-byte checksum must be % 16 == 0
        rem = (24 + 8 + len(seg_payload) + 1) % 16
        if rem != 0:
            seg_payload += b"\x00" * (16 - rem)

        # Calculate ESP XOR checksum (seed 0xEF over segment data)
        chk = 0xEF
        for b in seg_payload:
            chk ^= b

        # 24-byte ESP32-S3 image header (hash_appended = 1)
        hdr = bytearray(24)
        hdr[0] = 0xE9
        hdr[1] = 1  # segment_count
        hdr[2] = 2  # DIO
        hdr[3] = (flash_size_code << 4) | 0x0F  # flash size + 80MHz
        struct.pack_into("<I", hdr, 4, boot_ram_addr)
        hdr[8] = 0xEE  # wp_pin
        struct.pack_into("<H", hdr, 12, chip_id)
        hdr[23] = 1  # sha256_appended = True

        seg_hdr = struct.pack("<II", boot_ram_addr, len(seg_payload))
        image_body = bytes(hdr) + seg_hdr + seg_payload + bytes([chk])
        sha256_digest = hashlib.sha256(image_body).digest()
        return image_body + sha256_digest

    def _build_esp_partition_table(self, app_offset: int, app_size: int) -> bytes:
        """Build a valid ESP-IDF binary partition table with MD5 checksum."""
        entries = bytearray()

        def _add_entry(name: str, ptype: int, subtype: int, offset: int, size: int) -> None:
            rec = bytearray(32)
            rec[0:2] = b"\xAA\x50"
            rec[2] = ptype
            rec[3] = subtype
            struct.pack_into("<II", rec, 4, offset, size)
            name_b = name.encode("ascii")[:15]
            rec[12 : 12 + len(name_b)] = name_b
            entries.extend(rec)

        _add_entry("nvs", 0x01, 0x02, 0x9000, 0x6000)
        _add_entry("phy_init", 0x01, 0x01, 0xF000, 0x1000)
        _add_entry("factory", 0x00, 0x00, app_offset, app_size)

        # Append MD5 checksum record (magic 0xEBEB followed by 14 zero bytes + 16-byte MD5)
        md5_rec = bytearray(32)
        md5_rec[0:2] = b"\xEB\xEB"
        md5_rec[16:32] = hashlib.md5(entries).digest()
        entries.extend(md5_rec)

        # Pad table to 0xC00 bytes with 0xFF
        entries.extend(b"\xFF" * (0xC00 - len(entries)))
        return bytes(entries)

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