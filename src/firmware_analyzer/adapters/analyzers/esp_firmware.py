# src/firmware_analyzer/adapters/analyzers/esp_firmware.py
from __future__ import annotations

import hashlib
import json
import mimetypes
import re
import shutil
import struct
import sys
from pathlib import Path
from typing import Any

from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.common.subprocess_runner import run_command
from firmware_analyzer.domain.models import (
    AnalysisResult,
    Component,
    ElfBinaryInfo,
    ElfMitigations,
    ExtractedFileRecord,
    Finding,
    FindingCategory,
    Severity,
)

ESP_IMAGE_MAGIC = 0xE9
ESP_PARTITION_MAGIC = b"\xAA\x50"
ESP_APP_DESC_MAGIC = 0xABCD5432

ESP_CHIP_IDS: dict[int, tuple[str, str]] = {
    0x0000: ("ESP32", "esp32"),
    0x0002: ("ESP32-S2", "esp32s2"),
    0x0005: ("ESP32-C3", "esp32c3"),
    0x0009: ("ESP32-S3", "esp32s3"),
    0x000C: ("ESP32-C2", "esp32c2"),
    0x000D: ("ESP32-C6", "esp32c6"),
    0x0010: ("ESP32-H2", "esp32h2"),
    0x0012: ("ESP32-P4", "esp32p4"),
}

RISCV_CHIPS = {"ESP32-C2", "ESP32-C3", "ESP32-C6", "ESP32-H2", "ESP32-P4"}

SPI_FLASH_MODES: dict[int, str] = {
    0: "QIO",
    1: "QOUT",
    2: "DIO",
    3: "DOUT",
    4: "FAST_READ",
    5: "SLOW_READ",
}

SPI_FLASH_SIZES: dict[int, tuple[str, int]] = {
    0: ("1MB", 1 * 1024 * 1024),
    1: ("2MB", 2 * 1024 * 1024),
    2: ("4MB", 4 * 1024 * 1024),
    3: ("8MB", 8 * 1024 * 1024),
    4: ("16MB", 16 * 1024 * 1024),
    5: ("32MB", 32 * 1024 * 1024),
    6: ("64MB", 64 * 1024 * 1024),
    7: ("128MB", 128 * 1024 * 1024),
}

SPI_FLASH_FREQS: dict[int, str] = {
    0: "40MHz",
    1: "26MHz",
    2: "20MHz",
    0xF: "80MHz",
}

PARTITION_TYPES: dict[int, str] = {
    0x00: "app",
    0x01: "data",
}

PARTITION_SUBTYPES: dict[tuple[int, int], str] = {
    (0x00, 0x00): "factory",
    (0x00, 0x10): "ota_0",
    (0x00, 0x11): "ota_1",
    (0x00, 0x20): "test",
    (0x01, 0x00): "ota_data",
    (0x01, 0x01): "phy",
    (0x01, 0x02): "nvs",
    (0x01, 0x03): "coredump",
    (0x01, 0x04): "nvs_keys",
    (0x01, 0x05): "efuse",
    (0x01, 0x81): "fat",
    (0x01, 0x82): "spiffs",
    (0x01, 0x83): "littlefs",
}

CANDIDATE_IMAGE_OFFSETS = (0x0, 0x1000, 0x10000, 0x20000)

LIBRARY_PATTERNS: list[dict[str, Any]] = [
    {
        "name": "esp-idf",
        "ecosystem": "espressif",
        "purl_template": "pkg:github/espressif/esp-idf@{version}",
        "patterns": [
            re.compile(rb"ESP-IDF\s+v?(\d+\.\d+(?:\.\d+)?(?:-[a-zA-Z0-9._-]+)?)"),
            re.compile(rb"\bv(4\.\d+\.\d+|5\.\d+\.\d+)(?:-[a-zA-Z0-9._-]+)?\b"),
        ],
    },
    {
        "name": "mbedtls",
        "ecosystem": "generic",
        "purl_template": "pkg:github/Mbed-TLS/mbedtls@{version}",
        "patterns": [
            re.compile(rb"mbed\s*TLS\s+(\d+\.\d+\.\d+)", re.IGNORECASE),
            re.compile(rb"mbedtls[-/](\d+\.\d+\.\d+)", re.IGNORECASE),
        ],
    },
    {
        "name": "lwip",
        "ecosystem": "generic",
        "purl_template": "pkg:github/lwip-tcpip/lwip@{version}",
        "patterns": [
            re.compile(rb"lwIP\s+(\d+\.\d+\.\d+)", re.IGNORECASE),
            re.compile(rb"lwip[-/](\d+\.\d+\.\d+)", re.IGNORECASE),
        ],
    },
    {
        "name": "freertos",
        "ecosystem": "generic",
        "purl_template": "pkg:github/FreeRTOS/FreeRTOS-Kernel@{version}",
        "patterns": [
            re.compile(rb"FreeRTOS\s+V?(\d+\.\d+\.\d+)", re.IGNORECASE),
        ],
    },
    {
        "name": "arduino-esp32",
        "ecosystem": "arduino",
        "purl_template": "pkg:github/espressif/arduino-esp32@{version}",
        "patterns": [
            re.compile(rb"arduino-esp32[^\d]{0,12}(\d+\.\d+\.\d+)", re.IGNORECASE),
        ],
    },
]


class EspFirmwareAnalyzer:
    name = "esp_firmware"
    weight = 15

    def is_enabled(self, ctx: AnalysisContext) -> bool:
        return ctx.config.analyzers.esp_firmware

    def run(self, ctx: AnalysisContext, result: AnalysisResult) -> None:
        target_binaries = self._collect_candidate_binaries(ctx)
        if not target_binaries:
            return

        detected_images: list[dict[str, Any]] = []
        extracted_partitions: list[dict[str, Any]] = []
        tools_used: set[str] = set()
        primary_bin_path: Path | None = None

        for bin_path in target_binaries:
            data = bin_path.read_bytes()
            rel_bin = str(bin_path.relative_to(ctx.extracted_dir))

            headers = self._parse_esp_headers(ctx, result, bin_path, data, rel_bin, tools_used)
            if not headers:
                continue

            primary_bin_path = bin_path
            detected_images.extend(headers)

            app_desc = self._parse_esp_app_desc(data)
            if app_desc:
                headers[-1]["app_desc"] = app_desc
                self._add_app_desc_components(result, app_desc, rel_bin)

            partitions = self._parse_and_carve_partitions(ctx, result, data, rel_bin, tools_used)
            extracted_partitions.extend(partitions)

            self._discover_esp_components(result, data, rel_bin)

        if not detected_images:
            return

        primary = detected_images[-1]
        chip_name = primary["chip"]
        flash_summary = f"{primary['flash_mode']} / {primary['flash_size']} @ {primary['flash_freq']}"
        app_desc = primary.get("app_desc")
        app_info_str = (
            f" | App: {app_desc['project_name']} {app_desc['version']} (IDF {app_desc['idf_version']})"
            if app_desc
            else ""
        )

        result.findings.append(
            Finding(
                id="ESP-HDR-0001",
                title=f"Espressif {chip_name} Firmware Image Detected",
                category=FindingCategory.GENERAL,
                severity=Severity.INFO,
                description=(
                    f"Parsed Espressif 0xE9 firmware image ({chip_name}, {flash_summary}, "
                    f"entry {primary['entry_point']}, {primary['segment_count']} segments){app_info_str}."
                ),
                file_path=primary["source_file"],
                evidence=(
                    f"Offset: {primary['offset']} | Chip: {chip_name} | "
                    f"Flash: {flash_summary} | Segments: {len(primary['segments'])} | "
                    f"Partitions: {len(extracted_partitions)} | Tools: {', '.join(sorted(tools_used)) or 'builtin'}"
                ),
            )
        )

        for part in extracted_partitions:
            if part["subtype"] == "nvs_keys" and not part.get("encrypted", False):
                result.findings.append(
                    Finding(
                        id="ESP-SEC-0001",
                        title="Unencrypted NVS Encryption Keys Partition Present",
                        category=FindingCategory.CRYPTO,
                        severity=Severity.HIGH,
                        description=(
                            f"Partition '{part['name']}' (nvs_keys at {part['offset']}) is marked unencrypted "
                            "in the partition table."
                        ),
                        file_path=part.get("extracted_path") or part["source_file"],
                        remediation="Enable Flash Encryption (CONFIG_SECURE_FLASH_ENC_ENABLED) in production builds.",
                    )
                )

        qemu_result = self._run_esp_system_qemu(ctx, primary, primary_bin_path, tools_used)
        result.emulation.update(qemu_result)
        result.emulation["esp_firmware"] = {
            "detected": True,
            "tools_used": sorted(tools_used),
            "images": detected_images,
            "partitions": extracted_partitions,
        }

    def _collect_candidate_binaries(self, ctx: AnalysisContext) -> list[Path]:
        if not ctx.extracted_dir.exists():
            return []
        candidates: list[Path] = []
        for path in sorted(ctx.extracted_dir.rglob("*")):
            if not path.is_file() or path.is_symlink():
                continue
            if path.parent.name in {"_esp_segments", "_esp_partitions"}:
                continue
            if path.suffix.lower() in {".bin", ".img"} or path.parent.name == "_unextracted":
                if path.stat().st_size >= 32:
                    candidates.append(path)
        return candidates[:8]

    def _parse_esp_headers(
        self,
        ctx: AnalysisContext,
        result: AnalysisResult,
        bin_path: Path,
        data: bytes,
        rel_path: str,
        tools_used: set[str],
    ) -> list[dict[str, Any]]:
        found: list[dict[str, Any]] = []
        for offset in CANDIDATE_IMAGE_OFFSETS:
            if offset + 24 > len(data):
                continue
            if data[offset] != ESP_IMAGE_MAGIC:
                continue

            segment_count = data[offset + 1]
            flash_mode_id = data[offset + 2]
            flash_size_freq = data[offset + 3]
            entry_point = struct.unpack_from("<I", data, offset + 4)[0]
            wp_pin = data[offset + 8]
            chip_id = struct.unpack_from("<H", data, offset + 12)[0]
            min_chip_rev = struct.unpack_from("<H", data, offset + 14)[0]
            hash_appended = data[offset + 23]

            if not (1 <= segment_count <= 16):
                continue

            flash_size_id = (flash_size_freq >> 4) & 0x0F
            flash_freq_id = flash_size_freq & 0x0F
            flash_size_label, flash_size_bytes = SPI_FLASH_SIZES.get(
                flash_size_id, (f"0x{flash_size_id:x}", 4 * 1024 * 1024)
            )

            is_esp8266 = (entry_point & 0xFFFF0000) == 0x40100000 and chip_id not in ESP_CHIP_IDS
            if is_esp8266:
                chip_name, esptool_chip = "ESP8266", "esp8266"
            else:
                chip_name, esptool_chip = ESP_CHIP_IDS.get(
                    chip_id, (f"ESP32-Family (0x{chip_id:04x})", "auto")
                )

            header_len = 8 if is_esp8266 else 24
            segments, raw_segments = self._extract_segments(
                ctx, result, data, offset + header_len, segment_count, offset, chip_name
            )

            self._run_esptool_image_info(
                ctx, result, bin_path, data, offset, esptool_chip, tools_used
            )

            elf_created = self._run_esp32_image_parser(
                ctx, result, data, offset, chip_name, entry_point, tools_used
            )
            if not elf_created and raw_segments:
                self._synthesize_elf(ctx, result, chip_name, entry_point, raw_segments, offset)

            found.append(
                {
                    "source_file": rel_path,
                    "offset": f"0x{offset:x}",
                    "chip": chip_name,
                    "esptool_chip": esptool_chip,
                    "chip_id": chip_id,
                    "min_chip_rev": min_chip_rev,
                    "segment_count": segment_count,
                    "entry_point": f"0x{entry_point:08x}",
                    "flash_mode": SPI_FLASH_MODES.get(flash_mode_id, f"0x{flash_mode_id:02x}"),
                    "flash_size": flash_size_label,
                    "flash_size_bytes": flash_size_bytes,
                    "flash_freq": SPI_FLASH_FREQS.get(flash_freq_id, f"0x{flash_freq_id:x}"),
                    "wp_pin": wp_pin,
                    "sha256_appended": bool(hash_appended == 1) and not is_esp8266,
                    "segments": segments,
                }
            )
        return found

    def _run_esptool_image_info(
        self,
        ctx: AnalysisContext,
        result: AnalysisResult,
        bin_path: Path,
        data: bytes,
        offset: int,
        esptool_chip: str,
        tools_used: set[str],
    ) -> None:
        esptool_bin = shutil.which("esptool.py") or shutil.which("esptool")
        if not esptool_bin:
            return

        seg_dir = ctx.extracted_dir / "_esp_segments"
        seg_dir.mkdir(parents=True, exist_ok=True)

        target_file = bin_path
        if offset > 0:
            target_file = seg_dir / f"_slice_off{offset:x}.bin"
            target_file.write_bytes(data[offset:])

        cmd = [esptool_bin, "--chip", esptool_chip, "image_info", str(target_file)]
        proc = run_command(cmd, timeout=20)
        if offset > 0 and target_file.exists():
            target_file.unlink(missing_ok=True)

        if proc.stdout.strip():
            tools_used.add("esptool")
            report_path = seg_dir / f"esptool_image_info_off{offset:x}.txt"
            report_path.write_text(proc.stdout, encoding="utf-8", errors="replace")
            self._register_extracted_file(ctx, result, report_path)

            if "invalid" in proc.stdout.lower() and "checksum" in proc.stdout.lower():
                result.findings.append(
                    Finding(
                        id=f"ESP-CHK-{offset:04x}",
                        title="ESP Image Checksum or SHA-256 Verification Mismatch",
                        category=FindingCategory.CONFIGURATION,
                        severity=Severity.MEDIUM,
                        description="esptool image_info reported an invalid checksum or digest on this image.",
                        file_path=str(report_path.relative_to(ctx.extracted_dir)),
                    )
                )

    def _run_esp32_image_parser(
        self,
        ctx: AnalysisContext,
        result: AnalysisResult,
        data: bytes,
        offset: int,
        chip_name: str,
        entry_point: int,
        tools_used: set[str],
    ) -> bool:
        parser_bin = shutil.which("esp32_image_parser") or shutil.which("esp32_image_parser.py")
        if not parser_bin:
            return False

        seg_dir = ctx.extracted_dir / "_esp_segments"
        seg_dir.mkdir(parents=True, exist_ok=True)
        slice_path = seg_dir / f"_parser_input_off{offset:x}.bin"
        elf_out = seg_dir / f"{chip_name.lower()}_off{offset:x}_parsed.elf"

        try:
            slice_path.write_bytes(data[offset:])
            proc = run_command(
                [parser_bin, "create_elf", str(slice_path), "-o", str(elf_out)],
                timeout=25,
            )
            if proc.returncode == 0 and elf_out.exists() and elf_out.stat().st_size > 52:
                tools_used.add("esp32_image_parser")
                rel_elf = str(elf_out.relative_to(ctx.extracted_dir))
                self._register_extracted_file(ctx, result, elf_out, is_elf=True)
                is_riscv = chip_name in RISCV_CHIPS
                if not any(e.relative_path == rel_elf for e in result.elf_binaries):
                    result.elf_binaries.append(
                        ElfBinaryInfo(
                            relative_path=rel_elf,
                            architecture="RISC-V" if is_riscv else "Xtensa",
                            bits=32,
                            endianness="little",
                            elf_type="EXEC (esp32_image_parser)",
                            entry_point=f"0x{entry_point:08x}",
                            interpreter=None,
                            needed_libraries=[],
                            mitigations=ElfMitigations(),
                        )
                    )
                return True
        finally:
            slice_path.unlink(missing_ok=True)

        return False

    def _extract_segments(
        self,
        ctx: AnalysisContext,
        result: AnalysisResult,
        data: bytes,
        start_offset: int,
        count: int,
        image_offset: int,
        chip_name: str,
    ) -> tuple[list[dict[str, Any]], list[tuple[int, bytes]]]:
        segments: list[dict[str, Any]] = []
        raw_segments: list[tuple[int, bytes]] = []
        cursor = start_offset
        seg_dir = ctx.extracted_dir / "_esp_segments"

        for idx in range(count):
            if cursor + 8 > len(data):
                break
            load_addr, data_len = struct.unpack_from("<II", data, cursor)
            cursor += 8
            if data_len == 0 or data_len > len(data) - cursor:
                break

            seg_bytes = data[cursor : cursor + data_len]
            cursor += data_len

            seg_dir.mkdir(parents=True, exist_ok=True)
            seg_file = seg_dir / f"{chip_name.lower()}_off{image_offset:x}_seg{idx:02d}_0x{load_addr:08x}.bin"
            seg_file.write_bytes(seg_bytes)
            self._register_extracted_file(ctx, result, seg_file)

            segments.append(
                {
                    "index": idx,
                    "load_addr": f"0x{load_addr:08x}",
                    "size_bytes": data_len,
                    "file": str(seg_file.relative_to(ctx.extracted_dir)),
                }
            )
            raw_segments.append((load_addr, seg_bytes))

        return segments, raw_segments

    def _synthesize_elf(
        self,
        ctx: AnalysisContext,
        result: AnalysisResult,
        chip_name: str,
        entry_point: int,
        raw_segments: list[tuple[int, bytes]],
        image_offset: int,
    ) -> None:
        is_riscv = chip_name in RISCV_CHIPS
        e_machine = 243 if is_riscv else 94
        arch_label = "RISC-V" if is_riscv else "Xtensa"

        ehdr_size = 52
        phdr_size = 32
        phnum = len(raw_segments)
        data_offset = ehdr_size + phnum * phdr_size

        e_ident = b"\x7fELF\x01\x01\x01\x00" + b"\x00" * 8
        ehdr = struct.pack(
            "<16sHHIIIIIHHHHHH",
            e_ident,
            2,
            e_machine,
            1,
            entry_point,
            ehdr_size,
            0,
            0,
            ehdr_size,
            phdr_size,
            phnum,
            0,
            0,
            0,
        )

        phdrs = bytearray()
        payload = bytearray()
        current_file_off = data_offset

        for load_addr, seg_bytes in raw_segments:
            phdrs.extend(
                struct.pack(
                    "<IIIIIIII",
                    1,
                    current_file_off,
                    load_addr,
                    load_addr,
                    len(seg_bytes),
                    len(seg_bytes),
                    7,
                    4,
                )
            )
            payload.extend(seg_bytes)
            current_file_off += len(seg_bytes)

        elf_dir = ctx.extracted_dir / "_esp_segments"
        elf_dir.mkdir(parents=True, exist_ok=True)
        elf_path = elf_dir / f"{chip_name.lower()}_off{image_offset:x}_reconstructed.elf"
        elf_path.write_bytes(ehdr + bytes(phdrs) + bytes(payload))
        rel_elf = str(elf_path.relative_to(ctx.extracted_dir))

        self._register_extracted_file(ctx, result, elf_path, is_elf=True)

        if not any(e.relative_path == rel_elf for e in result.elf_binaries):
            result.elf_binaries.append(
                ElfBinaryInfo(
                    relative_path=rel_elf,
                    architecture=arch_label,
                    bits=32,
                    endianness="little",
                    elf_type="EXEC (Reconstructed ESP Image)",
                    entry_point=f"0x{entry_point:08x}",
                    interpreter=None,
                    needed_libraries=[],
                    mitigations=ElfMitigations(
                        nx=False,
                        pie=False,
                        relro="none",
                        canary=False,
                        fortify=False,
                        stripped=True,
                    ),
                )
            )

    def _parse_esp_app_desc(self, data: bytes) -> dict[str, str] | None:
        magic_bytes = struct.pack("<I", ESP_APP_DESC_MAGIC)
        idx = data.find(magic_bytes)
        if idx < 0 or idx + 256 > len(data):
            return None

        def _cstr(slice_b: bytes) -> str:
            return slice_b.split(b"\x00", 1)[0].decode("ascii", errors="ignore").strip()

        version = _cstr(data[idx + 16 : idx + 48])
        project_name = _cstr(data[idx + 48 : idx + 80])
        compile_time = _cstr(data[idx + 80 : idx + 96])
        compile_date = _cstr(data[idx + 96 : idx + 112])
        idf_ver = _cstr(data[idx + 112 : idx + 144])
        elf_sha256 = data[idx + 144 : idx + 176].hex()

        if not project_name and not idf_ver:
            return None

        return {
            "project_name": project_name or "esp-app",
            "version": version or "0.0.0",
            "idf_version": idf_ver.lstrip("v"),
            "compile_date": f"{compile_date} {compile_time}".strip(),
            "app_elf_sha256": elf_sha256,
        }

    def _add_app_desc_components(
        self,
        result: AnalysisResult,
        app_desc: dict[str, str],
        rel_bin: str,
    ) -> None:
        existing = {(c.name.lower(), c.version) for c in result.components}

        if app_desc.get("idf_version"):
            idf_ver = app_desc["idf_version"]
            if ("esp-idf", idf_ver) not in existing:
                existing.add(("esp-idf", idf_ver))
                result.components.append(
                    Component(
                        name="esp-idf",
                        version=idf_ver,
                        ecosystem="espressif",
                        purl=f"pkg:github/espressif/esp-idf@{idf_ver}",
                        source_file=rel_bin,
                        confidence=1.0,
                        vulnerabilities=[],
                    )
                )

        proj = app_desc.get("project_name")
        ver = app_desc.get("version")
        if proj and ver and (proj.lower(), ver) not in existing:
            existing.add((proj.lower(), ver))
            result.components.append(
                Component(
                    name=proj,
                    version=ver,
                    ecosystem="esp-app",
                    purl=f"pkg:generic/{proj}@{ver}",
                    source_file=rel_bin,
                    confidence=1.0,
                    vulnerabilities=[],
                )
            )

    def _parse_and_carve_partitions(
        self,
        ctx: AnalysisContext,
        result: AnalysisResult,
        data: bytes,
        rel_bin: str,
        tools_used: set[str],
    ) -> list[dict[str, Any]]:
        table_offset = -1
        for candidate in (0x8000, 0x9000):
            if candidate + 32 <= len(data) and data[candidate : candidate + 2] == ESP_PARTITION_MAGIC:
                table_offset = candidate
                break

        if table_offset < 0:
            for off in range(0x1000, min(len(data) - 32, 0x20000), 0x1000):
                if data[off : off + 2] == ESP_PARTITION_MAGIC:
                    table_offset = off
                    break

        if table_offset < 0:
            return []

        out_dir = ctx.extracted_dir / "_esp_partitions"
        out_dir.mkdir(parents=True, exist_ok=True)

        raw_part_table = out_dir / "partition_table.bin"
        raw_part_table.write_bytes(data[table_offset : min(len(data), table_offset + 0xC00)])
        self._register_extracted_file(ctx, result, raw_part_table)

        gen_part = shutil.which("gen_esp32part.py")
        if gen_part:
            proc = run_command([sys.executable, gen_part, str(raw_part_table)], timeout=15)
            if proc.returncode == 0 and proc.stdout.strip():
                tools_used.add("gen_esp32part.py")
                csv_out = out_dir / "partition_table.csv"
                csv_out.write_text(proc.stdout, encoding="utf-8")
                self._register_extracted_file(ctx, result, csv_out)

        partitions: list[dict[str, Any]] = []
        csv_lines = ["# Name, Type, SubType, Offset, Size, Flags"]

        for entry_idx in range(95):
            entry_off = table_offset + entry_idx * 32
            if entry_off + 32 > len(data):
                break
            entry = data[entry_off : entry_off + 32]
            if entry[:2] != ESP_PARTITION_MAGIC:
                break

            p_type = entry[2]
            p_subtype = entry[3]
            p_offset, p_size = struct.unpack_from("<II", entry, 4)
            raw_label = entry[12:28].split(b"\x00", 1)[0]
            label = raw_label.decode("ascii", errors="replace").strip() or f"part_{entry_idx}"
            flags = struct.unpack_from("<I", entry, 28)[0]

            type_name = PARTITION_TYPES.get(p_type, f"0x{p_type:02x}")
            subtype_name = PARTITION_SUBTYPES.get((p_type, p_subtype), f"0x{p_subtype:02x}")
            encrypted = bool(flags & 0x1)

            csv_lines.append(
                f"{label}, {type_name}, {subtype_name}, 0x{p_offset:x}, 0x{p_size:x}, {'encrypted' if encrypted else ''}"
            )

            part_info: dict[str, Any] = {
                "source_file": rel_bin,
                "name": label,
                "type": type_name,
                "subtype": subtype_name,
                "offset": f"0x{p_offset:x}",
                "size_bytes": p_size,
                "encrypted": encrypted,
            }

            if p_offset < len(data) and p_size > 0:
                end_off = min(len(data), p_offset + p_size)
                slice_bytes = data[p_offset:end_off]
                if slice_bytes and any(b != 0xFF for b in slice_bytes[:4096]):
                    safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", label)
                    carved_file = out_dir / f"{safe_name}.{subtype_name}.bin"
                    carved_file.write_bytes(slice_bytes)
                    rel_carved = str(carved_file.relative_to(ctx.extracted_dir))
                    part_info["extracted_path"] = rel_carved
                    self._register_extracted_file(ctx, result, carved_file)

                    if subtype_name in {"spiffs", "littlefs", "fat"}:
                        self._unpack_embedded_fs(
                            ctx, result, carved_file, subtype_name, safe_name, tools_used
                        )
                    elif subtype_name == "nvs":
                        self._decode_nvs_partition(
                            ctx, result, carved_file, slice_bytes, safe_name, tools_used
                        )

            partitions.append(part_info)

        if not (out_dir / "partition_table.csv").exists() and len(csv_lines) > 1:
            csv_out = out_dir / "partition_table.csv"
            csv_out.write_text("\n".join(csv_lines) + "\n", encoding="utf-8")
            self._register_extracted_file(ctx, result, csv_out)

        return partitions

    def _unpack_embedded_fs(
        self,
        ctx: AnalysisContext,
        result: AnalysisResult,
        image_path: Path,
        fs_type: str,
        label: str,
        tools_used: set[str],
    ) -> None:
        unpack_dir = ctx.extracted_dir / "_esp_partitions" / f"{label}_{fs_type}_files"
        unpack_dir.mkdir(parents=True, exist_ok=True)
        extracted_ok = False

        if fs_type == "spiffs":
            if shutil.which("spiffsimg"):
                proc = run_command(["spiffsimg", "-r", str(image_path), "-d", str(unpack_dir)], timeout=30)
                if proc.returncode == 0:
                    tools_used.add("spiffsimg")
                    extracted_ok = True
            elif shutil.which("mkspiffs"):
                proc = run_command(["mkspiffs", "-u", str(unpack_dir), str(image_path)], timeout=30)
                if proc.returncode == 0:
                    tools_used.add("mkspiffs")
                    extracted_ok = True

        elif fs_type == "littlefs":
            if shutil.which("littlefs-python"):
                proc = run_command(
                    ["littlefs-python", "extract", str(image_path), str(unpack_dir)],
                    timeout=30,
                )
                if proc.returncode == 0:
                    tools_used.add("littlefs-python")
                    extracted_ok = True
            elif shutil.which("mklittlefs"):
                proc = run_command(["mklittlefs", "-u", str(unpack_dir), str(image_path)], timeout=30)
                if proc.returncode == 0:
                    tools_used.add("mklittlefs")
                    extracted_ok = True

        elif fs_type == "fat" and shutil.which("7z"):
            proc = run_command(["7z", "x", "-y", f"-o{unpack_dir}", str(image_path)], timeout=30)
            if proc.returncode == 0:
                tools_used.add("7z(fatfs)")
                extracted_ok = True

        if extracted_ok:
            for f in unpack_dir.rglob("*"):
                if f.is_file():
                    self._register_extracted_file(ctx, result, f)
        else:
            try:
                unpack_dir.rmdir()
            except OSError:
                pass

    def _decode_nvs_partition(
        self,
        ctx: AnalysisContext,
        result: AnalysisResult,
        image_path: Path,
        slice_bytes: bytes,
        label: str,
        tools_used: set[str],
    ) -> None:
        out_dir = ctx.extracted_dir / "_esp_partitions"
        nvs_json = out_dir / f"{label}_nvs_decoded.json"

        nvs_cli = shutil.which("esp-nvs-parser")
        if nvs_cli:
            proc = run_command([nvs_cli, str(image_path)], timeout=20)
            if proc.returncode == 0 and proc.stdout.strip():
                tools_used.add("esp-nvs-parser")
                nvs_json.write_text(proc.stdout, encoding="utf-8", errors="replace")
                self._register_extracted_file(ctx, result, nvs_json)
                return

        entries: list[dict[str, Any]] = []
        namespaces: dict[int, str] = {}
        page_size = 4096

        for page_off in range(0, len(slice_bytes) - page_size + 1, page_size):
            page_state = struct.unpack_from("<I", slice_bytes, page_off)[0]
            if page_state in (0xFFFFFFFF, 0x00000000):
                continue

            bitmap = slice_bytes[page_off + 32 : page_off + 64]
            idx = 0
            while idx < 126:
                state_bits = (bitmap[idx // 4] >> ((idx % 4) * 2)) & 0x03
                e_off = page_off + 64 + idx * 32
                entry = slice_bytes[e_off : e_off + 32]
                ns_idx = entry[0]
                dtype = entry[1]
                span = max(1, entry[2])
                key = entry[8:24].split(b"\x00", 1)[0].decode("ascii", errors="ignore")

                if state_bits == 0x02 and key:
                    if ns_idx == 0 and dtype == 0x01:
                        namespaces[entry[24]] = key
                    elif dtype in (0x21, 0x41) and span > 1:
                        data_len = struct.unpack_from("<H", entry, 24)[0]
                        raw_val = slice_bytes[e_off + 32 : e_off + 32 + min(data_len, (span - 1) * 32)]
                        val_str = (
                            raw_val.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                            if dtype == 0x21
                            else raw_val.hex()
                        )
                        entries.append(
                            {
                                "namespace": namespaces.get(ns_idx, f"ns_{ns_idx}"),
                                "key": key,
                                "type": "string" if dtype == 0x21 else "blob",
                                "value": val_str,
                            }
                        )
                    elif dtype in (0x01, 0x11, 0x02, 0x12, 0x04, 0x14):
                        int_val = struct.unpack_from("<Q", entry, 24)[0]
                        entries.append(
                            {
                                "namespace": namespaces.get(ns_idx, f"ns_{ns_idx}"),
                                "key": key,
                                "type": "integer",
                                "value": int_val,
                            }
                        )
                idx += span

        if entries:
            tools_used.add("builtin-nvs-decoder")
            nvs_json.write_text(json.dumps(entries, indent=2), encoding="utf-8")
            self._register_extracted_file(ctx, result, nvs_json)

    def _run_esp_system_qemu(
        self,
        ctx: AnalysisContext,
        primary: dict[str, Any],
        bin_path: Path | None,
        tools_used: set[str],
    ) -> dict[str, Any]:
        chip = primary["chip"]
        is_riscv = chip in RISCV_CHIPS
        qemu_bin = shutil.which("qemu-system-riscv32" if is_riscv else "qemu-system-xtensa")
        machine_map = {
            "ESP32": "esp32",
            "ESP32-S3": "esp32s3",
            "ESP32-C3": "esp32c3",
        }
        machine = machine_map.get(chip)

        if not ctx.config.analyzers.qemu_emulation:
            return {"attempted": False, "reason": "QEMU emulation disabled in configuration"}

        if not qemu_bin or not machine or not bin_path or not bin_path.exists():
            return {
                "attempted": False,
                "mode": "esp-system",
                "chip": chip,
                "reason": (
                    f"Full-system emulator ({'qemu-system-riscv32' if is_riscv else 'qemu-system-xtensa'} "
                    f"-machine {machine or chip.lower()}) is not installed in the worker image."
                ),
            }

        flash_bytes = primary.get("flash_size_bytes", 4 * 1024 * 1024)
        padded_flash = ctx.extracted_dir / "_esp_segments" / "_qemu_flash.bin"
        try:
            raw = bin_path.read_bytes()
            if len(raw) < flash_bytes:
                padded_flash.write_bytes(raw + b"\xFF" * (flash_bytes - len(raw)))
            else:
                padded_flash.write_bytes(raw[:flash_bytes])

            timeout_sec = min(ctx.config.analyzers.qemu_timeout_seconds, 10)
            proc = run_command(
                [
                    qemu_bin,
                    "-nographic",
                    "-machine",
                    machine,
                    "-drive",
                    f"file={padded_flash},if=mtd,format=raw",
                ],
                timeout=timeout_sec,
            )
            tools_used.add(Path(qemu_bin).name)
            output = (proc.stdout + "\n" + proc.stderr).strip()
            return {
                "attempted": True,
                "succeeded": bool(output),
                "mode": "esp-system",
                "emulator": Path(qemu_bin).name,
                "machine": machine,
                "uart_output": output[:8192],
            }
        finally:
            padded_flash.unlink(missing_ok=True)

    def _register_extracted_file(
        self,
        ctx: AnalysisContext,
        result: AnalysisResult,
        file_path: Path,
        is_elf: bool | None = None,
    ) -> None:
        rel = str(file_path.relative_to(ctx.extracted_dir))
        if any(existing.relative_path == rel for existing in result.extracted_files):
            return
        raw = file_path.read_bytes()
        mime, _ = mimetypes.guess_type(file_path.name)
        detected_elf = is_elf if is_elf is not None else raw.startswith(b"\x7fELF")
        result.extracted_files.append(
            ExtractedFileRecord(
                relative_path=rel,
                size_bytes=len(raw),
                sha256=hashlib.sha256(raw).hexdigest(),
                mime_type="application/x-executable" if detected_elf else (mime or "application/octet-stream"),
                is_elf=detected_elf,
                is_symlink=False,
            )
        )
        result.extraction_summary["total_extracted_files"] = len(result.extracted_files)
        result.extraction_summary["total_extracted_bytes"] = sum(
            f.size_bytes for f in result.extracted_files
        )

    def _discover_esp_components(
        self,
        result: AnalysisResult,
        data: bytes,
        rel_bin: str,
    ) -> None:
        existing_keys = {(c.name.lower(), c.version) for c in result.components}

        for lib in LIBRARY_PATTERNS:
            for pattern in lib["patterns"]:
                match = pattern.search(data)
                if not match:
                    continue
                version = match.group(1).decode("ascii", errors="ignore").strip()
                if not version:
                    continue

                key = (lib["name"], version)
                if key in existing_keys:
                    break

                existing_keys.add(key)
                result.components.append(
                    Component(
                        name=lib["name"],
                        version=version,
                        ecosystem=lib["ecosystem"],
                        purl=lib["purl_template"].format(version=version),
                        source_file=rel_bin,
                        confidence=0.85,
                        vulnerabilities=[],
                    )
                )
                break