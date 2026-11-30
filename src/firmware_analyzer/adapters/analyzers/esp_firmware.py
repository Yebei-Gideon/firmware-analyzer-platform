# src/firmware_analyzer/adapters/analyzers/esp_firmware.py
from __future__ import annotations

import hashlib
import mimetypes
import re
import shutil
import struct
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

ESP_CHIP_IDS: dict[int, str] = {
    0x0000: "ESP32",
    0x0002: "ESP32-S2",
    0x0005: "ESP32-C3",
    0x0009: "ESP32-S3",
    0x000C: "ESP32-C2",
    0x000D: "ESP32-C6",
    0x0010: "ESP32-H2",
    0x0012: "ESP32-P4",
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

SPI_FLASH_SIZES: dict[int, str] = {
    0: "1MB",
    1: "2MB",
    2: "4MB",
    3: "8MB",
    4: "16MB",
    5: "32MB",
    6: "64MB",
    7: "128MB",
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

        for bin_path in target_binaries:
            data = bin_path.read_bytes()
            rel_bin = str(bin_path.relative_to(ctx.extracted_dir))

            headers = self._parse_esp_headers(ctx, result, data, rel_bin)
            if not headers:
                continue

            detected_images.extend(headers)

            # Parse esp_app_desc_t struct (magic 0xABCD5432) for exact app & ESP-IDF metadata
            app_desc = self._parse_esp_app_desc(data)
            if app_desc:
                headers[-1]["app_desc"] = app_desc
                self._add_app_desc_components(result, app_desc, rel_bin)

            # Parse partition table (0xAA 0x50) if present (merged full-flash dumps)
            partitions = self._parse_and_carve_partitions(ctx, result, data, rel_bin)
            extracted_partitions.extend(partitions)

            # Scan binary strings for statically compiled libraries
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
                    f"Flash: {flash_summary} | Segments extracted: {len(primary['segments'])} | "
                    f"Partitions carved: {len(extracted_partitions)}"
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

        result.emulation["esp_firmware"] = {
            "detected": True,
            "images": detected_images,
            "partitions": extracted_partitions,
            "qemu_note": (
                f"Bare-metal {chip_name} image requires full-system hardware emulation "
                f"(qemu-system-{'riscv32' if chip_name in RISCV_CHIPS else 'xtensa'}) rather than Linux user-mode QEMU."
            ),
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
        data: bytes,
        rel_path: str,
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

            is_esp8266 = (entry_point & 0xFFFF0000) == 0x40100000 and chip_id not in ESP_CHIP_IDS
            chip_name = "ESP8266" if is_esp8266 else ESP_CHIP_IDS.get(chip_id, f"ESP32-Family (0x{chip_id:04x})")

            header_len = 8 if is_esp8266 else 24
            segments, raw_segments = self._extract_segments(
                ctx, result, data, offset + header_len, segment_count, offset, chip_name
            )

            # Synthesize a valid ELF file from the carved memory segments for ELF inspection
            if raw_segments:
                self._synthesize_elf(ctx, result, chip_name, entry_point, raw_segments, offset)

            found.append(
                {
                    "source_file": rel_path,
                    "offset": f"0x{offset:x}",
                    "chip": chip_name,
                    "chip_id": chip_id,
                    "min_chip_rev": min_chip_rev,
                    "segment_count": segment_count,
                    "entry_point": f"0x{entry_point:08x}",
                    "flash_mode": SPI_FLASH_MODES.get(flash_mode_id, f"0x{flash_mode_id:02x}"),
                    "flash_size": SPI_FLASH_SIZES.get(flash_size_id, f"0x{flash_size_id:x}"),
                    "flash_freq": SPI_FLASH_FREQS.get(flash_freq_id, f"0x{flash_freq_id:x}"),
                    "wp_pin": wp_pin,
                    "sha256_appended": bool(hash_appended == 1) and not is_esp8266,
                    "segments": segments,
                }
            )
        return found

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
        e_machine = 243 if is_riscv else 94  # EM_RISCV = 243, EM_XTENSA = 94
        arch_label = "RISC-V" if is_riscv else "Xtensa"

        ehdr_size = 52
        phdr_size = 32
        phnum = len(raw_segments)
        data_offset = ehdr_size + phnum * phdr_size

        # Build 32-bit little-endian ELF header
        e_ident = b"\x7fELF\x01\x01\x01\x00" + b"\x00" * 8
        ehdr = struct.pack(
            "<16sHHIIIIIHHHHHH",
            e_ident,
            2,  # ET_EXEC
            e_machine,
            1,  # EV_CURRENT
            entry_point,
            ehdr_size,  # e_phoff
            0,  # e_shoff
            0,  # e_flags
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
            # PT_LOAD = 1, PF_R | PF_W | PF_X = 7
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

        # esp_app_desc_t layout:
        # 0..4: magic_word (0xABCD5432)
        # 4..8: secure_version
        # 8..16: reserv1[2]
        # 16..48: version[32]
        # 48..80: project_name[32]
        # 80..96: time[16]
        # 96..112: date[16]
        # 112..144: idf_ver[32]
        # 144..176: app_elf_sha256[32]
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

        partitions: list[dict[str, Any]] = []
        out_dir = ctx.extracted_dir / "_esp_partitions"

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

            part_info: dict[str, Any] = {
                "source_file": rel_bin,
                "name": label,
                "type": type_name,
                "subtype": subtype_name,
                "offset": f"0x{p_offset:x}",
                "size_bytes": p_size,
                "encrypted": bool(flags & 0x1),
            }

            if p_type == 0x01 and p_offset < len(data) and p_size > 0:
                end_off = min(len(data), p_offset + p_size)
                slice_bytes = data[p_offset:end_off]
                if slice_bytes and any(b != 0xFF for b in slice_bytes[:4096]):
                    out_dir.mkdir(parents=True, exist_ok=True)
                    safe_name = re.sub(r"[^a-zA-Z0-9._-]", "_", label)
                    carved_file = out_dir / f"{safe_name}.{subtype_name}.bin"
                    carved_file.write_bytes(slice_bytes)
                    rel_carved = str(carved_file.relative_to(ctx.extracted_dir))
                    part_info["extracted_path"] = rel_carved
                    self._register_extracted_file(ctx, result, carved_file)

                    if subtype_name in {"spiffs", "littlefs"}:
                        self._unpack_embedded_fs(ctx, result, carved_file, subtype_name, safe_name)

            partitions.append(part_info)

        return partitions

    def _unpack_embedded_fs(
        self,
        ctx: AnalysisContext,
        result: AnalysisResult,
        image_path: Path,
        fs_type: str,
        label: str,
    ) -> None:
        unpack_dir = ctx.extracted_dir / "_esp_partitions" / f"{label}_{fs_type}_files"
        if fs_type == "spiffs" and shutil.which("spiffsimg"):
            unpack_dir.mkdir(parents=True, exist_ok=True)
            proc = run_command(["spiffsimg", "-r", str(image_path), "-d", str(unpack_dir)], timeout=30)
            if proc.returncode == 0:
                for f in unpack_dir.rglob("*"):
                    if f.is_file():
                        self._register_extracted_file(ctx, result, f)
        elif fs_type == "littlefs" and shutil.which("littlefs-python"):
            unpack_dir.mkdir(parents=True, exist_ok=True)
            proc = run_command(
                ["littlefs-python", "extract", str(image_path), str(unpack_dir)],
                timeout=30,
            )
            if proc.returncode == 0:
                for f in unpack_dir.rglob("*"):
                    if f.is_file():
                        self._register_extracted_file(ctx, result, f)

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