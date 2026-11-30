# src/firmware_analyzer/application/pipeline.py
from __future__ import annotations

from firmware_analyzer.adapters.analyzers.elf import ElfAnalyzer
from firmware_analyzer.adapters.analyzers.esp_firmware import EspFirmwareAnalyzer
from firmware_analyzer.adapters.analyzers.hash_inventory import HashInventoryAnalyzer
from firmware_analyzer.adapters.analyzers.qemu_probe import QemuUserProbeAnalyzer
from firmware_analyzer.adapters.analyzers.sbom import SbomDiscoveryAnalyzer
from firmware_analyzer.adapters.analyzers.strings import StringsAnalyzer
from firmware_analyzer.adapters.analyzers.yara_scanner import YaraScannerAnalyzer
from firmware_analyzer.adapters.extractors.recursive_step import RecursiveExtractionStep
from firmware_analyzer.adapters.vuln.osv_client import OsvVulnerabilityMatcher
from firmware_analyzer.application.engine import FirmwareAnalysisEngine


def build_default_engine() -> FirmwareAnalysisEngine:
    return FirmwareAnalysisEngine(
        steps=[
            RecursiveExtractionStep(),
            HashInventoryAnalyzer(),
            ElfAnalyzer(),
            EspFirmwareAnalyzer(),
            StringsAnalyzer(),
            YaraScannerAnalyzer(),
            SbomDiscoveryAnalyzer(),
            OsvVulnerabilityMatcher(),
            QemuUserProbeAnalyzer(),
        ]
    )