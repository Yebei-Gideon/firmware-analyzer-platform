# src/firmware_analyzer/domain/config.py
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field


class ExtractionConfig(BaseModel):
    enabled: bool = True
    max_depth: int = Field(default=4, ge=1, le=10)
    max_extracted_mb: int = Field(default=1024, ge=10)
    timeout_seconds: int = Field(default=120, ge=5)
    enable_binwalk_fallback: bool = True
    high_entropy_threshold: float = Field(default=7.95, ge=0.0, le=8.0)


class AnalyzersConfig(BaseModel):
    hash_inventory: bool = True
    max_hash_file_mb: int = Field(default=100, ge=1)
    strings: bool = True
    redact_secrets: bool = True
    elf: bool = True
    esp_firmware: bool = True
    sbom: bool = True
    yara: bool = False
    vulnerability_matching: bool = True
    qemu_emulation: bool = False
    qemu_timeout_seconds: int = Field(default=20, ge=1, le=120)


class AnalysisConfig(BaseModel):
    extraction: ExtractionConfig = Field(default_factory=ExtractionConfig)
    analyzers: AnalyzersConfig = Field(default_factory=AnalyzersConfig)

    @classmethod
    def from_yaml(cls, path: Path) -> AnalysisConfig:
        if not path.exists():
            return cls()
        raw: dict[str, Any] = yaml.safe_load(path.read_text()) or {}
        return cls.model_validate(raw)