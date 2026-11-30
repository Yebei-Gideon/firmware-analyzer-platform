# src/firmware_analyzer/domain/models.py
from __future__ import annotations

from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class RunStatus(StrEnum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class FindingCategory(StrEnum):
    SECRET = "SECRET"
    BINARY_HARDENING = "BINARY_HARDENING"
    VULNERABILITY = "VULNERABILITY"
    CRYPTO = "CRYPTO"
    CONFIGURATION = "CONFIGURATION"
    EMULATION = "EMULATION"
    YARA = "YARA"
    GENERAL = "GENERAL"


class ProgressEvent(BaseModel):
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    step: str
    status: str
    progress_pct: int = Field(ge=0, le=100)
    message: str = ""


class InputMetadata(BaseModel):
    filename: str = "firmware.bin"
    size_bytes: int
    sha256: str
    md5: str
    mime_type: str
    file_description: str = ""
    shannon_entropy: float
    likely_encrypted: bool = False


class ExtractedFileRecord(BaseModel):
    relative_path: str
    size_bytes: int
    sha256: str
    mime_type: str
    is_elf: bool = False
    is_symlink: bool = False


class ElfMitigations(BaseModel):
    nx: bool = False
    pie: bool = False
    relro: str = "none"  # none | partial | full
    canary: bool = False
    fortify: bool = False
    stripped: bool = False


class ElfBinaryInfo(BaseModel):
    relative_path: str
    architecture: str
    bits: int
    endianness: str
    elf_type: str
    entry_point: str
    interpreter: str | None = None
    needed_libraries: list[str] = Field(default_factory=list)
    mitigations: ElfMitigations = Field(default_factory=ElfMitigations)


class VulnerabilityMatch(BaseModel):
    cve_id: str
    source: str  # osv | nvd
    severity: Severity = Severity.INFO
    cvss_score: float | None = None
    summary: str = ""
    fixed_version: str | None = None
    references: list[str] = Field(default_factory=list)


class Component(BaseModel):
    name: str
    version: str
    ecosystem: str = "linux"  # opkg | dpkg | apk | rpm | binary_heuristic
    purl: str | None = None
    cpe: str | None = None
    source_file: str = ""
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    vulnerabilities: list[VulnerabilityMatch] = Field(default_factory=list)


class Finding(BaseModel):
    id: str
    title: str
    category: FindingCategory
    severity: Severity
    description: str
    file_path: str | None = None
    line_number: int | None = None
    evidence: str | None = None  # Redacted by default for secrets
    remediation: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ArtifactEntry(BaseModel):
    name: str
    s3_key: str
    size_bytes: int
    sha256: str
    content_type: str = "application/json"


class ArtifactManifest(BaseModel):
    run_id: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    artifacts: dict[str, ArtifactEntry] = Field(default_factory=dict)


class RunRecord(BaseModel):
    run_id: str
    status: RunStatus = RunStatus.QUEUED
    progress_pct: int = 0
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    events: list[ProgressEvent] = Field(default_factory=list)
    error: str | None = None


class AnalysisResult(BaseModel):
    schema_version: str = "1.0.0"
    run_id: str
    status: RunStatus = RunStatus.RUNNING
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: datetime | None = None
    duration_seconds: float | None = None
    input: InputMetadata | None = None
    extraction_summary: dict[str, Any] = Field(default_factory=dict)
    extracted_files: list[ExtractedFileRecord] = Field(default_factory=list)
    elf_binaries: list[ElfBinaryInfo] = Field(default_factory=list)
    components: list[Component] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    emulation: dict[str, Any] = Field(default_factory=dict)
    step_errors: dict[str, str] = Field(default_factory=dict)
