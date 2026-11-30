# src/firmware_analyzer/application/interfaces.py
from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from firmware_analyzer.application.context import AnalysisContext
    from firmware_analyzer.domain.models import AnalysisResult


class Extractor(Protocol):
    name: str

    def can_handle(self, file_path: Path, mime_type: str, magic_desc: str) -> bool: ...

    def extract(self, file_path: Path, dest_dir: Path, ctx: AnalysisContext) -> bool: ...


class AnalyzerStep(Protocol):
    name: str
    weight: int

    def is_enabled(self, ctx: AnalysisContext) -> bool: ...

    def run(self, ctx: AnalysisContext, result: AnalysisResult) -> None: ...


class ArtifactStore(Protocol):
    def upload_file(self, local_path: Path, s3_key: str, content_type: str) -> None: ...

    def presign_get(self, s3_key: str) -> str: ...
