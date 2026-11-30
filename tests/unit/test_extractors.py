# tests/unit/test_extractors.py
from pathlib import Path
import zipfile
import pytest

from firmware_analyzer.adapters.extractors.archive import ArchiveExtractor
from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.common.errors import PathTraversalError, QuotaExceededError
from firmware_analyzer.common.paths import safe_join, sanitize_extracted_tree
from firmware_analyzer.domain.config import AnalysisConfig, ExtractionConfig


def test_safe_join_blocks_traversal(tmp_path: Path) -> None:
    base = tmp_path / "extracted"
    base.mkdir()
    with pytest.raises(PathTraversalError):
        safe_join(base, "../../etc/passwd")


def test_sanitize_tree_removes_escaping_symlink(tmp_path: Path) -> None:
    root = tmp_path / "extracted"
    root.mkdir()
    evil_link = root / "escape"
    evil_link.symlink_to("../../etc/passwd")

    valid_link = root / "good"
    valid_link.symlink_to("/bin/busybox")

    sanitize_extracted_tree(root, max_bytes=10_000_000)

    assert not evil_link.exists() and not evil_link.is_symlink()
    assert valid_link.is_symlink()


def test_sanitize_tree_enforces_byte_quota(tmp_path: Path) -> None:
    root = tmp_path / "extracted"
    root.mkdir()
    (root / "big.bin").write_bytes(b"A" * 2048)

    with pytest.raises(QuotaExceededError):
        sanitize_extracted_tree(root, max_bytes=1024)


def test_archive_extractor_blocks_zip_slip(tmp_path: Path) -> None:
    malicious_zip = tmp_path / "evil.zip"
    with zipfile.ZipFile(malicious_zip, "w") as zf:
        zf.writestr("../outside.txt", "pwned")

    cfg = AnalysisConfig(extraction=ExtractionConfig(max_extracted_mb=10))
    ctx = AnalysisContext(run_id="test-zipslip", run_dir=tmp_path / "run", config=cfg)
    ctx.init_workspace()

    extractor = ArchiveExtractor()
    with pytest.raises(PathTraversalError):
        extractor.extract(malicious_zip, ctx.extracted_dir / "out", ctx)
