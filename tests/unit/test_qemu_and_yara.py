# tests/unit/test_qemu_and_yara.py
from pathlib import Path
import pytest

from firmware_analyzer.adapters.analyzers.qemu_probe import QemuUserProbeAnalyzer
from firmware_analyzer.adapters.analyzers.yara_scanner import YaraScannerAnalyzer
from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.domain.config import AnalysisConfig, AnalyzersConfig
from firmware_analyzer.domain.models import AnalysisResult


def test_yara_scanner_detects_private_key(tmp_path: Path) -> None:
    pytest.importorskip("yara")
    cfg = AnalysisConfig(analyzers=AnalyzersConfig(yara=True))
    ctx = AnalysisContext(run_id="run-yara", run_dir=tmp_path / "run", config=cfg)
    ctx.init_workspace()

    key_file = ctx.extracted_dir / "root" / "etc" / "ssl" / "server.key"
    key_file.parent.mkdir(parents=True)
    key_file.write_text("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...\n")

    result = AnalysisResult(run_id="run-yara")
    YaraScannerAnalyzer().run(ctx, result)

    assert len(result.findings) == 1
    assert result.findings[0].id.startswith("YARA-Embedded_Private_Key_Header")


def test_qemu_probe_handles_missing_rootfs_gracefully(tmp_path: Path) -> None:
    cfg = AnalysisConfig(analyzers=AnalyzersConfig(qemu_emulation=True))
    ctx = AnalysisContext(run_id="run-qemu", run_dir=tmp_path / "run", config=cfg)
    ctx.init_workspace()

    result = AnalysisResult(run_id="run-qemu")
    QemuUserProbeAnalyzer().run(ctx, result)

    assert result.emulation["attempted"] is False
