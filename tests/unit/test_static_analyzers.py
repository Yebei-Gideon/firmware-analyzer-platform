# tests/unit/test_static_analyzers.py
from pathlib import Path

from firmware_analyzer.adapters.analyzers.elf import ElfAnalyzer
from firmware_analyzer.adapters.analyzers.hash_inventory import HashInventoryAnalyzer
from firmware_analyzer.adapters.analyzers.strings import StringsAnalyzer, redact_evidence
from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.domain.config import AnalysisConfig
from firmware_analyzer.domain.models import AnalysisResult


def test_redact_evidence() -> None:
    assert redact_evidence("AKIAIOSFODNN7EXAMPLE") == "AKIA************MPLE"
    assert redact_evidence("short") == "*****"


def test_strings_analyzer_redacts_secrets(tmp_path: Path) -> None:
    cfg = AnalysisConfig()
    ctx = AnalysisContext(run_id="run-str", run_dir=tmp_path / "run", config=cfg)
    ctx.init_workspace()

    etc_dir = ctx.extracted_dir / "root" / "etc"
    etc_dir.mkdir(parents=True)
    (etc_dir / "config.env").write_text(
        'AWS_KEY="AKIAIOSFODNN7EXAMPLE"\nUPDATE_URL="https://ota.example.com/v1/fw"\n'
    )

    result = AnalysisResult(run_id="run-str")
    StringsAnalyzer().run(ctx, result)

    aws_findings = [f for f in result.findings if f.id.startswith("SEC-003")]
    assert len(aws_findings) == 1
    assert aws_findings[0].evidence == "AKIA************MPLE"
    assert "IOSFODNN7EXA" not in (aws_findings[0].evidence or "")

    url_findings = [f for f in result.findings if f.id.startswith("NET-001")]
    assert len(url_findings) == 1
    assert url_findings[0].evidence == "https://ota.example.com/v1/fw"


def test_elf_analyzer_inspects_system_binary(tmp_path: Path) -> None:
    cfg = AnalysisConfig()
    ctx = AnalysisContext(run_id="run-elf", run_dir=tmp_path / "run", config=cfg)
    ctx.init_workspace()

    bin_dir = ctx.extracted_dir / "root" / "bin"
    bin_dir.mkdir(parents=True)
    # Copy /bin/sh from the Linux container/host as a real ELF test fixture
    sh_path = Path("/bin/sh")
    if not sh_path.exists():
        return
    (bin_dir / "sh").write_bytes(sh_path.read_bytes())

    result = AnalysisResult(run_id="run-elf")
    HashInventoryAnalyzer().run(ctx, result)
    ElfAnalyzer().run(ctx, result)

    assert len(result.elf_binaries) == 1
    elf_info = result.elf_binaries[0]
    assert elf_info.relative_path == "root/bin/sh"
    assert elf_info.bits in {32, 64}
