# tests/unit/test_sbom_and_cdx.py
from pathlib import Path

from firmware_analyzer.adapters.analyzers.sbom import SbomDiscoveryAnalyzer
from firmware_analyzer.adapters.sbom.cyclonedx import export_cyclonedx_1_5
from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.domain.config import AnalysisConfig
from firmware_analyzer.domain.models import AnalysisResult, Severity, VulnerabilityMatch


def test_sbom_discovers_opkg_and_binary_versions(tmp_path: Path) -> None:
    cfg = AnalysisConfig()
    ctx = AnalysisContext(run_id="run-sbom", run_dir=tmp_path / "run", config=cfg)
    ctx.init_workspace()

    opkg_dir = ctx.extracted_dir / "root" / "usr" / "lib" / "opkg"
    opkg_dir.mkdir(parents=True)
    (opkg_dir / "status").write_text(
        "Package: openssl\nVersion: 1.1.1w-1\nStatus: install user installed\n\n"
        "Package: dropbear\nVersion: 2022.83-1\nStatus: install user installed\n\n"
    )

    bin_dir = ctx.extracted_dir / "root" / "bin"
    bin_dir.mkdir(parents=True)
    (bin_dir / "busybox").write_bytes(b"\x7fELF\x01\x01\x01\x00BusyBox v1.36.1 (2024-01-01)")

    result = AnalysisResult(run_id="run-sbom")
    SbomDiscoveryAnalyzer().run(ctx, result)

    names = {c.name: c for c in result.components}
    assert "openssl" in names
    assert names["openssl"].purl == "pkg:opkg/openssl@1.1.1w-1"
    assert "dropbear" in names
    assert "busybox" in names
    assert names["busybox"].version == "1.36.1"

    # Attach a mock CVE and verify CycloneDX 1.5 output
    names["openssl"].vulnerabilities.append(
        VulnerabilityMatch(
            cve_id="CVE-2023-5678",
            source="osv",
            severity=Severity.HIGH,
            cvss_score=7.5,
            summary="Sample OpenSSL issue",
            fixed_version="3.0.12",
        )
    )
    cdx = export_cyclonedx_1_5(result)
    assert cdx["bomFormat"] == "CycloneDX"
    assert cdx["specVersion"] == "1.5"
    assert len(cdx["components"]) == 3
    assert len(cdx["vulnerabilities"]) == 1
    assert cdx["vulnerabilities"][0]["id"] == "CVE-2023-5678"
