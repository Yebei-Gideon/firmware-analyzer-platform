# src/firmware_analyzer/adapters/sbom/cyclonedx.py
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from firmware_analyzer.domain.models import AnalysisResult, Component
from firmware_analyzer.version import __version__


def export_cyclonedx_1_5(result: AnalysisResult) -> dict[str, Any]:
    """Build a CycloneDX 1.5 JSON document from discovered components and vulnerabilities."""
    cdx_components: list[dict[str, Any]] = []
    cdx_vulnerabilities: list[dict[str, Any]] = []

    for idx, comp in enumerate(result.components, start=1):
        bom_ref = f"comp-{idx}-{comp.name.lower()}-{comp.version}"
        entry: dict[str, Any] = {
            "bom-ref": bom_ref,
            "type": "library" if comp.ecosystem != "Linux" else "operating-system",
            "name": comp.name,
            "version": comp.version,
            "properties": [
                {"name": "firmware-analyzer:ecosystem", "value": comp.ecosystem},
                {"name": "firmware-analyzer:confidence", "value": str(comp.confidence)},
            ],
        }
        if comp.purl:
            entry["purl"] = comp.purl
        if comp.cpe:
            entry["cpe"] = comp.cpe
        if comp.source_file:
            entry["properties"].append(
                {"name": "firmware-analyzer:source_file", "value": comp.source_file}
            )
        cdx_components.append(entry)

        for vuln in comp.vulnerabilities:
            ratings: list[dict[str, Any]] = []
            rating_obj: dict[str, Any] = {"severity": vuln.severity.value.lower()}
            if vuln.cvss_score is not None:
                rating_obj["score"] = vuln.cvss_score
            ratings.append(rating_obj)

            vuln_entry: dict[str, Any] = {
                "id": vuln.cve_id,
                "source": {"name": vuln.source.upper()},
                "ratings": ratings,
                "description": vuln.summary,
                "affects": [{"ref": bom_ref}],
            }
            if vuln.fixed_version:
                vuln_entry["recommendation"] = f"Upgrade {comp.name} to {vuln.fixed_version}"
            if vuln.references:
                vuln_entry["advisories"] = [{"url": url} for url in vuln.references[:5]]

            cdx_vulnerabilities.append(vuln_entry)

    metadata_component: dict[str, Any] = {
        "type": "firmware",
        "name": result.input.filename if result.input else "firmware.bin",
    }
    if result.input:
        metadata_component["hashes"] = [
            {"alg": "SHA-256", "content": result.input.sha256},
            {"alg": "MD5", "content": result.input.md5},
        ]

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [
                {
                    "vendor": "firmware-analyzer-platform",
                    "name": "firmware-analyzer",
                    "version": __version__,
                }
            ],
            "component": metadata_component,
        },
        "components": cdx_components,
        "vulnerabilities": cdx_vulnerabilities,
    }
