# src/firmware_analyzer/adapters/vuln/osv_client.py
from __future__ import annotations

import json
from typing import Any

import httpx

from firmware_analyzer.adapters.sbom.cyclonedx import export_cyclonedx_1_5
from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.domain.models import (
    AnalysisResult,
    Component,
    Finding,
    FindingCategory,
    Severity,
    VulnerabilityMatch,
)

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"

# Map internal component ecosystems to OSV ecosystem names where supported
OSV_ECOSYSTEM_MAP: dict[str, str] = {
    "dpkg": "Debian",
    "apk": "Alpine",
    "Linux": "Linux",
}


class OsvVulnerabilityMatcher:
    name = "vulnerability_matching"
    weight = 20

    def __init__(self, timeout_seconds: float = 20.0) -> None:
        self.timeout_seconds = timeout_seconds
        self._vuln_cache: dict[str, dict[str, Any]] = {}

    def is_enabled(self, ctx: AnalysisContext) -> bool:
        return ctx.config.analyzers.sbom

    def run(self, ctx: AnalysisContext, result: AnalysisResult) -> None:
        if result.components and ctx.config.analyzers.vulnerability_matching:
            try:
                self._enrich_components_with_osv(ctx, result)
            except Exception as exc:
                # Fail-open: still export CycloneDX SBOM even if offline or OSV unreachable
                ctx.logger.warning("OSV vulnerability lookup degraded/offline: %s", exc)
                result.step_errors["osv_lookup"] = str(exc)

        # Always write CycloneDX 1.5 SBOM artifact
        cdx_payload = export_cyclonedx_1_5(result)
        cdx_path = ctx.artifacts_dir / "sbom.cdx.json"
        cdx_path.write_text(json.dumps(cdx_payload, indent=2), encoding="utf-8")

    def _enrich_components_with_osv(
            self, ctx: AnalysisContext, result: AnalysisResult
    ) -> None:
        query_targets: list[tuple[int, dict[str, Any]]] = []
        for idx, comp in enumerate(result.components):
            query_obj = self._build_osv_query(comp)
            if query_obj is not None:
                query_targets.append((idx, query_obj))

        if not query_targets:
            return

        vuln_ids_by_comp: dict[int, set[str]] = {idx: set() for idx, _ in query_targets}

        with httpx.Client(timeout=self.timeout_seconds) as client:
            # Batch in chunks of 100 queries, handling per-item next_page_token pagination
            for chunk_start in range(0, len(query_targets), 100):
                pending = list(query_targets[chunk_start: chunk_start + 100])

                while pending:
                    payload = {"queries": [q for _, q in pending]}
                    resp = client.post(OSV_BATCH_URL, json=payload)
                    resp.raise_for_status()
                    batch_results = resp.json().get("results", [])

                    next_round: list[tuple[int, dict[str, Any]]] = []
                    for (comp_idx, orig_query), res_item in zip(pending, batch_results):
                        for v in res_item.get("vulns", []):
                            if "id" in v:
                                vuln_ids_by_comp[comp_idx].add(v["id"])

                        page_token = res_item.get("next_page_token")
                        if page_token:
                            paged_query = {**orig_query, "page_token": page_token}
                            next_round.append((comp_idx, paged_query))

                    pending = next_round

            # Deduplicate all advisory IDs across components before fetching full records
            unique_ids = {vid for vids in vuln_ids_by_comp.values() for vid in vids}
            for vid in sorted(unique_ids):
                if vid not in self._vuln_cache:
                    v_resp = client.get(OSV_VULN_URL.format(vuln_id=vid))
                    if v_resp.status_code == 200:
                        self._vuln_cache[vid] = v_resp.json()

        # Attach parsed VulnerabilityMatch items to components and emit findings
        for comp_idx, vids in vuln_ids_by_comp.items():
            comp = result.components[comp_idx]
            for vid in sorted(vids):
                raw_vuln = self._vuln_cache.get(vid)
                if not raw_vuln:
                    continue
                match = self._parse_osv_record(raw_vuln)
                comp.vulnerabilities.append(match)

                if match.severity in {Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM}:
                    result.findings.append(
                        Finding(
                            id=f"VULN-{match.cve_id}-{comp.name}",
                            title=f"{match.cve_id} in {comp.name} {comp.version}",
                            category=FindingCategory.VULNERABILITY,
                            severity=match.severity,
                            description=match.summary or f"Known vulnerability {match.cve_id} affects {comp.name} {comp.version}.",
                            file_path=comp.source_file or None,
                            evidence=f"package={comp.name}@{comp.version} ({comp.ecosystem})",
                            remediation=(
                                f"Upgrade {comp.name} to version {match.fixed_version}."
                                if match.fixed_version
                                else None
                            ),
                            metadata={
                                "cve_id": match.cve_id,
                                "cvss_score": match.cvss_score,
                                "references": match.references[:3],
                            },
                        )
                    )

    def _build_osv_query(self, comp: Component) -> dict[str, Any] | None:
        # Strip Debian/OpenWrt revision suffix if needed, keeping upstream version clean
        version = comp.version.split("-")[0] if comp.ecosystem == "opkg" else comp.version
        if not version:
            return None

        osv_eco = OSV_ECOSYSTEM_MAP.get(comp.ecosystem)
        if osv_eco:
            return {
                "package": {"name": comp.name, "ecosystem": osv_eco},
                "version": version,
            }

        # Fallback: query by versioned generic purl (do NOT set top-level version alongside versioned purl)
        if comp.purl and "@" in comp.purl:
            return {"package": {"purl": comp.purl}}

        return None

    def _parse_osv_record(self, raw: dict[str, Any]) -> VulnerabilityMatch:
        aliases: list[str] = raw.get("aliases", [])
        cve_id = next((a for a in aliases if a.startswith("CVE-")), raw.get("id", "UNKNOWN"))

        severity = Severity.MEDIUM
        cvss_score: float | None = None

        db_sev = (raw.get("database_specific") or {}).get("severity", "").upper()
        if db_sev in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
            severity = Severity(db_sev)

        for sev_entry in raw.get("severity", []):
            score_str = str(sev_entry.get("score", ""))
            try:
                val = float(score_str)
                cvss_score = val
                if val >= 9.0:
                    severity = Severity.CRITICAL
                elif val >= 7.0:
                    severity = Severity.HIGH
                elif val >= 4.0:
                    severity = Severity.MEDIUM
                else:
                    severity = Severity.LOW
            except ValueError:
                pass

        fixed_version: str | None = None
        for affected in raw.get("affected", []):
            for rng in affected.get("ranges", []):
                for ev in rng.get("events", []):
                    if "fixed" in ev:
                        fixed_version = ev["fixed"]
                        break

        refs = [
            r["url"]
            for r in raw.get("references", [])
            if isinstance(r, dict) and "url" in r
        ]

        return VulnerabilityMatch(
            cve_id=cve_id,
            source="osv",
            severity=severity,
            cvss_score=cvss_score,
            summary=raw.get("summary") or raw.get("details", "")[:240],
            fixed_version=fixed_version,
            references=refs[:5],
        )
