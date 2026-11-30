# src/firmware_analyzer/adapters/vuln/osv_client.py
from __future__ import annotations

import json
import re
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
NVD_CVE_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Map internal component ecosystems to OSV ecosystem names where supported
OSV_ECOSYSTEM_MAP: dict[str, str] = {
    "dpkg": "Debian",
    "apk": "Alpine",
    "Linux": "Linux",
}

# Map common embedded C/C++ package names to canonical upstream Git repos indexed by OSV GIT ecosystem
UPSTREAM_GIT_REPOS: dict[str, str] = {
    "busybox": "https://git.busybox.net/busybox",
    "dropbear": "https://github.com/mkj/dropbear",
    "dnsmasq": "http://thekelleys.org.uk/git/dnsmasq.git",
    "openssl": "https://github.com/openssl/openssl",
    "curl": "https://github.com/curl/curl",
    "wolfssl": "https://github.com/wolfSSL/wolfssl",
    "mbedtls": "https://github.com/Mbed-TLS/mbedtls",
    "mosquitto": "https://github.com/eclipse/mosquitto",
    "nginx": "https://github.com/nginx/nginx",
    "zlib": "https://github.com/madler/zlib",
    "u-boot": "https://source.denx.de/u-boot/u-boot",
    "hostapd": "https://w1.fi/hostap.git",
    "wpa_supplicant": "https://w1.fi/hostap.git",
}

# Map package names to NVD CPE (vendor, product) pairs for opkg/generic fallback lookup
NVD_CPE_MAP: dict[str, tuple[str, str]] = {
    "busybox": ("busybox", "busybox"),
    "dnsmasq": ("thekelleys", "dnsmasq"),
    "dropbear": ("dropbear_ssh_project", "dropbear_ssh"),
    "hostapd": ("w1.fi", "hostapd"),
    "wpa_supplicant": ("w1.fi", "wpa_supplicant"),
    "u-boot": ("denx", "u-boot"),
    "openssl": ("openssl", "openssl"),
    "wolfssl": ("wolfssl", "wolfssl"),
    "mbedtls": ("arm", "mbed_tls"),
    "curl": ("haxx", "curl"),
    "sqlite": ("sqlite", "sqlite"),
    "lighttpd": ("lighttpd", "lighttpd"),
    "nginx": ("f5", "nginx"),
    "iptables": ("netfilter", "iptables"),
    "ppp": ("point-to-point_protocol_project", "point-to-point_protocol"),
    "lua": ("lua", "lua"),
    "libjson-c2": ("json-c_project", "json-c"),
    "opkg": ("openwrt", "opkg"),
    "openwrt": ("openwrt", "openwrt"),
}


def _normalize_upstream_version(ecosystem: str, version: str) -> str:
    """Strip OpenWrt/Debian package revision suffix (-1, -5, -15) while preserving date-based git versions."""
    ver = version.strip()
    if ecosystem in {"opkg", "dpkg"}:
        # Strip trailing packaging release like '-5' or '-15' (e.g. '1.30.1-5' -> '1.30.1')
        ver = re.sub(r"-\d+$", "", ver)
    return ver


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
        nvd_fallback_targets: list[tuple[int, Component, str]] = []

        for idx, comp in enumerate(result.components):
            query_obj = self._build_osv_query(comp)
            if query_obj is not None:
                query_targets.append((idx, query_obj))

            norm_ver = _normalize_upstream_version(comp.ecosystem, comp.version)
            if comp.ecosystem in {"opkg", "generic"} and comp.name.lower() in NVD_CPE_MAP:
                nvd_fallback_targets.append((idx, comp, norm_ver))

        vuln_ids_by_comp: dict[int, set[str]] = {idx: set() for idx in range(len(result.components))}

        with httpx.Client(timeout=self.timeout_seconds) as client:
            # 1. Batch query OSV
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

            # Fetch full OSV advisory records
            unique_ids = {vid for vids in vuln_ids_by_comp.values() for vid in vids}
            for vid in sorted(unique_ids):
                if vid not in self._vuln_cache:
                    v_resp = client.get(OSV_VULN_URL.format(vuln_id=vid))
                    if v_resp.status_code == 200:
                        self._vuln_cache[vid] = v_resp.json()

            # Attach OSV matches
            seen_cves_by_comp: dict[int, set[str]] = {idx: set() for idx in range(len(result.components))}
            for comp_idx, vids in vuln_ids_by_comp.items():
                comp = result.components[comp_idx]
                for vid in sorted(vids):
                    raw_vuln = self._vuln_cache.get(vid)
                    if not raw_vuln:
                        continue
                    match = self._parse_osv_record(raw_vuln)
                    if match.cve_id in seen_cves_by_comp[comp_idx]:
                        continue
                    seen_cves_by_comp[comp_idx].add(match.cve_id)
                    comp.vulnerabilities.append(match)
                    self._emit_vuln_finding(result, comp, match)

            # 2. Fallback to NVD CPE 2.0 API for opkg/generic components with 0 OSV hits
            cpe_cache: dict[str, list[VulnerabilityMatch]] = {}
            for comp_idx, comp, norm_ver in nvd_fallback_targets:
                if comp.vulnerabilities:
                    continue
                vendor, product = NVD_CPE_MAP[comp.name.lower()]
                cpe_name = f"cpe:2.3:a:{vendor}:{product}:{norm_ver}:*:*:*:*:*:*:*"
                if cpe_name not in cpe_cache:
                    cpe_cache[cpe_name] = self._query_nvd_cpe(ctx, client, cpe_name)

                for match in cpe_cache[cpe_name]:
                    if match.cve_id in seen_cves_by_comp[comp_idx]:
                        continue
                    seen_cves_by_comp[comp_idx].add(match.cve_id)
                    comp.vulnerabilities.append(match)
                    self._emit_vuln_finding(result, comp, match)

    def _build_osv_query(self, comp: Component) -> dict[str, Any] | None:
        version = _normalize_upstream_version(comp.ecosystem, comp.version)
        if not version:
            return None

        osv_eco = OSV_ECOSYSTEM_MAP.get(comp.ecosystem)
        if osv_eco:
            return {
                "package": {"name": comp.name, "ecosystem": osv_eco},
                "version": version,
            }

        # Map known opkg/generic C/C++ packages to upstream Git repos indexed in OSV's GIT ecosystem
        git_repo = UPSTREAM_GIT_REPOS.get(comp.name.lower())
        if git_repo:
            return {
                "package": {"name": git_repo, "ecosystem": "GIT"},
                "version": version,
            }

        return None

    def _query_nvd_cpe(
            self, ctx: AnalysisContext, client: httpx.Client, cpe_name: str
    ) -> list[VulnerabilityMatch]:
        try:
            resp = client.get(
                NVD_CVE_API_URL,
                params={"cpeName": cpe_name, "resultsPerPage": 25},
                headers={"User-Agent": "firmware-analyzer-platform/0.1.0"},
            )
            if resp.status_code != 200:
                ctx.logger.debug("NVD CPE query %s returned HTTP %s", cpe_name, resp.status_code)
                return []

            matches: list[VulnerabilityMatch] = []
            for item in resp.json().get("vulnerabilities", []):
                cve = item.get("cve", {})
                cve_id = cve.get("id", "")
                if not cve_id.startswith("CVE-"):
                    continue

                descriptions = cve.get("descriptions", [])
                summary = next(
                    (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
                    "",
                )[:240]

                severity = Severity.MEDIUM
                cvss_score: float | None = None
                metrics = cve.get("metrics", {})
                for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                    metric_list = metrics.get(metric_key)
                    if metric_list:
                        cvss_data = metric_list[0].get("cvssData", {})
                        score = cvss_data.get("baseScore")
                        if isinstance(score, (int, float)):
                            cvss_score = float(score)
                            if cvss_score >= 9.0:
                                severity = Severity.CRITICAL
                            elif cvss_score >= 7.0:
                                severity = Severity.HIGH
                            elif cvss_score >= 4.0:
                                severity = Severity.MEDIUM
                            else:
                                severity = Severity.LOW
                        break

                refs = [
                    r["url"]
                    for r in cve.get("references", [])
                    if isinstance(r, dict) and "url" in r
                ]

                matches.append(
                    VulnerabilityMatch(
                        cve_id=cve_id,
                        source="nvd",
                        severity=severity,
                        cvss_score=cvss_score,
                        summary=summary,
                        fixed_version=None,
                        references=refs[:5],
                    )
                )
            return matches
        except Exception as exc:
            ctx.logger.debug("NVD CPE fallback error for %s: %s", cpe_name, exc)
            return []

    def _emit_vuln_finding(
            self, result: AnalysisResult, comp: Component, match: VulnerabilityMatch
    ) -> None:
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
