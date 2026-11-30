# src/firmware_analyzer/adapters/analyzers/sbom.py
from __future__ import annotations

import re
from pathlib import Path

from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.common.subprocess_runner import run_command
from firmware_analyzer.domain.models import AnalysisResult, Component

# Generic binary version string signatures across embedded Linux, bootloaders, and RTOS/MCU firmware
BINARY_VERSION_PATTERNS: list[tuple[str, str, re.Pattern[bytes]]] = [
    ("openssl", "generic", re.compile(rb"OpenSSL\s+(\d+\.\d+\.\d+[a-z0-9-]*)", re.IGNORECASE)),
    ("busybox", "generic", re.compile(rb"BusyBox\s+v(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("dropbear", "generic", re.compile(rb"Dropbear\s+(?:sshd\s+)?v?(\d{4}\.\d+)", re.IGNORECASE)),
    ("dnsmasq", "generic", re.compile(rb"dnsmasq-(\d+\.\d+[a-z0-9]*)", re.IGNORECASE)),
    ("curl", "generic", re.compile(rb"curl[/\s](\d+\.\d+\.\d+)")),
    ("sqlite", "generic", re.compile(rb"SQLite\s+version\s+(\d+\.\d+\.\d+)")),
    ("lighttpd", "generic", re.compile(rb"lighttpd/(\d+\.\d+\.\d+)")),
    ("nginx", "generic", re.compile(rb"nginx/(\d+\.\d+\.\d+)")),
    ("linux", "Linux", re.compile(rb"Linux version (\d+\.\d+\.\d+)")),
    ("u-boot", "generic", re.compile(rb"U-Boot\s+(\d{4}\.\d+(?:-[a-zA-Z0-9._-]+)?)", re.IGNORECASE)),
    ("esp-idf", "generic", re.compile(rb"ESP-IDF\s+v?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    (
        "esp8266-rtos-sdk",
        "generic",
        re.compile(rb"ESP8266[_\s-](?:NONOS|RTOS)[_\s-]SDK[_\s-]*v?(\d+\.\d+\.\d+)", re.IGNORECASE),
    ),
    ("lwip", "generic", re.compile(rb"lwIP[/\s-]v?(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("bearssl", "generic", re.compile(rb"BearSSL[/\s-]v?(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("mbedtls", "generic", re.compile(rb"mbed\s*TLS\s+(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("freertos", "generic", re.compile(rb"FreeRTOS\s+v?(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("zephyr", "generic", re.compile(rb"Zephyr\s+(?:OS\s+)?v?(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("wolfssl", "generic", re.compile(rb"wolfSSL\s+v?(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("mosquitto", "generic", re.compile(rb"mosquitto\s+version\s+(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("wpa_supplicant", "generic", re.compile(rb"wpa_supplicant\s+v(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("hostapd", "generic", re.compile(rb"hostapd\s+v(\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ("iptables", "generic", re.compile(rb"iptables\s+v(\d+\.\d+\.\d+)", re.IGNORECASE)),
    ("zlib", "generic", re.compile(rb"deflate\s+(\d+\.\d+\.\d+)\s+Copyright")),
]


def _normalize_ver(ecosystem: str, version: str) -> str:
    ver = version.strip()
    if ecosystem in {"opkg", "dpkg"}:
        ver = re.sub(r"-\d+$", "", ver)
    return ver


def _build_purl(ecosystem: str, name: str, version: str) -> str:
    clean_name = name.strip().lower()
    clean_ver = version.strip()
    eco_map = {
        "opkg": "opkg",
        "dpkg": "deb",
        "apk": "apk",
        "rpm": "rpm",
        "Linux": "generic",
    }
    purl_type = eco_map.get(ecosystem, "generic")
    return f"pkg:{purl_type}/{clean_name}@{clean_ver}"


class SbomDiscoveryAnalyzer:
    name = "sbom_discovery"
    weight = 15

    def is_enabled(self, ctx: AnalysisContext) -> bool:
        return ctx.config.analyzers.sbom

    def run(self, ctx: AnalysisContext, result: AnalysisResult) -> None:
        if not ctx.extracted_dir.exists():
            return

        discovered: dict[tuple[str, str, str], Component] = {}
        authoritative_versions: set[tuple[str, str]] = set()

        def _add(comp: Component) -> None:
            norm_ver = _normalize_ver(comp.ecosystem, comp.version)
            pkg_key = (comp.name.lower(), norm_ver)

            if comp.ecosystem == "generic" and pkg_key in authoritative_versions:
                return

            key = (comp.ecosystem, comp.name.lower(), comp.version)
            if key not in discovered:
                discovered[key] = comp
                if comp.ecosystem in {"opkg", "dpkg", "apk", "rpm"}:
                    authoritative_versions.add(pkg_key)

        for item in sorted(ctx.extracted_dir.rglob("*")):
            if not item.is_file() or item.is_symlink():
                continue

            rel_path = str(item.relative_to(ctx.extracted_dir))
            norm_path = rel_path.replace("\\", "/")

            # 1. OpenWrt / Yocto opkg status
            if norm_path.endswith("usr/lib/opkg/status") or norm_path.endswith("var/lib/opkg/status"):
                for comp in self._parse_control_status(item, rel_path, ecosystem="opkg"):
                    _add(comp)

            # 2. Debian / Ubuntu dpkg status
            elif norm_path.endswith("var/lib/dpkg/status"):
                for comp in self._parse_control_status(item, rel_path, ecosystem="dpkg"):
                    _add(comp)

            # 3. Alpine Linux apk installed database
            elif norm_path.endswith("lib/apk/db/installed"):
                for comp in self._parse_apk_installed(item, rel_path):
                    _add(comp)

            # 4. RPM BerkeleyDB / SQLite database
            elif norm_path.endswith(("var/lib/rpm/Packages", "var/lib/rpm/rpmdb.sqlite")):
                for comp in self._parse_rpm_db(item, rel_path):
                    _add(comp)

            # 5. OS / Firmware distribution release files
            elif item.name in {"os-release", "openwrt_release"}:
                for comp in self._parse_os_release(item, rel_path):
                    _add(comp)

        # 6. Heuristic binary version strings across ELF and bare-metal/RTOS firmware images
        for comp in self._scan_binary_versions(ctx, result):
            _add(comp)

        result.components = sorted(
            discovered.values(), key=lambda c: (c.name.lower(), c.version)
        )

    def _parse_control_status(
            self, path: Path, rel_path: str, ecosystem: str
    ) -> list[Component]:
        """Parse RFC-822 style Package/Version stanzas used by opkg and dpkg."""
        text = path.read_text(encoding="utf-8", errors="replace")
        components: list[Component] = []
        current_pkg: str | None = None
        current_ver: str | None = None

        for raw_line in [*text.splitlines(), ""]:
            line = raw_line.strip()
            if not line:
                if current_pkg and current_ver:
                    components.append(
                        Component(
                            name=current_pkg,
                            version=current_ver,
                            ecosystem=ecosystem,
                            purl=_build_purl(ecosystem, current_pkg, current_ver),
                            source_file=rel_path,
                            confidence=1.0,
                        )
                    )
                current_pkg = None
                current_ver = None
                continue

            if line.startswith("Package:"):
                current_pkg = line.split(":", 1)[1].strip()
            elif line.startswith("Version:"):
                current_ver = line.split(":", 1)[1].strip()

        return components

    def _parse_apk_installed(self, path: Path, rel_path: str) -> list[Component]:
        """Parse Alpine Linux /lib/apk/db/installed (P:<pkg>, V:<ver> stanzas)."""
        text = path.read_text(encoding="utf-8", errors="replace")
        components: list[Component] = []
        current_pkg: str | None = None
        current_ver: str | None = None

        for raw_line in [*text.splitlines(), ""]:
            line = raw_line.strip()
            if not line:
                if current_pkg and current_ver:
                    components.append(
                        Component(
                            name=current_pkg,
                            version=current_ver,
                            ecosystem="apk",
                            purl=_build_purl("apk", current_pkg, current_ver),
                            source_file=rel_path,
                            confidence=1.0,
                        )
                    )
                current_pkg = None
                current_ver = None
                continue

            if line.startswith("P:"):
                current_pkg = line[2:].strip()
            elif line.startswith("V:"):
                current_ver = line[2:].strip()

        return components

    def _parse_rpm_db(self, db_file: Path, rel_path: str) -> list[Component]:
        """Query extracted RPM database directory if `rpm` CLI is present."""
        rpm_dir = db_file.parent
        res = run_command(
            ["rpm", "--dbpath", str(rpm_dir), "-qa", "--queryformat", "%{NAME}\t%{VERSION}-%{RELEASE}\n"],
            timeout=15,
        )
        if res.returncode != 0:
            return []

        components: list[Component] = []
        for line in res.stdout.splitlines():
            if "\t" not in line:
                continue
            name, version = line.split("\t", 1)
            components.append(
                Component(
                    name=name.strip(),
                    version=version.strip(),
                    ecosystem="rpm",
                    purl=_build_purl("rpm", name, version),
                    source_file=rel_path,
                    confidence=1.0,
                )
            )
        return components

    def _parse_os_release(self, path: Path, rel_path: str) -> list[Component]:
        kv: dict[str, str] = {}
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" not in line or line.lstrip().startswith("#"):
                continue
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip().strip('"').strip("'")

        distro_id = kv.get("ID") or kv.get("DISTRIB_ID")
        version_id = kv.get("VERSION_ID") or kv.get("DISTRIB_RELEASE")
        if distro_id and version_id:
            return [
                Component(
                    name=distro_id.lower(),
                    version=version_id,
                    ecosystem="generic",
                    purl=_build_purl("generic", distro_id, version_id),
                    source_file=rel_path,
                    confidence=0.95,
                )
            ]
        return []

    def _scan_binary_versions(
            self, ctx: AnalysisContext, result: AnalysisResult
    ) -> list[Component]:
        found: list[Component] = []
        candidate_paths: list[Path] = []

        if result.extracted_files:
            elf_paths = [
                ctx.extracted_dir / rec.relative_path
                for rec in result.extracted_files
                if rec.is_elf and not rec.is_symlink and rec.size_bytes <= 25 * 1024 * 1024
            ]
            if elf_paths:
                candidate_paths = elf_paths
            else:
                candidate_paths = [
                    ctx.extracted_dir / rec.relative_path
                    for rec in result.extracted_files
                    if not rec.is_symlink and rec.size_bytes <= 25 * 1024 * 1024
                ]
        else:
            candidate_paths = [
                p
                for p in ctx.extracted_dir.rglob("*")
                if p.is_file() and not p.is_symlink() and p.stat().st_size <= 25 * 1024 * 1024
            ]

        for bin_path in candidate_paths:
            try:
                blob = bin_path.read_bytes()
            except OSError:
                continue
            rel_path = str(bin_path.relative_to(ctx.extracted_dir))

            for pkg_name, ecosystem, regex in BINARY_VERSION_PATTERNS:
                match = regex.search(blob)
                if match:
                    raw_ver = next((g for g in match.groups() if g), b"")
                    version = raw_ver.decode("ascii", errors="ignore").strip()
                    if not version:
                        continue
                    found.append(
                        Component(
                            name=pkg_name,
                            version=version,
                            ecosystem=ecosystem,
                            purl=_build_purl(ecosystem, pkg_name, version),
                            source_file=rel_path,
                            confidence=0.75,
                        )
                    )
        return found
