# src/firmware_analyzer/adapters/analyzers/yara_scanner.py
from __future__ import annotations

from pathlib import Path
from typing import Any

from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.domain.models import (
    AnalysisResult,
    Finding,
    FindingCategory,
    Severity,
)

DEFAULT_YARA_DIR = Path(__file__).resolve().parents[2] / "rules" / "yara"

BUILTIN_YARA_RULES = """
rule Embedded_PEM_Private_Key {
    meta:
        description = "Detected PEM-encoded private key block inside firmware"
        severity = "CRITICAL"
        category = "CRYPTO"
    strings:
        $rsa = "-----BEGIN RSA PRIVATE KEY-----"
        $ec  = "-----BEGIN EC PRIVATE KEY-----"
        $pk  = "-----BEGIN PRIVATE KEY-----"
        $ssh = "-----BEGIN OPENSSH PRIVATE KEY-----"
    condition:
        any of them
}

rule Hardcoded_Telnet_Backdoor_String {
    meta:
        description = "Detected telnetd invocation string that may expose an unauthenticated shell"
        severity = "HIGH"
        category = "GENERAL"
    strings:
        $t1 = "/usr/sbin/telnetd" ascii
        $t2 = "telnetd -l /bin/sh" ascii
        $t3 = "telnetd -l /bin/ash" ascii
    condition:
        any of them
}

rule Embedded_X509_Certificate {
    meta:
        description = "Detected embedded X.509 PEM certificate bundle"
        severity = "INFO"
        category = "CRYPTO"
    strings:
        $cert = "-----BEGIN CERTIFICATE-----"
    condition:
        $cert
}
"""


class YaraScannerAnalyzer:
    name = "yara_scanner"
    weight = 15

    def __init__(
            self,
            rules_dirs: list[Path] | None = None,
            max_file_bytes: int = 25 * 1024 * 1024,
            max_findings: int = 200,
    ) -> None:
        self.rules_dirs = rules_dirs or [DEFAULT_YARA_DIR, Path("/app/configs/yara")]
        self.max_file_bytes = max_file_bytes
        self.max_findings = max_findings

    def is_enabled(self, ctx: AnalysisContext) -> bool:
        return ctx.config.analyzers.yara

    def run(self, ctx: AnalysisContext, result: AnalysisResult) -> None:
        if not ctx.extracted_dir.exists():
            return

        try:
            import yara  # type: ignore[import-untyped]
        except ImportError:
            ctx.logger.warning("YARA analyzer enabled in config, but yara-python is not installed")
            result.step_errors["yara_scanner"] = "yara-python package not installed"
            return

        compiled_rules = self._compile_rules(yara, ctx)
        if compiled_rules is None:
            return

        emitted = 0
        for item in sorted(ctx.extracted_dir.rglob("*")):
            if emitted >= self.max_findings:
                break
            if not item.is_file() or item.is_symlink():
                continue
            try:
                if item.stat().st_size == 0 or item.stat().st_size > self.max_file_bytes:
                    continue
                matches = compiled_rules.match(filepath=str(item), timeout=10)
            except Exception as exc:
                ctx.logger.debug("YARA scan skipped for '%s': %s", item.name, exc)
                continue

            rel_path = str(item.relative_to(ctx.extracted_dir))
            for match in matches:
                if emitted >= self.max_findings:
                    break
                meta: dict[str, Any] = getattr(match, "meta", {}) or {}
                sev_raw = str(meta.get("severity", "MEDIUM")).upper()
                cat_raw = str(meta.get("category", "YARA")).upper()

                severity = Severity(sev_raw) if sev_raw in Severity.__members__ else Severity.MEDIUM
                category = (
                    FindingCategory(cat_raw)
                    if cat_raw in FindingCategory.__members__
                    else FindingCategory.YARA
                )

                result.findings.append(
                    Finding(
                        id=f"YARA-{match.rule}-{emitted + 1:04d}",
                        title=f"YARA Match: {match.rule}",
                        category=category,
                        severity=severity,
                        description=str(
                            meta.get("description", f"Matched YARA rule '{match.rule}'.")
                        ),
                        file_path=rel_path,
                        metadata={
                            "rule": match.rule,
                            "namespace": getattr(match, "namespace", "default"),
                            "tags": list(getattr(match, "tags", [])),
                        },
                    )
                )
                emitted += 1

    def _compile_rules(self, yara_mod: Any, ctx: AnalysisContext) -> Any | None:
        rule_files: dict[str, str] = {}
        for directory in self.rules_dirs:
            if not directory.exists() or not directory.is_dir():
                continue
            for yar_path in sorted(directory.rglob("*")):
                if yar_path.is_file() and yar_path.suffix.lower() in {".yar", ".yara"}:
                    ns = f"{directory.name}_{yar_path.stem}"
                    rule_files[ns] = str(yar_path)

        if not rule_files:
            ctx.logger.info("No external .yar/.yara files found; compiling built-in firmware YARA rules")
            return yara_mod.compile(source=BUILTIN_YARA_RULES)

        return yara_mod.compile(filepaths=rule_files)
