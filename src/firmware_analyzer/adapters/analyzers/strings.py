# src/firmware_analyzer/adapters/analyzers/strings.py
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.domain.models import AnalysisResult, Finding, FindingCategory, Severity

PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{6,}")
DEFAULT_RULES_PATH = Path(__file__).resolve().parents[2] / "rules" / "strings_rules.yml"


@dataclass(frozen=True)
class StringRule:
    id: str
    title: str
    category: FindingCategory
    severity: Severity
    regex: re.Pattern[str]
    redact: bool
    description: str
    remediation: str | None = None


BUILTIN_FALLBACK_RULES: list[StringRule] = [
    StringRule(
        id="STR-PRIVKEY",
        title="Embedded Private Key Material",
        category=FindingCategory.CRYPTO,
        severity=Severity.CRITICAL,
        regex=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        redact=False,
        description="A PEM-encoded private key was embedded inside the firmware image.",
        remediation="Remove static private keys from firmware builds and provision unique device keys at manufacturing.",
    ),
    StringRule(
        id="STR-AWSKEY",
        title="Hardcoded AWS Access Key ID",
        category=FindingCategory.SECRET,
        severity=Severity.HIGH,
        regex=re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        redact=True,
        description="Potential AWS IAM Access Key ID found in firmware strings.",
        remediation="Rotate the exposed IAM credential and use short-lived device certificates.",
    ),
    StringRule(
        id="STR-CRED",
        title="Potential Hardcoded Password or Secret",
        category=FindingCategory.SECRET,
        severity=Severity.HIGH,
        regex=re.compile(
            r"(?i)(?:password|passwd|pwd|api_key|apikey|secret_key|mqtt_pass|wifi_pass)\s*[:=]\s*['\"]?([^\s'\";]{4,64})"
        ),
        redact=True,
        description="Hardcoded credential or secret assignment detected in firmware strings.",
        remediation="Avoid storing default or static passwords in firmware images.",
    ),
    StringRule(
        id="STR-INSECURE-URL",
        title="Insecure Cleartext Network Endpoint (HTTP / FTP / Telnet)",
        category=FindingCategory.GENERAL,
        severity=Severity.LOW,
        regex=re.compile(r"\b(?:http|ftp|telnet)://[a-zA-Z0-9.-]+(?::\d+)?(?:/[^\s'\"<>]*)?"),
        redact=False,
        description="Cleartext network endpoint referenced in firmware binary or configuration.",
        remediation="Use TLS-encrypted endpoints (HTTPS, FTPS, SSH) for OTA updates and telemetry.",
    ),
]


def redact_evidence(value: str, visible_chars: int = 4) -> str:
    """Mask the middle of sensitive strings while preserving prefix/suffix context."""
    cleaned = value.strip()
    if len(cleaned) <= visible_chars * 2:
        return "*" * len(cleaned)
    return f"{cleaned[:visible_chars]}{'*' * min(12, len(cleaned) - visible_chars * 2)}{cleaned[-visible_chars:]}"


class StringsAnalyzer:
    name = "strings_analyzer"
    weight = 20

    def __init__(self, rules_path: Path = DEFAULT_RULES_PATH, max_findings: int = 250) -> None:
        self.rules_path = rules_path
        self.max_findings = max_findings

    def is_enabled(self, ctx: AnalysisContext) -> bool:
        return ctx.config.analyzers.strings

    def run(self, ctx: AnalysisContext, result: AnalysisResult) -> None:
        if not ctx.extracted_dir.exists():
            return

        rules = self._load_rules()
        if not rules:
            return

        seen_dedup_keys: set[tuple[str, str, str]] = set()
        emitted = 0

        for item in sorted(ctx.extracted_dir.rglob("*")):
            if emitted >= self.max_findings:
                break
            if not item.is_file() or item.is_symlink():
                continue
            if item.stat().st_size > 25 * 1024 * 1024:
                continue

            rel_path = str(item.relative_to(ctx.extracted_dir))
            for line_no, text_line in self._iter_strings(item):
                if emitted >= self.max_findings:
                    break
                for rule in rules:
                    match = rule.regex.search(text_line)
                    if not match:
                        continue

                    raw_match = match.group(0)
                    dedup_key = (rule.id, rel_path, raw_match)
                    if dedup_key in seen_dedup_keys:
                        continue
                    seen_dedup_keys.add(dedup_key)

                    evidence = (
                        redact_evidence(raw_match)
                        if (rule.redact and ctx.config.analyzers.redact_secrets)
                        else raw_match[:200]
                    )

                    result.findings.append(
                        Finding(
                            id=f"{rule.id}-{emitted + 1:04d}",
                            title=rule.title,
                            category=rule.category,
                            severity=rule.severity,
                            description=rule.description,
                            file_path=rel_path,
                            line_number=line_no,
                            evidence=evidence,
                            remediation=rule.remediation,
                        )
                    )
                    emitted += 1

    def _load_rules(self) -> list[StringRule]:
        if not self.rules_path.exists():
            return BUILTIN_FALLBACK_RULES
        raw: dict[str, Any] = yaml.safe_load(self.rules_path.read_text(encoding="utf-8")) or {}
        loaded: list[StringRule] = []
        for entry in raw.get("rules", []):
            cat_raw = str(entry.get("category", "GENERAL")).upper()
            category = (
                FindingCategory(cat_raw)
                if cat_raw in FindingCategory.__members__
                else FindingCategory.GENERAL
            )
            sev_raw = str(entry.get("severity", "INFO")).upper()
            severity = Severity(sev_raw) if sev_raw in Severity.__members__ else Severity.INFO
            loaded.append(
                StringRule(
                    id=entry["id"],
                    title=entry["title"],
                    category=category,
                    severity=severity,
                    regex=re.compile(entry["pattern"]),
                    redact=bool(entry.get("redact", False)),
                    description=entry.get("description", ""),
                    remediation=entry.get("remediation"),
                )
            )
        return loaded or BUILTIN_FALLBACK_RULES

    def _iter_strings(self, path: Path) -> list[tuple[int | None, str]]:
        """Extract printable lines from text files or printable ASCII sequences from binaries."""
        try:
            raw_bytes = path.read_bytes()
        except OSError:
            return []

        if b"\x00" not in raw_bytes[:4096]:
            text = raw_bytes.decode("utf-8", errors="replace")
            return [(idx, line) for idx, line in enumerate(text.splitlines(), start=1) if len(line) >= 6]

        return [
            (None, m.group(0).decode("ascii", errors="ignore"))
            for m in PRINTABLE_RE.finditer(raw_bytes)
        ]
