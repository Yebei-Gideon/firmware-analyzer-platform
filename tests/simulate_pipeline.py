# tests/simulate_pipeline.py
from __future__ import annotations

import json
import re
import shutil
import sys
from pathlib import Path

from firmware_analyzer.application.context import AnalysisContext
from firmware_analyzer.application.pipeline import build_default_engine
from firmware_analyzer.domain.config import AnalysisConfig


def run_simulation(sample_bin: Path, work_root: Path) -> None:
    run_id = f"sim-{sample_bin.stem}"
    run_dir = work_root / "runs" / run_id

    if run_dir.exists():
        shutil.rmtree(run_dir)

    # 1. Stage firmware binary just like POST /v1/analyses
    input_bin = run_dir / "inputs" / "firmware.bin"
    input_bin.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(sample_bin, input_bin)

    (run_dir / "run.json").write_text(
        json.dumps({"run_id": run_id, "filename": sample_bin.name, "status": "QUEUED"}, indent=2)
    )

    # 2. Load defaults.yml and execute the full pipeline locally (no Redis/S3 needed)
    repo_root = Path(__file__).resolve().parents[1]
    cfg_path = repo_root / "configs" / "defaults.yml"
    cfg = AnalysisConfig.from_yaml(cfg_path) if cfg_path.exists() else AnalysisConfig()

    ctx = AnalysisContext(
        run_id=run_id,
        run_dir=run_dir,
        config=cfg,
        artifact_store=None,
    )

    result = build_default_engine().execute(ctx)

    # 3. Print summary of findings, SBOM components, nested vulnerabilities, and workspace files
    print(f"\n============================================================")
    print(f"Sample  : {sample_bin.name} ({sample_bin.stat().st_size:,} bytes)")
    print(f"Status  : {result.status} in {result.duration_seconds}s")
    print(f"Extract : {json.dumps(result.extraction_summary)}")

    print(f"\nFindings ({len(result.findings)}):")
    for f in result.findings:
        print(f"  - [{f.severity}] {f.id}: {f.title} | file={f.file_path} | evidence={f.evidence!r}")

    all_vulns = [
        (c, v)
        for c in result.components
        for v in c.vulnerabilities
    ]

    print(f"\nSBOM Components ({len(result.components)}):")
    for c in result.components:
        print(f"  - {c.name}@{c.version} ({c.purl}) [{len(c.vulnerabilities)} CVEs]")

    print(f"\nVulnerabilities ({len(all_vulns)}):")
    for c, v in all_vulns:
        print(f"  - {v.cve_id} ({c.name}@{c.version}) [{v.severity}]: {v.summary}")

    if result.step_errors:
        print(f"\nStep Errors: {result.step_errors}")

    # 4. Show candidate version-like strings inside the binary to tune SBOM regexes if needed
    raw = sample_bin.read_bytes()
    version_hits = sorted(
        {
            m.group(0).decode("ascii", errors="ignore")
            for m in re.finditer(rb"[A-Za-z][A-Za-z0-9_.-]{2,24}[/v\s:(-]+\d+\.\d+(?:\.\d+)?[a-z0-9.-]*", raw)
        }
    )
    if version_hits:
        print(f"\nCandidate Version Strings in Binary ({len(version_hits)}):")
        for hit in version_hits[:25]:
            print(f"  - {hit!r}")

    print(f"\nWorkspace Output ({run_dir.relative_to(repo_root)}):")
    for p in sorted(run_dir.rglob("*")):
        if p.is_file():
            print(f"  - {p.relative_to(run_dir)} ({p.stat().st_size:,} bytes)")


def main() -> None:
    tests_dir = Path(__file__).resolve().parent
    repo_root = tests_dir.parent
    work_root = repo_root / "test_work"

    if len(sys.argv) > 1:
        targets = [Path(arg).resolve() for arg in sys.argv[1:]]
    else:
        targets = [tests_dir / "tasmota-4M.bin", tests_dir / "tasmota-AD.bin"]

    for target in targets:
        if not target.is_file():
            print(f"Skipping missing sample: {target}")
            continue
        run_simulation(target, work_root)


if __name__ == "__main__":
    main()
