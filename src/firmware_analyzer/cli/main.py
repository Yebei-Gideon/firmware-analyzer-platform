import json
import shutil
import uuid
from pathlib import Path
import typer
from firmware_analyzer.application.engine import run_analysis_pipeline
from firmware_analyzer.common.config import get_settings

app = typer.Typer(name="fa", help="Firmware Analyzer CLI")


@app.command()
def analyze(firmware: Path) -> None:
    """Run local firmware analysis pipeline."""
    settings = get_settings()
    run_id = f"cli-{uuid.uuid4().hex[:12]}"
    input_dir = Path(settings.fa_runs_dir) / run_id / "inputs"
    input_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(firmware, input_dir / "firmware.bin")

    result = run_analysis_pipeline(run_id)
    typer.echo(json.dumps(result, indent=2))
