# src/firmware_analyzer/common/subprocess_runner.py
from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

from firmware_analyzer.common.errors import SubprocessTimeoutError


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


def run_command(
        cmd: list[str],
        *,
        cwd: Path | None = None,
        timeout: int = 60,
        max_output_bytes: int = 2_000_000,
        env: dict[str, str] | None = None,
) -> CommandResult:
    """Execute an external tool safely without shell=True and with bounded output."""
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            timeout=timeout,
            shell=False,
            env=env,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise SubprocessTimeoutError(
            f"Command timed out after {timeout}s: {' '.join(cmd)}"
        ) from exc

    stdout = proc.stdout[:max_output_bytes].decode("utf-8", errors="replace")
    stderr = proc.stderr[:max_output_bytes].decode("utf-8", errors="replace")
    return CommandResult(returncode=proc.returncode, stdout=stdout, stderr=stderr)
