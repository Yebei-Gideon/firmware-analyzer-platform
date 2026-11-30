# src/firmware_analyzer/common/paths.py
from pathlib import Path
from firmware_analyzer.common.errors import PathTraversalError


def safe_join(base_dir: Path, *unsafe_parts: str) -> Path:
    """Resolve a path inside base_dir and reject any Zip-Slip / traversal escape."""
    base_resolved = base_dir.resolve()
    candidate = (base_resolved / Path(*unsafe_parts)).resolve()
    if candidate != base_resolved and base_resolved not in candidate.parents:
        raise PathTraversalError(
            f"Path traversal detected: '{'/'.join(unsafe_parts)}' escapes '{base_resolved}'"
        )
    return candidate


def directory_size_bytes(root: Path) -> int:
    total = 0
    for item in root.rglob("*"):
        if item.is_file() and not item.is_symlink():
            total += item.stat().st_size
    return total
