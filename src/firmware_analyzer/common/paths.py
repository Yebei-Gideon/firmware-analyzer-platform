# src/firmware_analyzer/common/paths.py
from __future__ import annotations

import os
from pathlib import Path
from firmware_analyzer.common.errors import PathTraversalError, QuotaExceededError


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
        try:
            if item.is_file() and not item.is_symlink():
                total += item.stat().st_size
        except OSError:
            continue
    return total


def sanitize_extracted_tree(root: Path, max_bytes: int) -> int:
    """
    Validate an extracted directory tree:
    1. Remove any symlinks whose resolved target escapes `root`.
    2. Remove special device files (FIFOs/sockets/block/char devices) if created.
    3. Enforce total extracted byte quota.
    Returns total validated byte size.
    """
    root_resolved = root.resolve()
    total_bytes = 0

    for current_root, dirs, files in os.walk(root_resolved, followlinks=False):
        current_path = Path(current_root)
        for entry_name in [*dirs, *files]:
            entry = current_path / entry_name
            try:
                if entry.is_symlink():
                    link_target = os.readlink(entry)
                    target_path = Path(link_target)
                    # Convert absolute firmware symlinks (e.g. /bin/busybox) relative to root
                    if target_path.is_absolute():
                        resolved_target = (root_resolved / target_path.relative_to("/")).resolve()
                    else:
                        resolved_target = (entry.parent / target_path).resolve()

                    if (
                            resolved_target != root_resolved
                            and root_resolved not in resolved_target.parents
                    ):
                        entry.unlink(missing_ok=True)
                    continue

                if entry.is_file():
                    total_bytes += entry.stat().st_size
                    if total_bytes > max_bytes:
                        raise QuotaExceededError(
                            f"Extracted size ({total_bytes} bytes) exceeded quota ({max_bytes} bytes)"
                        )
                elif not entry.is_dir():
                    # Remove FIFOs, sockets, or stray special nodes
                    entry.unlink(missing_ok=True)
            except QuotaExceededError:
                raise
            except OSError:
                continue

    return total_bytes
