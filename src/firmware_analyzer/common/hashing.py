# src/firmware_analyzer/common/hashing.py
import hashlib
import math
from collections import Counter
from pathlib import Path


def compute_file_hashes(path: Path, chunk_size: int = 65536) -> tuple[str, str]:
    """Return (sha256_hex, md5_hex) via streaming read."""
    sha256 = hashlib.sha256()
    md5 = hashlib.md5(usedforsecurity=False)
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(chunk_size), b""):
            sha256.update(chunk)
            md5.update(chunk)
    return sha256.hexdigest(), md5.hexdigest()


def compute_shannon_entropy(path: Path, sample_bytes: int = 524288) -> float:
    """Calculate Shannon entropy (0.0 - 8.0) over the first sample_bytes of a file."""
    with path.open("rb") as f:
        data = f.read(sample_bytes)
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = -sum((count / length) * math.log2(count / length) for count in counts.values())
    return round(entropy, 4)
