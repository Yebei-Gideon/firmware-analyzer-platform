# src/firmware_analyzer/common/errors.py
class FirmwareAnalyzerError(Exception):
    """Base exception for all platform errors."""


class PathTraversalError(FirmwareAnalyzerError):
    """Raised when an extracted path attempts to escape its target root."""


class QuotaExceededError(FirmwareAnalyzerError):
    """Raised when extracted output exceeds configured size or depth limits."""


class ExtractionError(FirmwareAnalyzerError):
    """Raised when a firmware container or filesystem fails to unpack."""


class SubprocessTimeoutError(FirmwareAnalyzerError):
    """Raised when an external analysis tool exceeds its wall-clock budget."""
