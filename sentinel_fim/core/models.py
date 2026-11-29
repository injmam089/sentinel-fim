"""Core file metadata and scan result domain models."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class FileMetadata:
    """Metadata and SHA-256 fingerprint for a single scanned regular file.

    Only filesystem metadata and the cryptographic digest are recorded; file
    contents are never retained.
    """

    absolute_path: str
    relative_path: str
    root_path: str
    size_bytes: int
    modified_timestamp: float
    modified_iso: str
    sha256: str
    file_type: str
    extension: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


@dataclass(frozen=True, slots=True)
class ScanError:
    """Non-fatal error or security boundary violation encountered during a scan."""

    path: str
    status: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


@dataclass(slots=True)
class ScanStatistics:
    """Aggregate counters and timing metrics collected during a directory scan."""

    roots_configured: int = 0
    roots_scanned: int = 0
    directories_visited: int = 0
    directories_excluded: int = 0
    files_discovered: int = 0
    files_hashed: int = 0
    files_excluded: int = 0
    symlinks_skipped: int = 0
    duplicates_skipped: int = 0
    boundary_violations: int = 0
    errors_count: int = 0
    total_bytes_hashed: int = 0
    duration_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return asdict(self)


@dataclass(slots=True)
class ScanResult:
    """Complete structured output from a Sentinel FIM filesystem scan."""

    files: list[FileMetadata]
    errors: list[ScanError]
    statistics: ScanStatistics
    started_at: str
    completed_at: str
    roots: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "roots": list(self.roots),
            "statistics": self.statistics.to_dict(),
            "files": [item.to_dict() for item in self.files],
            "errors": [err.to_dict() for err in self.errors],
        }
