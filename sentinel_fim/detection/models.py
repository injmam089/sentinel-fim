"""Domain models for Sentinel FIM file change detection (Phase 4)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from sentinel_fim.core.models import ScanError


class DetectionEventType(StrEnum):
    """Supported file change detection classifications."""

    UNCHANGED = "unchanged"
    MODIFIED = "modified"
    DELETED = "deleted"
    CREATED = "created"
    LIKELY_RENAMED = "likely_renamed"
    RENAME_CANDIDATE = "rename_candidate"
    INCONCLUSIVE = "inconclusive"


class DetectionSeverity(StrEnum):
    """Neutral operational triage levels (never claiming confirmed attack)."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"


@dataclass(frozen=True, slots=True)
class DetectionEvent:
    """Structured detection event emitted by :class:`ChangeDetectionEngine`."""

    event_id: str
    event_type: DetectionEventType
    file_path: str
    previous_hash: str | None
    current_hash: str | None
    previous_size: int | None
    current_size: int | None
    detection_timestamp: str
    severity: DetectionSeverity
    verification_status: str
    previous_path: str | None = None
    root_path: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the detection event to JSON-compatible primitives."""
        return {
            "event_id": self.event_id,
            "event_type": str(self.event_type),
            "file_path": self.file_path,
            "previous_path": self.previous_path,
            "root_path": self.root_path,
            "previous_hash": self.previous_hash,
            "current_hash": self.current_hash,
            "previous_size": self.previous_size,
            "current_size": self.current_size,
            "detection_timestamp": self.detection_timestamp,
            "severity": str(self.severity),
            "verification_status": self.verification_status,
            "details": dict(self.details),
        }


@dataclass(slots=True)
class DetectionStatistics:
    """Internally consistent detection counts produced from baseline vs scan."""

    total_baseline_entries: int = 0
    total_scanned_files: int = 0
    unchanged_files: int = 0
    modified_files: int = 0
    deleted_files: int = 0
    created_files: int = 0
    likely_renamed_files: int = 0
    ambiguous_rename_candidates: int = 0
    inconclusive_files: int = 0
    inconclusive_baseline_entries: int = 0
    scan_errors: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize statistics to JSON-compatible primitives."""
        return asdict(self)


@dataclass(slots=True)
class DetectionReport:
    """Complete structured output from comparing a scan against a verified baseline."""

    run_id: str
    detection_timestamp: str
    baseline_path: str
    baseline_version: int
    baseline_schema_version: str
    events: list[DetectionEvent]
    statistics: DetectionStatistics
    scan_errors: list[ScanError] = field(default_factory=list)

    @property
    def change_events(self) -> list[DetectionEvent]:
        """Return all non-UNCHANGED events (changes, candidates, inconclusive)."""
        return [
            event
            for event in self.events
            if event.event_type != DetectionEventType.UNCHANGED
        ]

    @property
    def has_findings(self) -> bool:
        """Return True if any non-UNCHANGED events or scan errors occurred."""
        return bool(self.change_events) or self.statistics.scan_errors > 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete detection report to JSON-compatible primitives."""
        return {
            "run_id": self.run_id,
            "detection_timestamp": self.detection_timestamp,
            "baseline_path": self.baseline_path,
            "baseline_version": self.baseline_version,
            "baseline_schema_version": self.baseline_schema_version,
            "statistics": self.statistics.to_dict(),
            "events": [event.to_dict() for event in self.events],
            "scan_errors": [err.to_dict() for err in self.scan_errors],
        }
