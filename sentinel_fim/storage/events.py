"""SQLite storage for Sentinel FIM detection runs, events, and monitoring sessions."""

from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from sentinel_fim.logging_config import get_logger
from sentinel_fim.storage.audit import (
    DatabaseIntegrityError,
    connect_sqlite,
    ensure_sqlite_integrity,
    safe_json_loads,
    validate_query_limit,
    validate_sqlite_path,
    verify_sqlite_integrity,
)

if TYPE_CHECKING:
    from sentinel_fim.alerts.engine import SecurityAlert
    from sentinel_fim.detection.models import DetectionReport

CURRENT_STORAGE_SCHEMA_VERSION = "2"

_LOGGER = get_logger("storage.events")


@dataclass(frozen=True, slots=True)
class DetectionRunRecord:
    """Summary metadata for a persisted detection scan run."""

    run_id: str
    timestamp: str
    baseline_path: str
    baseline_version: int
    total_baseline_entries: int
    total_scanned_files: int
    unchanged_files: int
    modified_files: int
    deleted_files: int
    created_files: int
    likely_renamed_files: int
    ambiguous_rename_candidates: int
    inconclusive_files: int
    scan_errors: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize run summary to JSON-compatible dictionary."""
        return asdict(self)


@dataclass(frozen=True, slots=True)
class StoredDetectionEvent:
    """Single detection event row retrieved from SQLite."""

    id: int
    run_id: str
    event_id: str
    event_type: str
    file_path: str
    previous_path: str | None
    previous_hash: str | None
    current_hash: str | None
    previous_size: int | None
    current_size: int | None
    detection_timestamp: str
    severity: str
    verification_status: str
    details: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Serialize stored event row to JSON-compatible dictionary."""
        return asdict(self)


@dataclass(frozen=True, slots=True)
class MonitoringSessionRecord:
    """Lifecycle summary for a real-time monitoring session."""

    session_id: str
    started_at: str
    stopped_at: str | None
    status: str
    monitored_roots: list[str]
    baseline_path: str
    scan_interval_seconds: float | None
    debounce_seconds: float
    events_received: int
    events_processed: int
    events_dropped: int
    scheduled_scans_completed: int
    errors_count: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize session record to JSON-compatible dictionary."""
        return asdict(self)


@dataclass(frozen=True, slots=True)
class MonitoringActivityRecord:
    """Single monitoring operational record (session, event processing, errors)."""

    id: int
    session_id: str
    timestamp: str
    record_type: str
    status: str
    path: str | None
    details: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Serialize monitoring activity record to JSON-compatible dictionary."""
        return asdict(self)


class DetectionEventStore:
    """Thread-safe SQLite persistence for detection runs, events, and monitoring logs."""

    def __init__(self, database_path: str | Path) -> None:
        self.database_path = validate_sqlite_path(database_path)
        self._lock = threading.RLock()

    def _connect(self, *, read_only: bool = False) -> sqlite3.Connection:
        return connect_sqlite(self.database_path, read_only=read_only)

    def verify_integrity(self, *, full: bool = False) -> tuple[bool, str]:
        """Verify SQLite physical integrity and schema compatibility read-only."""
        if not self.database_path.exists():
            return False, f"Event database not found: '{self.database_path}'."
        return verify_sqlite_integrity(
            self.database_path,
            expected_max_schema_version=int(CURRENT_STORAGE_SCHEMA_VERSION),
            full=full,
        )

    def _ensure_readable_integrity(self) -> None:
        ensure_sqlite_integrity(
            self.database_path,
            expected_max_schema_version=int(CURRENT_STORAGE_SCHEMA_VERSION),
        )

    def initialize(self) -> None:
        """Create detection and monitoring tables if not already present."""
        with self._lock:
            if self.database_path.exists():
                self._ensure_readable_integrity()
            self._create_tables()

    def _create_tables(self) -> None:
        with self._connect(read_only=False) as conn:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS detection_runs (
                    run_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    baseline_path TEXT NOT NULL,
                    baseline_version INTEGER NOT NULL,
                    total_baseline_entries INTEGER NOT NULL,
                    total_scanned_files INTEGER NOT NULL,
                    unchanged_files INTEGER NOT NULL,
                    modified_files INTEGER NOT NULL,
                    deleted_files INTEGER NOT NULL,
                    created_files INTEGER NOT NULL,
                    likely_renamed_files INTEGER NOT NULL,
                    ambiguous_rename_candidates INTEGER NOT NULL,
                    inconclusive_files INTEGER NOT NULL,
                    scan_errors INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS detection_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    event_id TEXT NOT NULL UNIQUE,
                    event_type TEXT NOT NULL,
                    file_path TEXT NOT NULL,
                    previous_path TEXT,
                    previous_hash TEXT,
                    current_hash TEXT,
                    previous_size INTEGER,
                    current_size INTEGER,
                    detection_timestamp TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    verification_status TEXT NOT NULL,
                    details_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_detection_events_run_id
                ON detection_events (run_id)
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_detection_events_timestamp
                ON detection_events (detection_timestamp)
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS monitoring_sessions (
                    session_id TEXT PRIMARY KEY,
                    started_at TEXT NOT NULL,
                    stopped_at TEXT,
                    status TEXT NOT NULL,
                    monitored_roots_json TEXT NOT NULL,
                    baseline_path TEXT NOT NULL,
                    scan_interval_seconds REAL,
                    debounce_seconds REAL NOT NULL,
                    events_received INTEGER NOT NULL DEFAULT 0,
                    events_processed INTEGER NOT NULL DEFAULT 0,
                    events_dropped INTEGER NOT NULL DEFAULT 0,
                    scheduled_scans_completed INTEGER NOT NULL DEFAULT 0,
                    errors_count INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS monitoring_activity (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    record_type TEXT NOT NULL,
                    status TEXT NOT NULL,
                    path TEXT,
                    details_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_monitoring_activity_session
                ON monitoring_activity (session_id)
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_monitoring_activity_timestamp
                ON monitoring_activity (timestamp)
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_detection_runs_timestamp
                ON detection_runs (timestamp)
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    event_id TEXT,
                    run_id TEXT,
                    session_id TEXT,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    primary_path TEXT NOT NULL,
                    affected_paths_json TEXT NOT NULL,
                    detection_timestamp TEXT NOT NULL,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    occurrence_count INTEGER NOT NULL,
                    previous_hash TEXT,
                    current_hash TEXT,
                    previous_size INTEGER,
                    current_size INTEGER,
                    explanation TEXT NOT NULL,
                    recommended_actions_json TEXT NOT NULL,
                    correlated_event_ids_json TEXT NOT NULL,
                    source_kind TEXT NOT NULL,
                    metadata_json TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                INSERT INTO schema_metadata (key, value)
                VALUES ('storage_schema_version', ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (CURRENT_STORAGE_SCHEMA_VERSION,),
            )
            conn.commit()

    def record_report(
        self,
        report: DetectionReport,
        *,
        include_unchanged: bool = False,
    ) -> int:
        """Persist a detection run summary and its events; returns stored event count."""
        stats = report.statistics
        events_to_store = (
            report.events
            if include_unchanged
            else [
                event
                for event in report.events
                if str(event.event_type) != "unchanged"
            ]
        )

        with self._lock:
            self.initialize()
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO detection_runs (
                        run_id, timestamp, baseline_path, baseline_version,
                        total_baseline_entries, total_scanned_files, unchanged_files,
                        modified_files, deleted_files, created_files,
                        likely_renamed_files, ambiguous_rename_candidates,
                        inconclusive_files, scan_errors
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        report.run_id,
                        report.detection_timestamp,
                        report.baseline_path,
                        report.baseline_version,
                        stats.total_baseline_entries,
                        stats.total_scanned_files,
                        stats.unchanged_files,
                        stats.modified_files,
                        stats.deleted_files,
                        stats.created_files,
                        stats.likely_renamed_files,
                        stats.ambiguous_rename_candidates,
                        stats.inconclusive_files,
                        stats.scan_errors,
                    ),
                )
                for event in events_to_store:
                    conn.execute(
                        """
                        INSERT INTO detection_events (
                            run_id, event_id, event_type, file_path, previous_path,
                            previous_hash, current_hash, previous_size, current_size,
                            detection_timestamp, severity, verification_status, details_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            report.run_id,
                            event.event_id,
                            str(event.event_type),
                            event.file_path,
                            event.previous_path,
                            event.previous_hash,
                            event.current_hash,
                            event.previous_size,
                            event.current_size,
                            event.detection_timestamp,
                            str(event.severity),
                            event.verification_status,
                            json.dumps(event.details, ensure_ascii=False),
                        ),
                    )
                conn.commit()

        _LOGGER.info(
            "Stored detection run=%s (%d events persisted)",
            report.run_id,
            len(events_to_store),
        )
        return len(events_to_store)

    def start_monitoring_session(
        self,
        *,
        session_id: str,
        monitored_roots: list[str],
        baseline_path: str | Path,
        scan_interval_seconds: float | None,
        debounce_seconds: float,
    ) -> MonitoringSessionRecord:
        """Record the start of a real-time monitoring session."""
        started_at = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self.initialize()
            with self._connect() as conn:
                conn.execute(
                    """
                    INSERT INTO monitoring_sessions (
                        session_id, started_at, stopped_at, status,
                        monitored_roots_json, baseline_path, scan_interval_seconds,
                        debounce_seconds
                    ) VALUES (?, ?, NULL, 'running', ?, ?, ?, ?)
                    """,
                    (
                        session_id,
                        started_at,
                        json.dumps(monitored_roots, ensure_ascii=False),
                        str(baseline_path),
                        scan_interval_seconds,
                        debounce_seconds,
                    ),
                )
                conn.commit()

        self.record_monitoring_activity(
            session_id=session_id,
            record_type="session_started",
            status="running",
            path=str(baseline_path),
            details={"monitored_roots": monitored_roots},
        )
        return MonitoringSessionRecord(
            session_id=session_id,
            started_at=started_at,
            stopped_at=None,
            status="running",
            monitored_roots=list(monitored_roots),
            baseline_path=str(baseline_path),
            scan_interval_seconds=scan_interval_seconds,
            debounce_seconds=debounce_seconds,
            events_received=0,
            events_processed=0,
            events_dropped=0,
            scheduled_scans_completed=0,
            errors_count=0,
        )

    def finish_monitoring_session(
        self,
        *,
        session_id: str,
        status: str = "stopped",
        events_received: int = 0,
        events_processed: int = 0,
        events_dropped: int = 0,
        scheduled_scans_completed: int = 0,
        errors_count: int = 0,
    ) -> None:
        """Update final counters and shutdown timestamp for a monitoring session."""
        stopped_at = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self.initialize()
            with self._connect() as conn:
                conn.execute(
                    """
                    UPDATE monitoring_sessions
                    SET stopped_at = ?,
                        status = ?,
                        events_received = ?,
                        events_processed = ?,
                        events_dropped = ?,
                        scheduled_scans_completed = ?,
                        errors_count = ?
                    WHERE session_id = ?
                    """,
                    (
                        stopped_at,
                        status,
                        events_received,
                        events_processed,
                        events_dropped,
                        scheduled_scans_completed,
                        errors_count,
                        session_id,
                    ),
                )
                conn.commit()

        self.record_monitoring_activity(
            session_id=session_id,
            record_type="session_stopped",
            status=status,
            path=None,
            details={
                "events_received": events_received,
                "events_processed": events_processed,
                "events_dropped": events_dropped,
                "scheduled_scans_completed": scheduled_scans_completed,
                "errors_count": errors_count,
            },
        )

    def record_monitoring_activity(
        self,
        *,
        session_id: str,
        record_type: str,
        status: str,
        path: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> MonitoringActivityRecord:
        """Persist an auditable monitoring event (processing, scheduled scan, error)."""
        timestamp = datetime.now(timezone.utc).isoformat()
        payload = details or {}
        with self._lock:
            self.initialize()
            with self._connect() as conn:
                cursor = conn.execute(
                    """
                    INSERT INTO monitoring_activity (
                        session_id, timestamp, record_type, status, path, details_json
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        session_id,
                        timestamp,
                        record_type,
                        status,
                        path,
                        json.dumps(payload, ensure_ascii=False),
                    ),
                )
                conn.commit()
                row_id = int(cursor.lastrowid or 0)

        return MonitoringActivityRecord(
            id=row_id,
            session_id=session_id,
            timestamp=timestamp,
            record_type=record_type,
            status=status,
            path=path,
            details=payload,
        )

    def list_runs(self, *, limit: int = 50) -> list[DetectionRunRecord]:
        """Return recent detection run summaries ordered newest-first."""
        with self._lock:
            if not self.database_path.exists():
                return []
            self.initialize()
            with self._connect() as conn:
                rows = conn.execute(
                    """
                    SELECT * FROM detection_runs
                    ORDER BY timestamp DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()

        return [
            DetectionRunRecord(
                run_id=str(row["run_id"]),
                timestamp=str(row["timestamp"]),
                baseline_path=str(row["baseline_path"]),
                baseline_version=int(row["baseline_version"]),
                total_baseline_entries=int(row["total_baseline_entries"]),
                total_scanned_files=int(row["total_scanned_files"]),
                unchanged_files=int(row["unchanged_files"]),
                modified_files=int(row["modified_files"]),
                deleted_files=int(row["deleted_files"]),
                created_files=int(row["created_files"]),
                likely_renamed_files=int(row["likely_renamed_files"]),
                ambiguous_rename_candidates=int(row["ambiguous_rename_candidates"]),
                inconclusive_files=int(row["inconclusive_files"]),
                scan_errors=int(row["scan_errors"]),
            )
            for row in rows
        ]

    def list_events(
        self,
        *,
        run_id: str | None = None,
        limit: int = 200,
    ) -> list[StoredDetectionEvent]:
        """Return persisted detection events ordered newest-first."""
        with self._lock:
            if not self.database_path.exists():
                return []
            self.initialize()
            with self._connect() as conn:
                if run_id is not None:
                    rows = conn.execute(
                        """
                        SELECT * FROM detection_events
                        WHERE run_id = ?
                        ORDER BY id ASC
                        LIMIT ?
                        """,
                        (run_id, limit),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT * FROM detection_events
                        ORDER BY id DESC
                        LIMIT ?
                        """,
                        (limit,),
                    ).fetchall()

        return [
            StoredDetectionEvent(
                id=int(row["id"]),
                run_id=str(row["run_id"]),
                event_id=str(row["event_id"]),
                event_type=str(row["event_type"]),
                file_path=str(row["file_path"]),
                previous_path=(
                    str(row["previous_path"]) if row["previous_path"] is not None else None
                ),
                previous_hash=(
                    str(row["previous_hash"]) if row["previous_hash"] is not None else None
                ),
                current_hash=(
                    str(row["current_hash"]) if row["current_hash"] is not None else None
                ),
                previous_size=(
                    int(row["previous_size"]) if row["previous_size"] is not None else None
                ),
                current_size=(
                    int(row["current_size"]) if row["current_size"] is not None else None
                ),
                detection_timestamp=str(row["detection_timestamp"]),
                severity=str(row["severity"]),
                verification_status=str(row["verification_status"]),
                details=json.loads(str(row["details_json"])),
            )
            for row in rows
        ]

    def list_monitoring_sessions(self, *, limit: int = 50) -> list[MonitoringSessionRecord]:
        """Return recent monitoring sessions ordered newest-first."""
        with self._lock:
            if not self.database_path.exists():
                return []
            self.initialize()
            with self._connect() as conn:
                rows = conn.execute(
                    """
                    SELECT * FROM monitoring_sessions
                    ORDER BY started_at DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()

        return [
            MonitoringSessionRecord(
                session_id=str(row["session_id"]),
                started_at=str(row["started_at"]),
                stopped_at=str(row["stopped_at"]) if row["stopped_at"] is not None else None,
                status=str(row["status"]),
                monitored_roots=json.loads(str(row["monitored_roots_json"])),
                baseline_path=str(row["baseline_path"]),
                scan_interval_seconds=(
                    float(row["scan_interval_seconds"])
                    if row["scan_interval_seconds"] is not None
                    else None
                ),
                debounce_seconds=float(row["debounce_seconds"]),
                events_received=int(row["events_received"]),
                events_processed=int(row["events_processed"]),
                events_dropped=int(row["events_dropped"]),
                scheduled_scans_completed=int(row["scheduled_scans_completed"]),
                errors_count=int(row["errors_count"]),
            )
            for row in rows
        ]

    def list_monitoring_activity(
        self,
        *,
        session_id: str | None = None,
        limit: int = 200,
    ) -> list[MonitoringActivityRecord]:
        """Return persisted monitoring activity records."""
        validated_limit = validate_query_limit(limit)
        with self._lock:
            if not self.database_path.exists():
                return []
            self._ensure_readable_integrity()
            with self._connect(read_only=True) as conn:
                if not self._table_exists(conn, "monitoring_activity"):
                    return []
                if session_id is not None:
                    rows = conn.execute(
                        """
                        SELECT * FROM monitoring_activity
                        WHERE session_id = ?
                        ORDER BY id ASC
                        LIMIT ?
                        """,
                        (session_id, validated_limit),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """
                        SELECT * FROM monitoring_activity
                        ORDER BY id DESC
                        LIMIT ?
                        """,
                        (validated_limit,),
                    ).fetchall()

        return [
            MonitoringActivityRecord(
                id=int(row["id"]),
                session_id=str(row["session_id"]),
                timestamp=str(row["timestamp"]),
                record_type=str(row["record_type"]),
                status=str(row["status"]),
                path=str(row["path"]) if row["path"] is not None else None,
                details=safe_json_loads(str(row["details_json"]), expected_type=dict),
            )
            for row in rows
        ]

    def get_schema_version(self) -> str | None:
        """Return the recorded storage schema version, or None if uninitialized."""
        if not self.database_path.exists():
            return None
        with self._lock, self._connect(read_only=True) as conn:
            has_table = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_metadata'"
            ).fetchone()
            if has_table is None:
                return None
            row = conn.execute(
                "SELECT value FROM schema_metadata WHERE key = 'storage_schema_version'"
            ).fetchone()
            return str(row["value"]) if row is not None else None

    def _table_exists(self, conn: sqlite3.Connection, table_name: str) -> bool:
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
            (table_name,),
        ).fetchone()
        return row is not None

    def query_runs(
        self,
        *,
        since: str | None = None,
        until: str | None = None,
        limit: int = 500,
    ) -> list[DetectionRunRecord]:
        """Read-only parameterized query of detection runs."""
        validated_limit = validate_query_limit(limit)
        if not self.database_path.exists():
            return []
        clauses: list[str] = []
        params: list[Any] = []
        if since is not None:
            clauses.append("timestamp >= ?")
            params.append(since)
        if until is not None:
            clauses.append("timestamp <= ?")
            params.append(until)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM detection_runs {where_sql} ORDER BY timestamp DESC LIMIT ?"
        params.append(validated_limit)

        with self._lock:
            self._ensure_readable_integrity()
            with self._connect(read_only=True) as conn:
                if not self._table_exists(conn, "detection_runs"):
                    return []
                rows = conn.execute(sql, tuple(params)).fetchall()

        return [
            DetectionRunRecord(
                run_id=str(row["run_id"]),
                timestamp=str(row["timestamp"]),
                baseline_path=str(row["baseline_path"]),
                baseline_version=int(row["baseline_version"]),
                total_baseline_entries=int(row["total_baseline_entries"]),
                total_scanned_files=int(row["total_scanned_files"]),
                unchanged_files=int(row["unchanged_files"]),
                modified_files=int(row["modified_files"]),
                deleted_files=int(row["deleted_files"]),
                created_files=int(row["created_files"]),
                likely_renamed_files=int(row["likely_renamed_files"]),
                ambiguous_rename_candidates=int(row["ambiguous_rename_candidates"]),
                inconclusive_files=int(row["inconclusive_files"]),
                scan_errors=int(row["scan_errors"]),
            )
            for row in rows
        ]

    def query_events(
        self,
        *,
        since: str | None = None,
        until: str | None = None,
        event_types: tuple[str, ...] | None = None,
        run_id: str | None = None,
        limit: int = 1000,
    ) -> list[StoredDetectionEvent]:
        """Read-only parameterized query of stored detection events."""
        validated_limit = validate_query_limit(limit)
        if not self.database_path.exists():
            return []
        clauses: list[str] = []
        params: list[Any] = []
        if since is not None:
            clauses.append("detection_timestamp >= ?")
            params.append(since)
        if until is not None:
            clauses.append("detection_timestamp <= ?")
            params.append(until)
        if run_id is not None:
            clauses.append("run_id = ?")
            params.append(run_id)
        if event_types:
            placeholders = ", ".join("?" for _ in event_types)
            clauses.append(f"LOWER(event_type) IN ({placeholders})")
            params.extend(item.lower() for item in event_types)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM detection_events {where_sql} ORDER BY id DESC LIMIT ?"
        params.append(validated_limit)

        with self._lock:
            self._ensure_readable_integrity()
            with self._connect(read_only=True) as conn:
                if not self._table_exists(conn, "detection_events"):
                    return []
                rows = conn.execute(sql, tuple(params)).fetchall()

        results: list[StoredDetectionEvent] = []
        for row in rows:
            try:
                details_obj = json.loads(str(row["details_json"]))
                if not isinstance(details_obj, dict):
                    details_obj = {"raw_details": details_obj}
            except json.JSONDecodeError:
                details_obj = {"malformed_details_json": str(row["details_json"])}
            results.append(
                StoredDetectionEvent(
                    id=int(row["id"]),
                    run_id=str(row["run_id"]),
                    event_id=str(row["event_id"]),
                    event_type=str(row["event_type"]),
                    file_path=str(row["file_path"]),
                    previous_path=(
                        str(row["previous_path"]) if row["previous_path"] is not None else None
                    ),
                    previous_hash=(
                        str(row["previous_hash"]) if row["previous_hash"] is not None else None
                    ),
                    current_hash=(
                        str(row["current_hash"]) if row["current_hash"] is not None else None
                    ),
                    previous_size=(
                        int(row["previous_size"]) if row["previous_size"] is not None else None
                    ),
                    current_size=(
                        int(row["current_size"]) if row["current_size"] is not None else None
                    ),
                    detection_timestamp=str(row["detection_timestamp"]),
                    severity=str(row["severity"]),
                    verification_status=str(row["verification_status"]),
                    details=details_obj,
                )
            )
        return results

    def query_monitoring_sessions(
        self,
        *,
        since: str | None = None,
        until: str | None = None,
        limit: int = 500,
    ) -> list[MonitoringSessionRecord]:
        """Read-only parameterized query of monitoring sessions."""
        validated_limit = validate_query_limit(limit)
        if not self.database_path.exists():
            return []
        clauses: list[str] = []
        params: list[Any] = []
        if since is not None:
            clauses.append("started_at >= ?")
            params.append(since)
        if until is not None:
            clauses.append("started_at <= ?")
            params.append(until)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM monitoring_sessions {where_sql} ORDER BY started_at DESC LIMIT ?"
        params.append(validated_limit)

        with self._lock:
            self._ensure_readable_integrity()
            with self._connect(read_only=True) as conn:
                if not self._table_exists(conn, "monitoring_sessions"):
                    return []
                rows = conn.execute(sql, tuple(params)).fetchall()

        sessions: list[MonitoringSessionRecord] = []
        for row in rows:
            try:
                roots = json.loads(str(row["monitored_roots_json"]))
                if not isinstance(roots, list):
                    roots = []
            except json.JSONDecodeError:
                roots = []
            sessions.append(
                MonitoringSessionRecord(
                    session_id=str(row["session_id"]),
                    started_at=str(row["started_at"]),
                    stopped_at=str(row["stopped_at"]) if row["stopped_at"] is not None else None,
                    status=str(row["status"]),
                    monitored_roots=[str(r) for r in roots],
                    baseline_path=str(row["baseline_path"]),
                    scan_interval_seconds=(
                        float(row["scan_interval_seconds"])
                        if row["scan_interval_seconds"] is not None
                        else None
                    ),
                    debounce_seconds=float(row["debounce_seconds"]),
                    events_received=int(row["events_received"]),
                    events_processed=int(row["events_processed"]),
                    events_dropped=int(row["events_dropped"]),
                    scheduled_scans_completed=int(row["scheduled_scans_completed"]),
                    errors_count=int(row["errors_count"]),
                )
            )
        return sessions

    def query_monitoring_activity(
        self,
        *,
        since: str | None = None,
        until: str | None = None,
        record_types: tuple[str, ...] | None = None,
        session_id: str | None = None,
        limit: int = 1000,
    ) -> list[MonitoringActivityRecord]:
        """Read-only parameterized query of monitoring activity records."""
        validated_limit = validate_query_limit(limit)
        if not self.database_path.exists():
            return []
        clauses: list[str] = []
        params: list[Any] = []
        if since is not None:
            clauses.append("timestamp >= ?")
            params.append(since)
        if until is not None:
            clauses.append("timestamp <= ?")
            params.append(until)
        if session_id is not None:
            clauses.append("session_id = ?")
            params.append(session_id)
        if record_types:
            placeholders = ", ".join("?" for _ in record_types)
            clauses.append(f"record_type IN ({placeholders})")
            params.extend(record_types)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM monitoring_activity {where_sql} ORDER BY id DESC LIMIT ?"
        params.append(validated_limit)

        with self._lock:
            self._ensure_readable_integrity()
            with self._connect(read_only=True) as conn:
                if not self._table_exists(conn, "monitoring_activity"):
                    return []
                rows = conn.execute(sql, tuple(params)).fetchall()

        records: list[MonitoringActivityRecord] = []
        for row in rows:
            try:
                details_obj = json.loads(str(row["details_json"]))
                if not isinstance(details_obj, dict):
                    details_obj = {"raw_details": details_obj}
            except json.JSONDecodeError:
                details_obj = {"malformed_details_json": str(row["details_json"])}
            records.append(
                MonitoringActivityRecord(
                    id=int(row["id"]),
                    session_id=str(row["session_id"]),
                    timestamp=str(row["timestamp"]),
                    record_type=str(row["record_type"]),
                    status=str(row["status"]),
                    path=str(row["path"]) if row["path"] is not None else None,
                    details=details_obj,
                )
            )
        return records

    def persist_alerts(self, alerts: list[SecurityAlert]) -> int:
        """Persist generated alerts idempotently without mutating detection history."""
        if not alerts:
            return 0
        with self._lock:
            self.initialize()
            with self._connect() as conn:
                for alert in alerts:
                    conn.execute(
                        """
                        INSERT INTO alerts (
                            alert_id, event_id, run_id, session_id, event_type, severity,
                            primary_path, affected_paths_json, detection_timestamp,
                            first_seen, last_seen, occurrence_count, previous_hash,
                            current_hash, previous_size, current_size, explanation,
                            recommended_actions_json, correlated_event_ids_json,
                            source_kind, metadata_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(alert_id) DO UPDATE SET
                            last_seen = excluded.last_seen,
                            occurrence_count = excluded.occurrence_count,
                            correlated_event_ids_json = excluded.correlated_event_ids_json
                        """,
                        (
                            alert.alert_id,
                            alert.event_id,
                            alert.run_id,
                            alert.session_id,
                            alert.event_type,
                            str(alert.severity),
                            alert.primary_path,
                            json.dumps(alert.affected_paths, ensure_ascii=False),
                            alert.detection_timestamp,
                            alert.first_seen,
                            alert.last_seen,
                            alert.occurrence_count,
                            alert.previous_hash,
                            alert.current_hash,
                            alert.previous_size,
                            alert.current_size,
                            alert.explanation,
                            json.dumps(alert.recommended_actions, ensure_ascii=False),
                            json.dumps(alert.correlated_event_ids, ensure_ascii=False),
                            alert.source_kind,
                            json.dumps(alert.metadata, ensure_ascii=False),
                        ),
                    )
                conn.commit()
        return len(alerts)

    def list_alerts(self, *, limit: int = 200) -> list[dict[str, Any]]:
        """Retrieve persisted alerts ordered newest-first."""
        validated_limit = validate_query_limit(limit)
        if not self.database_path.exists():
            return []
        with self._lock:
            self._ensure_readable_integrity()
            with self._connect(read_only=True) as conn:
                if not self._table_exists(conn, "alerts"):
                    return []
                rows = conn.execute(
                    "SELECT * FROM alerts ORDER BY last_seen DESC LIMIT ?",
                    (validated_limit,),
                ).fetchall()

        return [
            {
                "alert_id": str(row["alert_id"]),
                "event_id": row["event_id"],
                "run_id": row["run_id"],
                "session_id": row["session_id"],
                "event_type": str(row["event_type"]),
                "severity": str(row["severity"]),
                "primary_path": str(row["primary_path"]),
                "affected_paths": safe_json_loads(str(row["affected_paths_json"]), expected_type=list),
                "detection_timestamp": str(row["detection_timestamp"]),
                "first_seen": str(row["first_seen"]),
                "last_seen": str(row["last_seen"]),
                "occurrence_count": int(row["occurrence_count"]),
                "previous_hash": row["previous_hash"],
                "current_hash": row["current_hash"],
                "previous_size": row["previous_size"],
                "current_size": row["current_size"],
                "explanation": str(row["explanation"]),
                "recommended_actions": safe_json_loads(str(row["recommended_actions_json"]), expected_type=list),
                "correlated_event_ids": safe_json_loads(str(row["correlated_event_ids_json"]), expected_type=list),
                "source_kind": str(row["source_kind"]),
                "metadata": safe_json_loads(str(row["metadata_json"]), expected_type=dict),
            }
            for row in rows
        ]
