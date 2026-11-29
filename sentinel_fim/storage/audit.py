"""Lightweight SQLite audit logging for baseline lifecycle operations."""

from __future__ import annotations

import json
import sqlite3
import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import StrEnum
from pathlib import Path
from typing import Any

from sentinel_fim.logging_config import get_logger

MAX_QUERY_LIMIT = 10_000

_LOGGER = get_logger("storage.audit")


class DatabaseIntegrityError(OSError):
    """Raised when a SQLite database is corrupted, symlinked, or has an incompatible schema."""


class _AutoCloseConnection(sqlite3.Connection):
    """SQLite connection that commits/rolls back AND closes deterministically on context exit."""

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool | None:
        try:
            return super().__exit__(exc_type, exc_val, exc_tb)
        finally:
            self.close()


def validate_query_limit(limit: int, *, max_limit: int = MAX_QUERY_LIMIT) -> int:
    """Validate SQLite LIMIT parameters against negative, boolean, or unbounded values."""
    if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
        raise ValueError("Query limit must be a positive integer.")
    if limit > max_limit:
        raise ValueError(
            f"Query limit ({limit}) exceeds maximum allowed limit ({max_limit})."
        )
    return limit


def safe_json_loads(raw_text: str, *, expected_type: type = dict, fallback: Any = None) -> Any:
    """Safely deserialize JSON columns from SQLite without propagating decode crashes."""
    default_val = fallback if fallback is not None else expected_type()
    try:
        parsed = json.loads(raw_text)
    except (json.JSONDecodeError, TypeError):
        return default_val
    if isinstance(parsed, expected_type):
        return parsed
    if expected_type is dict:
        return {"raw_value": parsed}
    return default_val


def validate_sqlite_path(database_path: str | Path) -> Path:
    """Reject empty, NUL-byte, or symbolic-link SQLite database paths."""
    raw_text = str(database_path)
    if not raw_text.strip() or "\x00" in raw_text:
        raise ValueError("Database path must be non-empty and free of NUL bytes.")
    db_path = Path(raw_text)
    if db_path.is_symlink():
        raise DatabaseIntegrityError(
            f"Refusing to open symbolic link as SQLite database: '{db_path}'."
        )
    return db_path


def connect_sqlite(database_path: Path, *, read_only: bool = False) -> sqlite3.Connection:
    """Open a validated SQLite connection with defensive PRAGMAs."""
    db_path = validate_sqlite_path(database_path)
    if read_only:
        if not db_path.exists():
            raise FileNotFoundError(f"SQLite database not found: '{db_path}'.")
        if not db_path.is_file():
            raise DatabaseIntegrityError(
                f"SQLite database path is not a regular file: '{db_path}'."
            )
    else:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        if db_path.exists() and not db_path.is_file():
            raise DatabaseIntegrityError(
                f"SQLite database path is not a regular file: '{db_path}'."
            )

    try:
        if read_only:
            ro_uri = f"{db_path.resolve().as_uri()}?mode=ro"
            conn = sqlite3.connect(ro_uri, timeout=15.0, uri=True, factory=_AutoCloseConnection)
        else:
            conn = sqlite3.connect(db_path, timeout=15.0, factory=_AutoCloseConnection)
    except sqlite3.Error as exc:
        raise DatabaseIntegrityError(f"Failed connecting to SQLite database '{db_path}': {exc}") from exc

    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA busy_timeout = 15000;")
        if read_only:
            conn.execute("PRAGMA query_only = ON;")
        else:
            conn.execute("PRAGMA foreign_keys = ON;")
    except sqlite3.DatabaseError as exc:
        conn.close()
        raise DatabaseIntegrityError(
            f"SQLite database '{db_path}' failed initialization or is corrupted: {exc}"
        ) from exc
    return conn


def verify_sqlite_integrity(
    database_path: Path,
    *,
    expected_max_schema_version: int | None = None,
    full: bool = False,
) -> tuple[bool, str]:
    """Verify SQLite physical integrity and optional schema version compatibility."""
    try:
        with connect_sqlite(database_path, read_only=True) as conn:
            pragma_sql = "PRAGMA integrity_check;" if full else "PRAGMA quick_check(1);"
            rows = conn.execute(pragma_sql).fetchall()
            if not rows or any(str(row[0]).lower() != "ok" for row in rows):
                details = "; ".join(str(row[0]) for row in rows) if rows else "empty check result"
                return False, f"SQLite integrity check failed for '{database_path}': {details}"

            if expected_max_schema_version is not None:
                has_meta = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='schema_metadata'"
                ).fetchone()
                if has_meta is not None:
                    row = conn.execute(
                        "SELECT value FROM schema_metadata WHERE key = 'storage_schema_version'"
                    ).fetchone()
                    if row is not None:
                        raw_ver = str(row["value"]).strip()
                        if not raw_ver.isdigit() or int(raw_ver) <= 0:
                            return (
                                False,
                                f"Invalid storage_schema_version '{raw_ver}' in '{database_path}'.",
                            )
                        if int(raw_ver) > expected_max_schema_version:
                            return (
                                False,
                                f"Unsupported newer storage schema version '{raw_ver}' (max supported: {expected_max_schema_version}) in '{database_path}'.",
                            )
    except FileNotFoundError:
        return False, f"SQLite database not found: '{database_path}'."
    except (DatabaseIntegrityError, sqlite3.DatabaseError, OSError) as exc:
        return False, f"SQLite database integrity error for '{database_path}': {exc}"
    return True, "ok"


def ensure_sqlite_integrity(
    database_path: Path,
    *,
    expected_max_schema_version: int | None = None,
    full: bool = False,
) -> None:
    """Raise :class:`DatabaseIntegrityError` if SQLite integrity or schema checks fail."""
    ok, reason = verify_sqlite_integrity(
        database_path,
        expected_max_schema_version=expected_max_schema_version,
        full=full,
    )
    if not ok:
        raise DatabaseIntegrityError(reason)


class BaselineAuditEventType(StrEnum):
    """Auditable baseline lifecycle events required by Sentinel FIM."""

    BASELINE_CREATED = "baseline_created"
    BASELINE_VERIFIED = "baseline_verified"
    BASELINE_VERIFICATION_FAILED = "baseline_verification_failed"
    BASELINE_UPDATED = "baseline_updated"
    BASELINE_REJECTED = "baseline_rejected"
    KEY_UNAVAILABLE = "key_unavailable"


@dataclass(frozen=True, slots=True)
class AuditEventRecord:
    """Single baseline audit history record stored in SQLite."""

    id: int
    timestamp: str
    event_type: str
    baseline_path: str
    baseline_version: int | None
    status: str
    details: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize record to JSON-compatible dictionary."""
        return asdict(self)


class BaselineAuditStore:
    """SQLite-backed audit history recorder for baseline operations."""

    def __init__(self, database_path: str | Path) -> None:
        self.database_path = validate_sqlite_path(database_path)
        self._lock = threading.RLock()

    def _connect(self, *, read_only: bool = False) -> sqlite3.Connection:
        return connect_sqlite(self.database_path, read_only=read_only)

    def verify_integrity(self, *, full: bool = False) -> tuple[bool, str]:
        """Run read-only SQLite integrity verification on the audit database."""
        if not self.database_path.exists():
            return False, f"Audit database not found: '{self.database_path}'."
        return verify_sqlite_integrity(self.database_path, full=full)

    def initialize(self) -> None:
        """Ensure the baseline audit table exists."""
        with self._lock:
            if self.database_path.exists():
                ensure_sqlite_integrity(self.database_path)
            with self._connect(read_only=False) as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS baseline_audit_log (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        baseline_path TEXT NOT NULL,
                        baseline_version INTEGER,
                        status TEXT NOT NULL,
                        details TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_baseline_audit_timestamp
                    ON baseline_audit_log (timestamp)
                    """
                )
                conn.commit()

    def record_event(
        self,
        *,
        event_type: BaselineAuditEventType | str,
        baseline_path: str | Path,
        status: str,
        details: str,
        baseline_version: int | None = None,
    ) -> AuditEventRecord:
        """Persist an auditable baseline event without storing any secrets."""
        timestamp = datetime.now(timezone.utc).isoformat()
        event_name = str(event_type)
        path_text = str(baseline_path)

        with self._lock:
            self.initialize()
            with self._connect() as conn:
                cursor = conn.execute(
                    """
                    INSERT INTO baseline_audit_log (
                        timestamp, event_type, baseline_path, baseline_version, status, details
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (timestamp, event_name, path_text, baseline_version, status, details),
                )
                conn.commit()
                row_id = int(cursor.lastrowid or 0)

        _LOGGER.info(
            "Baseline audit event=%s status=%s baseline=%s version=%s details=%s",
            event_name,
            status,
            path_text,
            baseline_version,
            details,
        )
        return AuditEventRecord(
            id=row_id,
            timestamp=timestamp,
            event_type=event_name,
            baseline_path=path_text,
            baseline_version=baseline_version,
            status=status,
            details=details,
        )

    def list_events(self, *, limit: int = 50) -> list[AuditEventRecord]:
        """Return recent baseline audit events ordered newest-first."""
        validated_limit = validate_query_limit(limit)
        with self._lock:
            if not self.database_path.exists():
                return []
            ensure_sqlite_integrity(self.database_path)
            with self._connect(read_only=True) as conn:
                has_table = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='baseline_audit_log'"
                ).fetchone()
                if has_table is None:
                    return []
                rows = conn.execute(
                    """
                    SELECT id, timestamp, event_type, baseline_path, baseline_version, status, details
                    FROM baseline_audit_log
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (validated_limit,),
                ).fetchall()

        return [
            AuditEventRecord(
                id=int(row["id"]),
                timestamp=str(row["timestamp"]),
                event_type=str(row["event_type"]),
                baseline_path=str(row["baseline_path"]),
                baseline_version=(
                    int(row["baseline_version"])
                    if row["baseline_version"] is not None
                    else None
                ),
                status=str(row["status"]),
                details=str(row["details"]),
            )
            for row in rows
        ]

    def query_events(
        self,
        *,
        since: str | None = None,
        until: str | None = None,
        event_types: tuple[str, ...] | None = None,
        limit: int = 500,
    ) -> list[AuditEventRecord]:
        """Read-only parameterized query of baseline audit events with optional filters."""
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
        if event_types:
            placeholders = ", ".join("?" for _ in event_types)
            clauses.append(f"event_type IN ({placeholders})")
            params.extend(event_types)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            "SELECT id, timestamp, event_type, baseline_path, baseline_version, status, details "
            f"FROM baseline_audit_log {where_sql} ORDER BY id DESC LIMIT ?"
        )
        params.append(validated_limit)

        with self._lock:
            ensure_sqlite_integrity(self.database_path)
            with self._connect(read_only=True) as conn:
                has_table = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='baseline_audit_log'"
                ).fetchone()
                if has_table is None:
                    return []
                rows = conn.execute(sql, tuple(params)).fetchall()

        return [
            AuditEventRecord(
                id=int(row["id"]),
                timestamp=str(row["timestamp"]),
                event_type=str(row["event_type"]),
                baseline_path=str(row["baseline_path"]),
                baseline_version=(
                    int(row["baseline_version"])
                    if row["baseline_version"] is not None
                    else None
                ),
                status=str(row["status"]),
                details=str(row["details"]),
            )
            for row in rows
        ]
