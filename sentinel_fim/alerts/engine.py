"""Alert generation, deterministic severity classification, and correlation engine (Phase 6)."""

from __future__ import annotations

import hashlib
import os
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Mapping, Sequence

from sentinel_fim.logging_config import get_logger
from sentinel_fim.storage.audit import AuditEventRecord
from sentinel_fim.storage.events import MonitoringActivityRecord, StoredDetectionEvent

_LOGGER = get_logger("alerts.engine")

_SENSITIVE_KEY_TOKENS = (
    "secret",
    "hmac_key",
    "hmac_secret",
    "signature",
    "private_key",
    "password",
    "passphrase",
    "token",
    "credential",
    "api_key",
    "authorization",
)


class AlertSeverity(StrEnum):
    """Ordered alert severity tiers reflecting operational review priority."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_RANK: dict[AlertSeverity, int] = {
    AlertSeverity.INFO: 0,
    AlertSeverity.LOW: 1,
    AlertSeverity.MEDIUM: 2,
    AlertSeverity.HIGH: 3,
    AlertSeverity.CRITICAL: 4,
}


def parse_severity(value: str | AlertSeverity) -> AlertSeverity:
    """Parse a case-insensitive severity string into :class:`AlertSeverity`."""
    if isinstance(value, AlertSeverity):
        return value
    cleaned = str(value).strip().lower()
    for member in AlertSeverity:
        if member.value == cleaned:
            return member
    raise ValueError(
        f"Unsupported severity '{value}'. Expected one of: INFO, LOW, MEDIUM, HIGH, CRITICAL."
    )


def sanitize_metadata(raw: Mapping[str, Any] | Any) -> dict[str, Any]:
    """Return a deep-sanitized copy of metadata with sensitive fields redacted."""
    if not isinstance(raw, Mapping):
        return {}
    cleaned: dict[str, Any] = {}
    for key, val in raw.items():
        key_text = str(key)
        lowered = key_text.lower()
        if any(token in lowered for token in _SENSITIVE_KEY_TOKENS):
            cleaned[key_text] = "***REDACTED***"
        elif isinstance(val, Mapping):
            cleaned[key_text] = sanitize_metadata(val)
        elif isinstance(val, list):
            cleaned[key_text] = [
                sanitize_metadata(item) if isinstance(item, Mapping) else item
                for item in val
            ]
        else:
            cleaned[key_text] = val
    return cleaned


def _parse_timestamp_safe(raw_ts: str | None) -> datetime | None:
    if not raw_ts or not isinstance(raw_ts, str):
        return None
    text = raw_ts.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _deterministic_alert_id(parts: Sequence[str]) -> str:
    joined = "\x1f".join(parts)
    digest = hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]
    return f"alt-{digest}"


@dataclass(frozen=True, slots=True)
class SecurityAlert:
    """Structured, auditable alert generated from persisted Sentinel FIM records."""

    alert_id: str
    event_id: str | None
    run_id: str | None
    session_id: str | None
    event_type: str
    severity: AlertSeverity
    primary_path: str
    affected_paths: list[str]
    detection_timestamp: str
    first_seen: str
    last_seen: str
    occurrence_count: int
    previous_hash: str | None
    current_hash: str | None
    previous_size: int | None
    current_size: int | None
    explanation: str
    recommended_actions: list[str]
    correlated_event_ids: list[str]
    source_kind: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize alert into JSON-compatible primitives."""
        data = asdict(self)
        data["severity"] = str(self.severity)
        return data


@dataclass(slots=True)
class AlertGenerationResult:
    """Container holding generated alerts and any non-fatal input data warnings."""

    alerts: list[SecurityAlert]
    raw_event_count: int
    deduplicated: bool
    warnings: list[str] = field(default_factory=list)


def _classify_detection_event(
    event: StoredDetectionEvent,
) -> tuple[str, AlertSeverity, str, list[str]]:
    """Map a persisted detection event deterministically to type, severity, explanation, and actions."""
    ev_type = (event.event_type or "unknown").strip().upper()
    v_status = (event.verification_status or "").strip().lower()
    path = event.file_path or "<unknown_path>"

    if ev_type == "UNCHANGED":
        return (
            "UNCHANGED",
            AlertSeverity.INFO,
            f"File '{path}' matches its verified baseline SHA-256 fingerprint.",
            ["No action required; entry verified consistent with baseline."],
        )

    if ev_type == "CREATED":
        return (
            "CREATED",
            AlertSeverity.LOW,
            f"New unbaselined file '{path}' was observed during verification.",
            [
                "Verify whether this file creation corresponds to an authorized deployment or user action.",
                "If legitimate and expected, review and run 'baseline update --confirm' after validation.",
            ],
        )

    if ev_type == "LIKELY_RENAMED":
        prev = event.previous_path or "<unknown_previous_path>"
        return (
            "LIKELY_RENAMED",
            AlertSeverity.LOW,
            f"File '{prev}' appears to have been moved or renamed to '{path}' based on a unique SHA-256 match.",
            [
                "Confirm with the system owner whether the file move or rename was authorized.",
                "Update the baseline explicitly once the new path is confirmed.",
            ],
        )

    if ev_type == "RENAME_CANDIDATE":
        return (
            "RENAME_CANDIDATE",
            AlertSeverity.LOW,
            f"Ambiguous rename correlation involving duplicate SHA-256 fingerprints around '{path}'.",
            [
                "Inspect candidate previous and current paths in alert metadata.",
                "Do not assume a benign rename without confirming both missing and new files.",
            ],
        )

    if ev_type == "DELETED":
        return (
            "DELETED",
            AlertSeverity.MEDIUM,
            f"Previously baselined file '{path}' is absent from a verified scan of its monitored root.",
            [
                "Confirm whether removal or rotation of this file was planned.",
                "Check recent system maintenance or deployment logs before updating the baseline.",
            ],
        )

    if ev_type == "MODIFIED":
        return (
            "MODIFIED",
            AlertSeverity.MEDIUM,
            f"File '{path}' differs in SHA-256 fingerprint from the verified baseline (integrity drift observed; not proof of malicious activity).",
            [
                "Verify whether an authorized patch, configuration edit, or application update modified this file.",
                "Compare current file provenance and change logs before approving a baseline update.",
            ],
        )

    if ev_type == "INCONCLUSIVE":
        is_high_risk_blind_spot = any(
            marker in v_status
            for marker in ("outside_boundary", "missing_root", "root_not_scanned")
        )
        severity = AlertSeverity.HIGH if is_high_risk_blind_spot else AlertSeverity.MEDIUM
        return (
            "INCONCLUSIVE",
            severity,
            f"File or path '{path}' could not be reliably verified ({event.verification_status or 'unknown_reason'}).",
            [
                "Inspect filesystem permissions, boundary/symlink configuration, or active file locks.",
                "Re-run 'scan' once the file or directory is accessible to confirm integrity.",
            ],
        )

    return (
        ev_type,
        AlertSeverity.MEDIUM,
        f"Unrecognized detection event type '{ev_type}' recorded for '{path}'.",
        [
            "Inspect raw detection_events row in SQLite for full context.",
        ],
    )


def _classify_monitoring_activity(
    record: MonitoringActivityRecord,
) -> tuple[str, AlertSeverity, str, list[str]] | None:
    """Classify monitoring health/error records into alerts, skipping routine info noise."""
    rtype = (record.record_type or "").strip().lower()
    path = record.path or "<monitoring_subsystem>"

    if rtype in ("session_started", "session_stopped", "event_processed", "scheduled_scan"):
        return None

    if rtype == "startup_refused":
        return (
            "STARTUP_REFUSED",
            AlertSeverity.CRITICAL,
            f"Monitoring refused to start because baseline verification failed ({record.status}) for '{path}'.",
            [
                "Run 'baseline verify' immediately to diagnose signature, schema, or key availability failure.",
                "Do not re-enable monitoring until baseline authenticity is restored or re-established safely.",
            ],
        )

    if rtype in ("queue_dropped", "queue_overload"):
        return (
            "QUEUE_OVERLOAD",
            AlertSeverity.HIGH,
            f"Monitoring event queue reached capacity and dropped notifications near '{path}'; reconciliation rescan scheduled.",
            [
                "Review burst activity or raise --max-queue-size / refine exclusions for noisy temp directories.",
                "Verify that the subsequent reconciliation or scheduled scan completed without errors.",
            ],
        )

    if rtype in ("observer_error", "observer_handler_error", "observer_stop_error"):
        return (
            "OBSERVER_ERROR",
            AlertSeverity.HIGH,
            f"Watchdog observer reported an error ({record.status}) affecting '{path}'.",
            [
                "Check OS watch limits (e.g., inotify limits on Linux) and directory accessibility.",
                "Run a manual 'scan' to verify filesystem integrity across all monitored roots.",
            ],
        )

    if rtype == "boundary_violation":
        return (
            "BOUNDARY_VIOLATION",
            AlertSeverity.HIGH,
            f"Blocked filesystem event or symlink targeting outside configured monitoring boundaries at '{path}'.",
            [
                "Inspect the symbolic link or path reference to verify why it points outside the monitored root.",
                "Keep 'follow_symlinks: false' unless external targets are explicitly trusted.",
            ],
        )

    if rtype in ("scheduled_scan_error", "verification_error"):
        return (
            rtype.upper(),
            AlertSeverity.HIGH,
            f"Monitoring integrity verification encountered an error ({record.status}) for '{path}'.",
            [
                "Verify baseline signature, HMAC key availability, and monitored path readability.",
                "Inspect application logs for the underlying error details.",
            ],
        )

    if rtype == "broken_symlink":
        return (
            "BROKEN_SYMLINK",
            AlertSeverity.MEDIUM,
            f"Encountered broken or cyclic symbolic link '{path}' during monitoring.",
            [
                "Inspect and clean up or verify the broken symbolic link target.",
            ],
        )

    return (
        rtype.upper() or "MONITORING_ANOMALY",
        AlertSeverity.MEDIUM,
        f"Monitoring activity anomaly '{record.record_type}' ({record.status}) on '{path}'.",
        [
            "Review monitoring_activity records and application logs for additional context.",
        ],
    )


def _classify_audit_event(
    record: AuditEventRecord,
) -> tuple[str, AlertSeverity, str, list[str]] | None:
    """Convert security-relevant baseline audit failures into alerts."""
    etype = (record.event_type or "").strip().lower()
    path = record.baseline_path or "<baseline>"

    if etype in ("baseline_created", "baseline_verified", "baseline_updated"):
        return None

    if etype in ("baseline_verification_failed", "key_unavailable"):
        return (
            etype.upper(),
            AlertSeverity.CRITICAL,
            f"Baseline integrity or HMAC key check failed ({record.status}) for '{path}'.",
            [
                "Verify whether the baseline file or .sig file was modified unexpectedly.",
                "Confirm the external HMAC key environment variable or key file is intact and accessible.",
            ],
        )

    if etype == "baseline_rejected":
        return (
            "BASELINE_REJECTED",
            AlertSeverity.HIGH,
            f"Baseline operation was rejected ({record.status}) for '{path}'.",
            [
                "Review the rejection reason (missing --confirm, incomplete scan, or verification failure).",
            ],
        )

    return None


class AlertEngine:
    """Transforms persisted detection, monitoring, and audit records into structured alerts."""

    def generate_alerts(
        self,
        *,
        detection_events: Sequence[StoredDetectionEvent] = (),
        monitoring_activity: Sequence[MonitoringActivityRecord] = (),
        audit_events: Sequence[AuditEventRecord] = (),
        deduplicate: bool = True,
        include_unchanged: bool = False,
    ) -> AlertGenerationResult:
        """Build, correlate, and optionally deduplicate alerts from stored records."""
        warnings: list[str] = []
        run_to_session: dict[str, str] = {}

        for act in monitoring_activity:
            if isinstance(act.details, Mapping):
                run_id = act.details.get("run_id")
                if isinstance(run_id, str) and run_id:
                    run_to_session[run_id] = act.session_id

        raw_alerts: list[tuple[tuple[str, ...], SecurityAlert]] = []

        # 1. Detection events
        for ev in detection_events:
            if not ev.file_path:
                warnings.append(f"Detection event '{ev.event_id}' is missing file_path; substituted placeholder.")
            ev_type, severity, explanation, actions = _classify_detection_event(ev)
            if ev_type == "UNCHANGED" and not include_unchanged:
                continue

            ts = ev.detection_timestamp or ""
            if _parse_timestamp_safe(ts) is None:
                warnings.append(f"Detection event '{ev.event_id}' has missing or invalid timestamp '{ts}'.")

            affected: list[str] = []
            if ev.previous_path:
                affected.append(ev.previous_path)
            primary_path = ev.file_path or "<unknown_path>"
            if primary_path not in affected:
                affected.append(primary_path)

            if isinstance(ev.details, Mapping):
                for key in ("candidate_previous_paths", "candidate_current_paths"):
                    extra = ev.details.get(key)
                    if isinstance(extra, list):
                        for item in extra:
                            s = str(item)
                            if s and s not in affected:
                                affected.append(s)

            session_id = run_to_session.get(ev.run_id)
            safe_meta = sanitize_metadata(ev.details)
            safe_meta["verification_status"] = ev.verification_status

            if deduplicate:
                dedup_key = (
                    "detection_event",
                    ev_type,
                    os.path.normcase(primary_path),
                    os.path.normcase(ev.previous_path or ""),
                    ev.previous_hash or "",
                    ev.current_hash or "",
                )
            else:
                dedup_key = ("detection_event", ev.event_id or f"{ev.id}")

            alert = SecurityAlert(
                alert_id=_deterministic_alert_id(dedup_key),
                event_id=ev.event_id or f"det-row-{ev.id}",
                run_id=ev.run_id or None,
                session_id=session_id,
                event_type=ev_type,
                severity=severity,
                primary_path=primary_path,
                affected_paths=affected,
                detection_timestamp=ts,
                first_seen=ts,
                last_seen=ts,
                occurrence_count=1,
                previous_hash=ev.previous_hash,
                current_hash=ev.current_hash,
                previous_size=ev.previous_size,
                current_size=ev.current_size,
                explanation=explanation,
                recommended_actions=actions,
                correlated_event_ids=[ev.event_id] if ev.event_id else [],
                source_kind="detection_event",
                metadata=safe_meta,
            )
            raw_alerts.append((dedup_key, alert))

        # 2. Monitoring operational/health activity
        for act in monitoring_activity:
            classified = _classify_monitoring_activity(act)
            if classified is None:
                continue
            ev_type, severity, explanation, actions = classified
            primary_path = act.path or "<monitoring_subsystem>"
            ts = act.timestamp or ""
            if _parse_timestamp_safe(ts) is None:
                warnings.append(f"Monitoring activity id={act.id} has invalid timestamp '{ts}'.")

            safe_meta = sanitize_metadata(act.details)
            safe_meta["monitoring_status"] = act.status

            if deduplicate:
                dedup_key = (
                    "monitoring_activity",
                    ev_type,
                    os.path.normcase(primary_path),
                    act.session_id or "",
                    act.status or "",
                )
            else:
                dedup_key = ("monitoring_activity", str(act.id))

            rec_event_id = f"mon-act-{act.id}"
            alert = SecurityAlert(
                alert_id=_deterministic_alert_id(dedup_key),
                event_id=rec_event_id,
                run_id=None,
                session_id=act.session_id,
                event_type=ev_type,
                severity=severity,
                primary_path=primary_path,
                affected_paths=[primary_path],
                detection_timestamp=ts,
                first_seen=ts,
                last_seen=ts,
                occurrence_count=1,
                previous_hash=None,
                current_hash=None,
                previous_size=None,
                current_size=None,
                explanation=explanation,
                recommended_actions=actions,
                correlated_event_ids=[rec_event_id],
                source_kind="monitoring_activity",
                metadata=safe_meta,
            )
            raw_alerts.append((dedup_key, alert))

        # 3. Baseline security audit failures
        for audit in audit_events:
            classified = _classify_audit_event(audit)
            if classified is None:
                continue
            ev_type, severity, explanation, actions = classified
            primary_path = audit.baseline_path or "<baseline>"
            ts = audit.timestamp or ""
            if _parse_timestamp_safe(ts) is None:
                warnings.append(f"Audit event id={audit.id} has invalid timestamp '{ts}'.")

            safe_meta = {
                "audit_status": audit.status,
                "baseline_version": audit.baseline_version,
                "details": audit.details,
            }

            if deduplicate:
                dedup_key = (
                    "baseline_audit",
                    ev_type,
                    os.path.normcase(primary_path),
                    audit.status or "",
                )
            else:
                dedup_key = ("baseline_audit", str(audit.id))

            rec_event_id = f"audit-{audit.id}"
            alert = SecurityAlert(
                alert_id=_deterministic_alert_id(dedup_key),
                event_id=rec_event_id,
                run_id=None,
                session_id=None,
                event_type=ev_type,
                severity=severity,
                primary_path=primary_path,
                affected_paths=[primary_path],
                detection_timestamp=ts,
                first_seen=ts,
                last_seen=ts,
                occurrence_count=1,
                previous_hash=None,
                current_hash=None,
                previous_size=None,
                current_size=None,
                explanation=explanation,
                recommended_actions=actions,
                correlated_event_ids=[rec_event_id],
                source_kind="baseline_audit",
                metadata=safe_meta,
            )
            raw_alerts.append((dedup_key, alert))

        if not deduplicate:
            alerts = [item[1] for item in raw_alerts]
        else:
            merged: dict[tuple[str, ...], SecurityAlert] = {}
            for key, incoming in raw_alerts:
                existing = merged.get(key)
                if existing is None:
                    merged[key] = incoming
                    continue

                first_seen = _min_timestamp(existing.first_seen, incoming.first_seen)
                last_seen = _max_timestamp(existing.last_seen, incoming.last_seen)
                corr_ids = list(
                    dict.fromkeys([*existing.correlated_event_ids, *incoming.correlated_event_ids])
                )
                merged_paths = list(
                    dict.fromkeys([*existing.affected_paths, *incoming.affected_paths])
                )
                newer = incoming if last_seen == incoming.last_seen else existing

                merged[key] = SecurityAlert(
                    alert_id=existing.alert_id,
                    event_id=newer.event_id,
                    run_id=newer.run_id or existing.run_id,
                    session_id=newer.session_id or existing.session_id,
                    event_type=existing.event_type,
                    severity=(
                        existing.severity
                        if SEVERITY_RANK[existing.severity] >= SEVERITY_RANK[incoming.severity]
                        else incoming.severity
                    ),
                    primary_path=existing.primary_path,
                    affected_paths=merged_paths,
                    detection_timestamp=last_seen,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    occurrence_count=existing.occurrence_count + incoming.occurrence_count,
                    previous_hash=newer.previous_hash,
                    current_hash=newer.current_hash,
                    previous_size=newer.previous_size,
                    current_size=newer.current_size,
                    explanation=existing.explanation,
                    recommended_actions=existing.recommended_actions,
                    correlated_event_ids=corr_ids,
                    source_kind=existing.source_kind,
                    metadata=newer.metadata or existing.metadata,
                )
            alerts = list(merged.values())

        alerts.sort(
            key=lambda a: (
                -SEVERITY_RANK[a.severity],
                -(_parse_timestamp_safe(a.last_seen).timestamp() if _parse_timestamp_safe(a.last_seen) else 0.0),
                a.primary_path,
                a.alert_id,
            )
        )

        return AlertGenerationResult(
            alerts=alerts,
            raw_event_count=len(raw_alerts),
            deduplicated=deduplicate,
            warnings=warnings,
        )


def _min_timestamp(ts_a: str, ts_b: str) -> str:
    dt_a = _parse_timestamp_safe(ts_a)
    dt_b = _parse_timestamp_safe(ts_b)
    if dt_a is None:
        return ts_b
    if dt_b is None:
        return ts_a
    return ts_a if dt_a <= dt_b else ts_b


def _max_timestamp(ts_a: str, ts_b: str) -> str:
    dt_a = _parse_timestamp_safe(ts_a)
    dt_b = _parse_timestamp_safe(ts_b)
    if dt_a is None:
        return ts_b
    if dt_b is None:
        return ts_a
    return ts_a if dt_a >= dt_b else ts_b
