"""Reporting engine producing JSON, CSV, and Markdown integrity reports (Phase 6)."""

from __future__ import annotations

import csv
import io
import json
import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from pathlib import Path
from typing import Any, Sequence

from sentinel_fim import __app_name__, __version__
from sentinel_fim.alerts.engine import (
    SEVERITY_RANK,
    AlertEngine,
    AlertSeverity,
    SecurityAlert,
    parse_severity,
    sanitize_metadata,
)
from sentinel_fim.logging_config import get_logger
from sentinel_fim.security.baseline_integrity import atomic_write_bytes
from sentinel_fim.storage.audit import MAX_QUERY_LIMIT, AuditEventRecord, BaselineAuditStore
from sentinel_fim.storage.events import (
    DetectionEventStore,
    DetectionRunRecord,
    MonitoringActivityRecord,
    MonitoringSessionRecord,
    StoredDetectionEvent,
)

REPORT_SCHEMA_VERSION = "1.0"
MAX_REPORT_LIMIT = MAX_QUERY_LIMIT

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")
_ANSI_ESCAPE_RE = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|[@-Z\\-_])")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]+")


def sanitize_csv_cell(value: Any) -> Any:
    """Neutralize spreadsheet formula injection while preserving normal paths and numbers."""
    if value is None or isinstance(value, (int, float)):
        return value
    text = str(value).replace("\x00", "")
    stripped = text.lstrip()
    if text and (text[0] in _CSV_FORMULA_PREFIXES or (stripped and stripped[0] in ("=", "+", "-", "@"))):
        return f"'{text}"
    return text


def sanitize_markdown_text(value: str, *, escape_html: bool = True) -> str:
    """Strip ANSI/control characters and newlines so untrusted values cannot inject Markdown structure."""
    cleaned = _ANSI_ESCAPE_RE.sub("", str(value))
    cleaned = _CONTROL_CHAR_RE.sub(" ", cleaned)
    if escape_html:
        cleaned = cleaned.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return cleaned


def markdown_code_span(value: str) -> str:
    """Format a safe CommonMark inline code span that cannot be escaped by embedded backticks."""
    cleaned = sanitize_markdown_text(value, escape_html=False)
    longest_run = max((len(match.group(0)) for match in re.finditer(r"`+", cleaned)), default=0)
    fence = "`" * (longest_run + 1)
    if cleaned.startswith("`") or cleaned.endswith("`"):
        return f"{fence} {cleaned} {fence}"
    return f"{fence}{cleaned}{fence}"

CSV_COLUMNS = (
    "alert_id",
    "event_id",
    "run_id",
    "session_id",
    "event_type",
    "severity",
    "primary_path",
    "affected_paths",
    "detection_timestamp",
    "first_seen",
    "last_seen",
    "occurrence_count",
    "previous_hash",
    "current_hash",
    "previous_size",
    "current_size",
    "explanation",
    "recommended_actions",
)

_LOGGER = get_logger("reporting.generator")


class ReportFormat(StrEnum):
    """Supported output formats for exported reports."""

    JSON = "json"
    CSV = "csv"
    MARKDOWN = "markdown"


def parse_iso_utc(raw_value: str) -> datetime:
    """Parse an ISO-8601 date or timestamp string into a UTC-aware datetime.

    Raises:
        ValueError: If ``raw_value`` is empty or invalid ISO-8601.
    """
    text = str(raw_value).strip()
    if not text:
        raise ValueError("Timestamp filter must not be empty.")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"Invalid ISO-8601 timestamp '{raw_value}': {exc}") from exc
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _timestamp_in_range(
    raw_ts: str | None,
    *,
    since: datetime | None,
    until: datetime | None,
) -> bool:
    if since is None and until is None:
        return True
    if not raw_ts:
        return False
    try:
        dt = parse_iso_utc(raw_ts)
    except ValueError:
        return False
    if since is not None and dt < since:
        return False
    if until is not None and dt > until:
        return False
    return True


@dataclass(frozen=True, slots=True)
class ReportFilter:
    """Validated query and filtering parameters for alert and report generation."""

    since: datetime | None = None
    until: datetime | None = None
    min_severity: AlertSeverity | None = None
    event_types: tuple[str, ...] = ()
    limit: int | None = None
    deduplicate: bool = True
    include_unchanged: bool = False

    def __post_init__(self) -> None:
        if self.since is not None and self.until is not None and self.since > self.until:
            raise ValueError("--since timestamp must not be later than --until timestamp.")
        if self.limit is not None and (isinstance(self.limit, bool) or self.limit <= 0):
            raise ValueError("--limit must be a positive integer.")
        if self.limit is not None and self.limit > MAX_REPORT_LIMIT:
            raise ValueError(
                f"--limit ({self.limit}) exceeds maximum allowed limit ({MAX_REPORT_LIMIT})."
            )

    @classmethod
    def from_inputs(
        cls,
        *,
        since: str | None = None,
        until: str | None = None,
        min_severity: str | AlertSeverity | None = None,
        event_types: Sequence[str] | None = None,
        limit: int | None = None,
        deduplicate: bool = True,
        include_unchanged: bool = False,
    ) -> ReportFilter:
        """Construct and validate :class:`ReportFilter` from raw CLI or config inputs."""
        since_dt = parse_iso_utc(since) if since is not None else None
        until_dt = parse_iso_utc(until) if until is not None else None
        sev = parse_severity(min_severity) if min_severity is not None else None
        normalized_types: list[str] = []
        for item in event_types or ():
            for token in str(item).split(","):
                cleaned = token.strip().upper()
                if cleaned and cleaned not in normalized_types:
                    normalized_types.append(cleaned)
        return cls(
            since=since_dt,
            until=until_dt,
            min_severity=sev,
            event_types=tuple(normalized_types),
            limit=limit,
            deduplicate=deduplicate,
            include_unchanged=include_unchanged,
        )

    def to_dict(self) -> dict[str, Any]:
        """Serialize filter values for report metadata."""
        return {
            "since": self.since.isoformat() if self.since else None,
            "until": self.until.isoformat() if self.until else None,
            "min_severity": str(self.min_severity) if self.min_severity else None,
            "event_types": list(self.event_types),
            "limit": self.limit,
            "deduplicate": self.deduplicate,
            "include_unchanged": self.include_unchanged,
        }


@dataclass(slots=True)
class IntegrityReportData:
    """Complete read-only alert and integrity report data bundle."""

    report_schema_version: str
    generated_at: str
    generator: dict[str, str]
    filters: ReportFilter
    monitoring_period: dict[str, Any]
    summary: dict[str, Any]
    alerts: list[SecurityAlert]
    events: list[StoredDetectionEvent]
    detection_runs: list[DetectionRunRecord]
    monitoring_sessions: list[MonitoringSessionRecord]
    monitoring_activity: list[MonitoringActivityRecord]
    baseline_audit_events: list[AuditEventRecord]
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Serialize report into a JSON-compatible dictionary."""
        return {
            "report_schema_version": self.report_schema_version,
            "generated_at": self.generated_at,
            "generator": dict(self.generator),
            "filters": self.filters.to_dict(),
            "monitoring_period": dict(self.monitoring_period),
            "summary": dict(self.summary),
            "alerts": [alert.to_dict() for alert in self.alerts],
            "events": [
                {
                    **ev.to_dict(),
                    "details": sanitize_metadata(ev.details),
                }
                for ev in self.events
            ],
            "detection_runs": [run.to_dict() for run in self.detection_runs],
            "monitoring_sessions": [sess.to_dict() for sess in self.monitoring_sessions],
            "baseline_audit_events": [
                {
                    "id": item.id,
                    "timestamp": item.timestamp,
                    "event_type": item.event_type,
                    "baseline_path": item.baseline_path,
                    "baseline_version": item.baseline_version,
                    "status": item.status,
                    "details": item.details,
                }
                for item in self.baseline_audit_events
            ],
            "warnings": list(self.warnings),
            "limitations": [
                "Integrity alerts indicate observed filesystem or verification state changes and do not by themselves prove malicious intent or intrusion.",
                "Report generation is strictly read-only with respect to baselines and historical detection records.",
                "Local SQLite records and HMAC guarantees remain subject to host privilege boundaries.",
            ],
        }


class ReportService:
    """Builds filtered integrity reports from SQLite stores without mutating evidence."""

    def __init__(self, alert_engine: AlertEngine | None = None) -> None:
        self.alert_engine = alert_engine or AlertEngine()

    def build_report(
        self,
        *,
        event_store: DetectionEventStore,
        audit_store: BaselineAuditStore | None = None,
        report_filter: ReportFilter | None = None,
    ) -> IntegrityReportData:
        """Assemble alerts, summaries, sessions, and runs from SQLite stores."""
        active_filter = report_filter or ReportFilter()
        since_iso = active_filter.since.isoformat() if active_filter.since else None
        until_iso = active_filter.until.isoformat() if active_filter.until else None
        fetch_limit = max(active_filter.limit or 0, 5000)

        # Fetch generously by SQL and apply exact timezone-normalized filtering in Python
        raw_runs = event_store.query_runs(limit=fetch_limit)
        raw_events = event_store.query_events(limit=fetch_limit)
        raw_sessions = event_store.query_monitoring_sessions(limit=fetch_limit)
        raw_activity = event_store.query_monitoring_activity(limit=fetch_limit)
        raw_audits = (
            audit_store.query_events(limit=fetch_limit)
            if audit_store is not None
            else []
        )

        # Filter runs/sessions/events/audits cleanly by UTC time range
        runs = [
            r
            for r in raw_runs
            if _timestamp_in_range(r.timestamp, since=active_filter.since, until=active_filter.until)
        ]
        events = [
            e
            for e in raw_events
            if _timestamp_in_range(
                e.detection_timestamp, since=active_filter.since, until=active_filter.until
            )
            and (active_filter.include_unchanged or e.event_type.upper() != "UNCHANGED")
        ]
        sessions = [
            s
            for s in raw_sessions
            if _timestamp_in_range(
                s.started_at, since=active_filter.since, until=active_filter.until
            )
        ]
        activities = [
            a
            for a in raw_activity
            if _timestamp_in_range(a.timestamp, since=active_filter.since, until=active_filter.until)
        ]
        audits = [
            a
            for a in raw_audits
            if _timestamp_in_range(a.timestamp, since=active_filter.since, until=active_filter.until)
        ]

        # Also pass full activity for run_id -> session_id correlation before time slicing
        generated = self.alert_engine.generate_alerts(
            detection_events=events,
            monitoring_activity=activities,
            audit_events=audits,
            deduplicate=active_filter.deduplicate,
            include_unchanged=active_filter.include_unchanged,
        )

        filtered_alerts = generated.alerts
        if active_filter.min_severity is not None:
            min_rank = SEVERITY_RANK[active_filter.min_severity]
            filtered_alerts = [
                a for a in filtered_alerts if SEVERITY_RANK[a.severity] >= min_rank
            ]
        if active_filter.event_types:
            allowed_types = set(active_filter.event_types)
            filtered_alerts = [
                a for a in filtered_alerts if a.event_type.upper() in allowed_types
            ]
            events = [
                e for e in events if e.event_type.upper() in allowed_types
            ]

        if active_filter.limit is not None:
            filtered_alerts = filtered_alerts[: active_filter.limit]
            events = events[: active_filter.limit]

        severity_counts = {sev.value: 0 for sev in AlertSeverity}
        for alert in filtered_alerts:
            severity_counts[str(alert.severity)] += 1

        event_type_counts = dict(sorted(Counter(a.event_type for a in filtered_alerts).items()))

        all_timestamps = [
            ts
            for ts in (
                [r.timestamp for r in runs]
                + [s.started_at for s in sessions]
                + [s.stopped_at for s in sessions if s.stopped_at]
                + [a.last_seen for a in filtered_alerts]
                + [e.detection_timestamp for e in events]
            )
            if ts
        ]
        parsed_pairs = []
        for ts in all_timestamps:
            try:
                parsed_pairs.append((parse_iso_utc(ts), ts))
            except ValueError:
                continue

        earliest = min(parsed_pairs, key=lambda pair: pair[0])[1] if parsed_pairs else since_iso
        latest = max(parsed_pairs, key=lambda pair: pair[0])[1] if parsed_pairs else until_iso

        monitored_roots = sorted(
            {
                root
                for sess in sessions
                for root in sess.monitored_roots
            }
        )

        inconclusive_count = sum(1 for a in filtered_alerts if a.event_type == "INCONCLUSIVE")
        health_issues_count = sum(
            1 for a in filtered_alerts if a.source_kind in ("monitoring_activity", "baseline_audit")
        )

        monitoring_period = {
            "earliest_record": earliest,
            "latest_record": latest,
            "monitored_roots": monitored_roots,
            "total_monitoring_sessions": len(sessions),
            "total_detection_runs": len(runs),
        }

        summary = {
            "total_alerts": len(filtered_alerts),
            "total_raw_events": len(events),
            "total_detection_runs": len(runs),
            "total_monitoring_sessions": len(sessions),
            "total_baseline_audit_events": len(audits),
            "severity_breakdown": severity_counts,
            "event_type_breakdown": event_type_counts,
            "inconclusive_count": inconclusive_count,
            "monitoring_health_issues_count": health_issues_count,
            "data_warnings_count": len(generated.warnings),
        }

        return IntegrityReportData(
            report_schema_version=REPORT_SCHEMA_VERSION,
            generated_at=datetime.now(timezone.utc).isoformat(),
            generator={"application": __app_name__, "version": __version__},
            filters=active_filter,
            monitoring_period=monitoring_period,
            summary=summary,
            alerts=filtered_alerts,
            events=events,
            detection_runs=runs,
            monitoring_sessions=sessions,
            monitoring_activity=activities,
            baseline_audit_events=audits,
            warnings=generated.warnings,
        )


def render_json(report: IntegrityReportData) -> str:
    """Render an :class:`IntegrityReportData` bundle as formatted UTF-8 JSON."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"


def render_csv(report: IntegrityReportData) -> str:
    """Render alerts in :class:`IntegrityReportData` as RFC-4180 CSV with spreadsheet formula neutralization."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(CSV_COLUMNS)

    for alert in report.alerts:
        writer.writerow(
            [
                sanitize_csv_cell(alert.alert_id),
                sanitize_csv_cell(alert.event_id or ""),
                sanitize_csv_cell(alert.run_id or ""),
                sanitize_csv_cell(alert.session_id or ""),
                sanitize_csv_cell(alert.event_type),
                sanitize_csv_cell(str(alert.severity)),
                sanitize_csv_cell(alert.primary_path),
                sanitize_csv_cell("; ".join(alert.affected_paths)),
                sanitize_csv_cell(alert.detection_timestamp),
                sanitize_csv_cell(alert.first_seen),
                sanitize_csv_cell(alert.last_seen),
                alert.occurrence_count,
                sanitize_csv_cell(alert.previous_hash or ""),
                sanitize_csv_cell(alert.current_hash or ""),
                "" if alert.previous_size is None else alert.previous_size,
                "" if alert.current_size is None else alert.current_size,
                sanitize_csv_cell(alert.explanation),
                sanitize_csv_cell(" | ".join(alert.recommended_actions)),
            ]
        )
    return buffer.getvalue()


def render_markdown(report: IntegrityReportData) -> str:
    """Render an auditable human-readable Markdown integrity and incident report."""
    summary = report.summary
    period = report.monitoring_period
    sev_counts = summary["severity_breakdown"]
    ev_counts = summary["event_type_breakdown"]

    lines: list[str] = [
        "# Sentinel FIM — Integrity & Alert Report",
        "",
        f"- **Generated At (UTC):** {markdown_code_span(report.generated_at)}",
        f"- **Generator:** {sanitize_markdown_text(report.generator['application'])} v{sanitize_markdown_text(report.generator['version'])} (Report Schema v{sanitize_markdown_text(report.report_schema_version)})",
        f"- **Applied Filters:** `since={sanitize_markdown_text(report.filters.since.isoformat() if report.filters.since else 'all')}`, "
        f"`until={sanitize_markdown_text(report.filters.until.isoformat() if report.filters.until else 'all')}`, "
        f"`min_severity={sanitize_markdown_text(str(report.filters.min_severity) if report.filters.min_severity else 'all')}`, "
        f"`deduplicate={report.filters.deduplicate}`",
        "",
        "## 1. Executive Summary (Observed Facts)",
        "",
        f"- **Total Alerts:** {summary['total_alerts']} (from {summary['total_raw_events']} matching detection event(s))",
        f"- **Detection Runs:** {summary['total_detection_runs']}",
        f"- **Monitoring Sessions:** {summary['total_monitoring_sessions']}",
        f"- **Inconclusive Verifications:** {summary['inconclusive_count']}",
        f"- **Monitoring / Baseline Health Alerts:** {summary['monitoring_health_issues_count']}",
        "",
        "> **Note on Interpretation:** Integrity alerts record observed filesystem state drift or verification anomalies against an authenticated baseline. An alert alone does **not** prove malicious compromise.",
        "",
        "## 2. Monitoring Period & Scope",
        "",
        f"- **Earliest Observed Record:** {markdown_code_span(period['earliest_record'] or 'N/A')}",
        f"- **Latest Observed Record:** {markdown_code_span(period['latest_record'] or 'N/A')}",
        f"- **Monitored Roots Recorded:** {', '.join(markdown_code_span(r) for r in period['monitored_roots']) if period['monitored_roots'] else 'None recorded in session history'}",
        "",
        "## 3. Severity Breakdown",
        "",
        "| Severity | Count |",
        "| :--- | ---: |",
        f"| CRITICAL | {sev_counts.get('critical', 0)} |",
        f"| HIGH | {sev_counts.get('high', 0)} |",
        f"| MEDIUM | {sev_counts.get('medium', 0)} |",
        f"| LOW | {sev_counts.get('low', 0)} |",
        f"| INFO | {sev_counts.get('info', 0)} |",
        "",
        "## 4. Event-Type Breakdown",
        "",
        "| Event Type | Alert Count |",
        "| :--- | ---: |",
    ]

    if ev_counts:
        for ev_type, count in ev_counts.items():
            lines.append(f"| {markdown_code_span(ev_type)} | {count} |")
    else:
        lines.append("| *(none)* | 0 |")

    lines.extend(
        [
            "",
            "## 5. Observed Integrity & Monitoring Alerts",
            "",
        ]
    )

    if report.alerts:
        for alert in report.alerts:
            lines.extend(
                [
                    f"### [{sanitize_markdown_text(str(alert.severity).upper())}] {sanitize_markdown_text(alert.event_type)} — {markdown_code_span(alert.primary_path)}",
                    f"- **Alert ID:** {markdown_code_span(alert.alert_id)} | **Occurrences:** {alert.occurrence_count} | **Source:** {markdown_code_span(alert.source_kind)}",
                    f"- **Window:** {markdown_code_span(alert.first_seen)} to {markdown_code_span(alert.last_seen)}",
                    f"- **Run / Session:** {markdown_code_span('run=' + (alert.run_id or 'N/A'))}, {markdown_code_span('session=' + (alert.session_id or 'N/A'))}",
                    f"- **Hashes:** {markdown_code_span('previous=' + (alert.previous_hash or 'N/A'))}, {markdown_code_span('current=' + (alert.current_hash or 'N/A'))}",
                    f"- **Observed Fact:** {sanitize_markdown_text(alert.explanation)}",
                    "",
                ]
            )
    else:
        lines.extend(["No integrity or monitoring alerts matched the selected filters.", ""])

    lines.extend(
        [
            "## 6. Inconclusive Events & Operational Limitations",
            "",
        ]
    )
    inconclusive_alerts = [a for a in report.alerts if a.event_type == "INCONCLUSIVE"]
    health_alerts = [
        a for a in report.alerts if a.source_kind in ("monitoring_activity", "baseline_audit")
    ]
    if inconclusive_alerts:
        lines.append(f"- **{len(inconclusive_alerts)} inconclusive verification alert(s)** could not be confirmed due to permissions, concurrent writes, or unreachable roots:")
        for inc in inconclusive_alerts:
            lines.append(
                f"  - {markdown_code_span(inc.primary_path)} ({markdown_code_span(str(inc.metadata.get('verification_status', 'inconclusive')))})"
            )
    else:
        lines.append("- No inconclusive verification events matched the current filters.")

    if health_alerts:
        lines.append(f"- **{len(health_alerts)} monitoring/baseline health alert(s)** occurred (queue overload, observer errors, or verification failures).")

    if report.warnings:
        lines.append("- **Data Quality Warnings:**")
        for warn in report.warnings:
            lines.append(f"  - {sanitize_markdown_text(warn)}")

    lines.extend(
        [
            "- **Scope Limitation:** Reports reflect stored SQLite records only; files excluded from scanning or changes reverted between polls without Watchdog delivery are not reflected.",
            "- **Baseline Integrity:** Report generation is read-only and never alters baselines, signatures, or historical evidence.",
            "",
            "## 7. Recommended Defensive Investigation Actions (Advisory)",
            "",
        ]
    )

    unique_actions: list[str] = []
    for alert in report.alerts:
        for action in alert.recommended_actions:
            safe_action = sanitize_markdown_text(action)
            if safe_action not in unique_actions:
                unique_actions.append(safe_action)

    if unique_actions:
        for idx, action in enumerate(unique_actions, start=1):
            lines.append(f"{idx}. {action}")
    else:
        lines.append("1. No investigative actions required for the current filter window.")

    lines.append("")
    return "\n".join(lines)


def render_report(report: IntegrityReportData, fmt: ReportFormat | str) -> str:
    """Render report content in ``json``, ``csv``, or ``markdown`` format."""
    normalized = ReportFormat(str(fmt).strip().lower())
    if normalized == ReportFormat.JSON:
        return render_json(report)
    if normalized == ReportFormat.CSV:
        return render_csv(report)
    return render_markdown(report)


_PROTECTED_REPORT_SUFFIXES = frozenset(
    {".sig", ".key", ".secret", ".db", ".sqlite", ".sqlite3", ".db-wal", ".db-shm", ".db-journal"}
)


def _expand_protected_targets(
    protected_paths: Sequence[str | Path],
    report: IntegrityReportData | None = None,
) -> set[Path]:
    candidates: list[str | Path] = list(protected_paths)
    if report is not None:
        candidates.extend(run.baseline_path for run in report.detection_runs if run.baseline_path)
        candidates.extend(
            sess.baseline_path for sess in report.monitoring_sessions if sess.baseline_path
        )
        candidates.extend(
            ev.baseline_path for ev in report.baseline_audit_events if ev.baseline_path
        )

    protected: set[Path] = set()
    for raw_item in candidates:
        text = str(raw_item).strip()
        if not text:
            continue
        base = Path(text)
        protected.add(base.resolve(strict=False))
        # Also protect SQLite sidecars and .sig / .bak counterparts if passed explicitly
        if base.suffix.lower() in (".db", ".sqlite", ".sqlite3"):
            for sidecar_suffix in ("-wal", "-shm", "-journal"):
                protected.add(Path(f"{base}{sidecar_suffix}").resolve(strict=False))
        if base.suffix.lower() == ".json":
            protected.add(Path(f"{base}.sig").resolve(strict=False))
    return protected


def export_report_file(
    report: IntegrityReportData,
    output_path: str | Path,
    *,
    fmt: ReportFormat | str,
    overwrite: bool = False,
    protected_paths: Sequence[str | Path] = (),
) -> Path:
    """Atomically write a rendered report to ``output_path`` with overwrite and target protection."""
    raw_text = str(output_path)
    if not raw_text.strip() or "\x00" in raw_text:
        raise ValueError("Output report path must be non-empty and free of NUL bytes.")

    target = Path(raw_text)
    if target.is_symlink():
        raise ValueError(f"Refusing to write report to symbolic link target: {target}")
    target_lower = target.name.lower()
    if target.suffix.lower() in _PROTECTED_REPORT_SUFFIXES or any(
        target_lower.endswith(sfx) for sfx in _PROTECTED_REPORT_SUFFIXES
    ):
        raise ValueError(
            f"Refusing to write report to protected key, signature, or database path: {target}"
        )
    if target.resolve(strict=False) in _expand_protected_targets(protected_paths, report):
        raise ValueError(
            f"Refusing to overwrite protected Sentinel FIM baseline, key, signature, or database path: {target}"
        )
    if target.exists() and target.is_dir():
        raise IsADirectoryError(f"Output path is a directory, expected file path: {target}")
    if target.exists() and not overwrite:
        raise FileExistsError(
            f"Refusing to overwrite existing report file without --overwrite: {target}"
        )

    rendered = render_report(report, fmt)
    atomic_write_bytes(target, rendered.encode("utf-8"))
    _LOGGER.info("Exported %s report atomically to '%s'.", str(fmt), target)
    return target
