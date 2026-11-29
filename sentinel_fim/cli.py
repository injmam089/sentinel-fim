"""Command-line interface for Sentinel FIM."""

from __future__ import annotations

import argparse
import json
import math
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from sentinel_fim import __app_name__, __version__
from sentinel_fim.alerts.engine import AlertEngine, AlertSeverity
from sentinel_fim.baseline.manager import (
    BaselineError,
    BaselineManager,
)
from sentinel_fim.core.config import (
    RuntimeSettings,
    build_scanner_from_settings,
    load_runtime_settings,
)
from sentinel_fim.core.models import ScanResult
from sentinel_fim.core.scanner import (
    DirectoryScanner,
    ExclusionRules,
    load_scanner_settings_from_config,
)
from sentinel_fim.crypto.hasher import DEFAULT_CHUNK_SIZE, validate_chunk_size
from sentinel_fim.detection.engine import ChangeDetectionEngine, DetectionReport
from sentinel_fim.logging_config import (
    VALID_LOG_LEVELS,
    close_logger_handlers,
    configure_logging,
    get_logger,
)
from sentinel_fim.monitoring.controller import (
    MAX_DEBOUNCE_SECONDS,
    MAX_QUEUE_SIZE_LIMIT,
    MAX_SCAN_INTERVAL_SECONDS,
    MonitoringConfig,
    MonitoringController,
)
from sentinel_fim.monitoring.watcher import WatcherError
from sentinel_fim.reporting.generator import (
    ReportFilter,
    ReportFormat,
    ReportService,
    export_report_file,
    render_report,
)
from sentinel_fim.security.baseline_integrity import (
    DEFAULT_ENV_VAR,
    BaselineIntegrityError,
    KeyUnavailableError,
    generate_hmac_secret_file,
    resolve_hmac_secret,
    signature_path_for,
)
from sentinel_fim.storage.audit import (
    BaselineAuditEventType,
    BaselineAuditStore,
    DatabaseIntegrityError,
)
from sentinel_fim.storage.events import DetectionEventStore

_DEFAULT_BASELINE_FILE = Path("data/baseline.json")
_DEFAULT_KEY_FILE = Path("secrets/hmac.key")
_DEFAULT_AUDIT_DB = Path("data/sentinel_fim.db")
_DEFAULT_REPORT_DIR = Path("reports")

_PLANNED_PHASE_BY_COMMAND: dict[str, str] = {}


def _add_common_options(
    parser: argparse.ArgumentParser,
    *,
    suppress_defaults: bool = False,
) -> None:
    """Attach global CLI options so they work before or after subcommands."""
    config_default = argparse.SUPPRESS if suppress_defaults else None
    log_level_default = argparse.SUPPRESS if suppress_defaults else "INFO"
    log_file_default = argparse.SUPPRESS if suppress_defaults else None

    parser.add_argument(
        "-c",
        "--config",
        type=Path,
        default=config_default,
        help="Path to a JSON configuration file (see config/config.example.json).",
    )
    parser.add_argument(
        "--log-level",
        choices=VALID_LOG_LEVELS,
        default=log_level_default,
        help="Logging verbosity level (default: INFO).",
    )
    parser.add_argument(
        "--log-file",
        type=Path,
        default=log_file_default,
        help="Optional path to write rotating application logs.",
    )


def _add_scan_options(parser: argparse.ArgumentParser) -> None:
    """Attach common filesystem scanning options for hash and baseline commands."""
    parser.add_argument(
        "--no-recursive",
        action="store_true",
        help="Scan only immediate entries of target directories.",
    )
    parser.add_argument(
        "--follow-symlinks",
        action="store_true",
        help="Follow symbolic links that resolve inside configured monitoring boundaries.",
    )
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Directory name or relative glob to exclude (repeatable).",
    )
    parser.add_argument(
        "--exclude-ext",
        action="append",
        default=[],
        help="File extension to exclude, e.g. .tmp (repeatable).",
    )
    parser.add_argument(
        "--exclude-pattern",
        action="append",
        default=[],
        help="Filename or relative glob pattern to exclude (repeatable).",
    )
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=DEFAULT_CHUNK_SIZE,
        help=f"Chunk size in bytes when hashing files (default: {DEFAULT_CHUNK_SIZE}).",
    )


def _add_baseline_common_options(
    parser: argparse.ArgumentParser,
    *,
    suppress_defaults: bool = False,
) -> None:
    """Attach common baseline, key, audit DB, and JSON output options."""
    unset = argparse.SUPPRESS if suppress_defaults else None
    json_default = argparse.SUPPRESS if suppress_defaults else False

    parser.add_argument(
        "-b",
        "--baseline-file",
        type=Path,
        default=unset,
        help="Path to baseline JSON file (default: config value or data/baseline.json).",
    )
    parser.add_argument(
        "-k",
        "--key-file",
        type=Path,
        default=unset,
        help="Path to external HMAC secret key file (default: config value or secrets/hmac.key).",
    )
    parser.add_argument(
        "--env-var",
        type=str,
        default=unset,
        help=f"Environment variable holding the HMAC secret (default: {DEFAULT_ENV_VAR}).",
    )
    parser.add_argument(
        "--audit-db",
        type=Path,
        default=unset,
        help="Path to SQLite baseline audit database (default: config value or data/sentinel_fim.db).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        default=json_default,
        help="Emit structured JSON output instead of text.",
    )


def _add_report_common_options(
    parser: argparse.ArgumentParser,
    *,
    suppress_defaults: bool = False,
) -> None:
    """Attach shared SQLite and filter options across report subcommands."""
    unset = argparse.SUPPRESS if suppress_defaults else None
    false_default = argparse.SUPPRESS if suppress_defaults else False
    empty_list_default = argparse.SUPPRESS if suppress_defaults else []

    parser.add_argument(
        "--db",
        "--audit-db",
        dest="report_db",
        type=Path,
        default=unset,
        help="Path to SQLite event database (default: config value or data/sentinel_fim.db).",
    )
    parser.add_argument(
        "--since",
        type=str,
        default=unset,
        help="Include records at or after this ISO-8601 timestamp (e.g. 2026-11-29T00:00:00Z).",
    )
    parser.add_argument(
        "--until",
        type=str,
        default=unset,
        help="Include records at or before this ISO-8601 timestamp.",
    )
    parser.add_argument(
        "--severity",
        type=str,
        default=unset,
        help="Minimum alert severity threshold (INFO, LOW, MEDIUM, HIGH, CRITICAL).",
    )
    parser.add_argument(
        "--event-type",
        action="append",
        default=empty_list_default,
        dest="event_types",
        help="Filter by event type (repeatable or comma-separated, e.g. MODIFIED).",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=unset,
        help="Maximum number of alerts/events to include.",
    )
    parser.add_argument(
        "--no-deduplicate",
        action="store_true",
        default=false_default,
        help="Disable alert deduplication and emit one alert per matching record.",
    )
    parser.add_argument(
        "--include-unchanged",
        action="store_true",
        default=false_default,
        help="Include UNCHANGED records if stored in the database.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        default=false_default,
        help="Emit structured JSON output.",
    )


def build_parser() -> argparse.ArgumentParser:
    """Build and return the top-level Sentinel FIM argument parser."""
    subcommand_common = argparse.ArgumentParser(add_help=False)
    _add_common_options(subcommand_common, suppress_defaults=True)

    baseline_common = argparse.ArgumentParser(add_help=False)
    _add_baseline_common_options(baseline_common, suppress_defaults=True)

    report_common = argparse.ArgumentParser(add_help=False)
    _add_report_common_options(report_common, suppress_defaults=True)

    parser = argparse.ArgumentParser(
        prog="sentinel-fim",
        description=f"{__app_name__} — File Integrity Monitoring and Tamper Detection System",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    _add_common_options(parser, suppress_defaults=False)

    subparsers = parser.add_subparsers(
        dest="command",
        title="commands",
        description="Available Sentinel FIM operational and status commands.",
    )

    subparsers.add_parser(
        "status",
        parents=[subcommand_common],
        help="Display Sentinel FIM status and active CLI configuration.",
    )

    hash_parser = subparsers.add_parser(
        "hash",
        parents=[subcommand_common],
        help="Compute SHA-256 hashes and scan metadata for files or directories (Phase 2).",
    )
    hash_parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help="Files or directories to hash (optional if --config provides monitoring.paths).",
    )
    _add_scan_options(hash_parser)
    hash_parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit structured JSON output instead of text.",
    )

    baseline_parser = subparsers.add_parser(
        "baseline",
        parents=[subcommand_common],
        help="Create, verify, inspect, and update HMAC-protected baselines (Phase 3).",
    )
    _add_baseline_common_options(baseline_parser, suppress_defaults=False)
    baseline_subparsers = baseline_parser.add_subparsers(
        dest="baseline_action",
        title="baseline commands",
        description="Available baseline management operations.",
    )

    baseline_create = baseline_subparsers.add_parser(
        "create",
        parents=[subcommand_common, baseline_common],
        help="Create and HMAC-sign an initial baseline from monitored paths.",
    )
    baseline_create.add_argument(
        "--path",
        action="extend",
        nargs="+",
        type=Path,
        default=[],
        dest="paths",
        help="Monitored file(s) or directory(ies) (optional if --config defines monitoring.paths).",
    )
    baseline_create.add_argument(
        "--init-key",
        action="store_true",
        help="Generate a new 256-bit HMAC key file at --key-file if no secret is configured yet.",
    )
    _add_scan_options(baseline_create)

    baseline_subparsers.add_parser(
        "verify",
        parents=[subcommand_common, baseline_common],
        help="Verify HMAC-SHA-256 signature and schema integrity of an existing baseline.",
    )

    baseline_subparsers.add_parser(
        "show",
        parents=[subcommand_common, baseline_common],
        help="Verify and display trusted baseline metadata, entries, and history.",
    )

    baseline_update = baseline_subparsers.add_parser(
        "update",
        parents=[subcommand_common, baseline_common],
        help="Explicitly update a verified baseline while preserving the prior baseline.",
    )
    baseline_update.add_argument(
        "--path",
        action="extend",
        nargs="+",
        type=Path,
        default=[],
        dest="paths",
        help="Monitored file(s) or directory(ies) (optional if --config defines monitoring.paths).",
    )
    baseline_update.add_argument(
        "--confirm",
        action="store_true",
        help="Explicit confirmation required to replace the existing verified baseline.",
    )
    baseline_update.add_argument(
        "--backup-dir",
        type=Path,
        default=None,
        help="Optional directory where the previous verified baseline backup will be preserved.",
    )
    _add_scan_options(baseline_update)

    scan_parser = subparsers.add_parser(
        "scan",
        parents=[subcommand_common],
        help="Verify baseline and scan monitored paths for filesystem changes (Phase 4).",
    )
    scan_parser.add_argument(
        "--path",
        action="extend",
        nargs="+",
        type=Path,
        default=[],
        dest="paths",
        help="Monitored file(s) or directory(ies) (defaults to --config or verified baseline roots).",
    )
    _add_baseline_common_options(scan_parser, suppress_defaults=False)
    _add_scan_options(scan_parser)
    scan_parser.add_argument(
        "--include-unchanged",
        action="store_true",
        help="Include unchanged files when printing text detection output.",
    )
    scan_parser.add_argument(
        "--no-save",
        action="store_true",
        help="Do not persist detection run and events to the SQLite database.",
    )

    monitor_parser = subparsers.add_parser(
        "monitor",
        parents=[subcommand_common],
        help="Start real-time Watchdog monitoring and periodic verification (Phase 5).",
    )
    monitor_parser.add_argument(
        "--path",
        action="extend",
        nargs="+",
        type=Path,
        default=[],
        dest="paths",
        help="Monitored file(s) or directory(ies) (defaults to --config or verified baseline roots).",
    )
    _add_baseline_common_options(monitor_parser, suppress_defaults=False)
    _add_scan_options(monitor_parser)
    monitor_parser.add_argument(
        "--interval",
        type=float,
        default=None,
        help="Periodic full integrity verification interval in seconds (default: config or 300).",
    )
    monitor_parser.add_argument(
        "--debounce",
        type=float,
        default=1.0,
        help="Debounce interval in seconds before verifying burst events (default: 1.0).",
    )
    monitor_parser.add_argument(
        "--max-queue-size",
        type=int,
        default=1000,
        help="Maximum bounded event queue size (default: 1000).",
    )
    monitor_parser.add_argument(
        "--initial-scan",
        action="store_true",
        help="Run one immediate full integrity verification scan on startup.",
    )
    monitor_parser.add_argument(
        "--duration",
        type=float,
        default=None,
        help="Optional monitoring runtime duration in seconds before clean shutdown.",
    )

    report_parser = subparsers.add_parser(
        "report",
        parents=[subcommand_common],
        help="Generate integrity alerts, summaries, and JSON/CSV/Markdown reports (Phase 6).",
    )
    _add_report_common_options(report_parser, suppress_defaults=False)
    report_subparsers = report_parser.add_subparsers(
        dest="report_action",
        title="report commands",
        description="Available alert inspection and report export commands.",
    )

    report_subparsers.add_parser(
        "summary",
        parents=[subcommand_common, report_common],
        help="Display monitoring session, detection run, and alert severity summaries.",
    )

    report_subparsers.add_parser(
        "alerts",
        parents=[subcommand_common, report_common],
        help="List correlated alerts matching optional time, severity, and type filters.",
    )

    report_export = report_subparsers.add_parser(
        "export",
        parents=[subcommand_common, report_common],
        help="Export an auditable report in JSON, CSV, or Markdown format.",
    )
    report_export.add_argument(
        "--format",
        choices=("json", "csv", "markdown"),
        required=True,
        dest="report_format",
        help="Output report format (json, csv, markdown).",
    )
    report_export.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Output file path (or existing directory for auto-named report).",
    )
    report_export.add_argument(
        "--overwrite",
        action="store_true",
        help="Allow overwriting an existing output file.",
    )

    return parser


def _handle_status(args: argparse.Namespace) -> int:
    """Print current status while preserving Phase 1 compatibility."""
    config_state = "not specified"
    if args.config is not None:
        config_state = (
            f"{args.config} (found)"
            if args.config.exists()
            else f"{args.config} (not found)"
        )

    print(f"{__app_name__} v{__version__}")
    print("Stage: Phase 8 (Final Security Audit & Release Readiness) — built on Phase 1 (Project Foundation)")
    print(f"Log level: {args.log_level}")
    print(f"Config path: {config_state}")
    print(
        "Implemented capabilities: CLI skeleton, logging setup, SHA-256 hashing engine, "
        "directory scanner, HMAC-protected baseline management, change detection engine, "
        "real-time Watchdog monitoring & scheduled verification, alert generation & JSON/CSV/Markdown reporting, "
        "security hardening & defensive input/storage/output safeguards"
    )
    print("Pending capabilities: none (Phases 1–8 core implementation & verification complete; CI & online CVE scan depend on external runners)")
    return 0


def _print_hash_text_report(result: ScanResult) -> None:
    """Render a concise human-readable SHA-256 scan report."""
    for item in result.files:
        print(f"{item.sha256}  {item.size_bytes:>10} B  {item.absolute_path}")

    stats = result.statistics
    print("---")
    print(
        f"Scanned roots: {stats.roots_scanned}/{stats.roots_configured} | "
        f"Hashed: {stats.files_hashed} ({stats.total_bytes_hashed} bytes) | "
        f"Excluded: {stats.files_excluded} files, {stats.directories_excluded} dirs | "
        f"Symlinks skipped: {stats.symlinks_skipped} | "
        f"Duplicates skipped: {stats.duplicates_skipped} | "
        f"Errors: {stats.errors_count} | "
        f"Duration: {stats.duration_seconds:.4f}s"
    )
    for err in result.errors:
        print(f"ERROR [{err.status}] {err.path}: {err.message}")


def _handle_hash(args: argparse.Namespace) -> int:
    """Execute a safe read-only SHA-256 hashing scan."""
    cli_logger = get_logger("cli")

    if not args.paths and args.config is None:
        print("Error: Provide one or more target paths or specify --config.")
        return 2

    try:
        if args.config is not None and not args.paths:
            targets, base_scanner = load_scanner_settings_from_config(args.config)
            exclusions = ExclusionRules(
                directories=base_scanner.exclusions.directories + tuple(args.exclude_dir),
                extensions=base_scanner.exclusions.extensions + tuple(args.exclude_ext),
                patterns=base_scanner.exclusions.patterns + tuple(args.exclude_pattern),
                case_sensitive=base_scanner.exclusions.case_sensitive,
            )
            recursive = False if args.no_recursive else base_scanner.recursive
            follow_symlinks = True if args.follow_symlinks else base_scanner.follow_symlinks
        else:
            targets = list(args.paths)
            exclusions = ExclusionRules(
                directories=tuple(args.exclude_dir),
                extensions=tuple(args.exclude_ext),
                patterns=tuple(args.exclude_pattern),
            )
            recursive = not args.no_recursive
            follow_symlinks = bool(args.follow_symlinks)

        scanner = DirectoryScanner(
            recursive=recursive,
            follow_symlinks=follow_symlinks,
            exclusions=exclusions,
            chunk_size=args.chunk_size,
        )
        result = scanner.scan(targets)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        cli_logger.error("Hash scan failed: %s", exc)
        print(f"Error: {exc}")
        return 1

    if args.json_output:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        _print_hash_text_report(result)

    return 0 if result.statistics.errors_count == 0 else 1


def _resolve_baseline_context(
    args: argparse.Namespace,
) -> tuple[RuntimeSettings | None, Path, Path, str, Path, bool]:
    """Resolve baseline file, HMAC key settings, and audit DB from config and CLI."""
    settings: RuntimeSettings | None = None
    if args.config is not None:
        settings = load_runtime_settings(args.config)

    baseline_file = (
        args.baseline_file
        if args.baseline_file is not None
        else (settings.baseline_file if settings else _DEFAULT_BASELINE_FILE)
    )
    key_file = (
        args.key_file
        if args.key_file is not None
        else (settings.hmac_secret_file if settings else _DEFAULT_KEY_FILE)
    )
    env_var = (
        args.env_var
        if args.env_var is not None
        else (settings.hmac_secret_env_var if settings else DEFAULT_ENV_VAR)
    )
    audit_db = (
        args.audit_db
        if args.audit_db is not None
        else (settings.database_path if settings else _DEFAULT_AUDIT_DB)
    )
    prefer_key_file = args.key_file is not None
    return settings, baseline_file, key_file, env_var, audit_db, prefer_key_file


def _run_scan_for_baseline(
    args: argparse.Namespace,
    settings: RuntimeSettings | None,
) -> tuple[list[Path], ScanResult]:
    """Execute a filesystem scan using CLI --path flags or config monitoring settings."""
    if args.paths:
        targets = list(args.paths)
        if settings is not None:
            scanner = build_scanner_from_settings(
                settings,
                extra_dirs=tuple(args.exclude_dir),
                extra_exts=tuple(args.exclude_ext),
                extra_patterns=tuple(args.exclude_pattern),
                no_recursive=bool(args.no_recursive),
                force_follow_symlinks=bool(args.follow_symlinks),
                chunk_size=args.chunk_size,
            )
        else:
            scanner = DirectoryScanner(
                recursive=not args.no_recursive,
                follow_symlinks=bool(args.follow_symlinks),
                exclusions=ExclusionRules(
                    directories=tuple(args.exclude_dir),
                    extensions=tuple(args.exclude_ext),
                    patterns=tuple(args.exclude_pattern),
                ),
                chunk_size=args.chunk_size,
            )
    elif settings is not None and settings.monitoring_paths:
        targets = settings.monitoring_paths
        scanner = build_scanner_from_settings(
            settings,
            extra_dirs=tuple(args.exclude_dir),
            extra_exts=tuple(args.exclude_ext),
            extra_patterns=tuple(args.exclude_pattern),
            no_recursive=bool(args.no_recursive),
            force_follow_symlinks=bool(args.follow_symlinks),
            chunk_size=args.chunk_size,
        )
    else:
        raise ValueError("Provide --path <target> or specify --config with monitoring.paths.")

    return targets, scanner.scan(targets)


def _handle_baseline(args: argparse.Namespace, baseline_parser: argparse.ArgumentParser) -> int:
    """Dispatch `baseline create|verify|show|update` commands."""
    cli_logger = get_logger("cli")

    if args.baseline_action is None:
        baseline_parser.print_help()
        return 0

    try:
        settings, baseline_file, key_file, env_var, audit_db, prefer_key_file = (
            _resolve_baseline_context(args)
        )
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        cli_logger.error("Failed loading baseline configuration: %s", exc)
        print(f"Error: {exc}")
        return 1

    audit_store = BaselineAuditStore(audit_db)
    manager = BaselineManager(
        env_var=env_var,
        key_file=key_file,
        prefer_key_file=prefer_key_file,
        audit_store=audit_store,
    )

    if args.baseline_action == "create":
        try:
            if args.init_key:
                try:
                    resolve_hmac_secret(
                        env_var=env_var,
                        key_file=key_file,
                        prefer_key_file=prefer_key_file,
                    )
                except KeyUnavailableError:
                    created_key_path = generate_hmac_secret_file(key_file, overwrite=False)
                    if not args.json_output:
                        print(f"Generated 256-bit HMAC key file: {created_key_path}")

            _, scan_result = _run_scan_for_baseline(args, settings)
            doc = manager.create_baseline(scan_result, baseline_file)
        except (BaselineError, BaselineIntegrityError, ValueError, OSError) as exc:
            cli_logger.error("Baseline creation failed: %s", exc)
            if args.json_output:
                print(json.dumps({"success": False, "error": str(exc)}, indent=2))
            else:
                print(f"Error: {exc}")
            return 1

        if args.json_output:
            print(
                json.dumps(
                    {
                        "success": True,
                        "baseline_path": str(baseline_file),
                        "baseline_version": doc.baseline_version,
                        "schema_version": doc.schema_version,
                        "algorithm": doc.algorithm,
                        "entry_count": len(doc.entries),
                        "monitored_roots": doc.monitored_roots,
                    },
                    indent=2,
                )
            )
        else:
            print(
                f"Baseline created successfully at '{baseline_file}' "
                f"(version {doc.baseline_version}, {len(doc.entries)} entries)."
            )
        return 0

    if args.baseline_action == "verify":
        result = manager.verify_and_load(baseline_file)
        if args.json_output:
            print(json.dumps(result.to_dict(), indent=2))
        else:
            prefix = "VERIFIED" if result.verified else "FAILED"
            print(f"[{prefix}] ({result.status}) {result.message}")
            if result.verified and result.document is not None:
                print(
                    f"Baseline v{result.document.baseline_version} | "
                    f"Schema {result.document.schema_version} | "
                    f"Entries: {len(result.document.entries)} | "
                    f"Key source: {result.key_source}"
                )
        return 0 if result.verified else 1

    if args.baseline_action == "show":
        result = manager.verify_and_load(baseline_file)
        if not result.verified or result.document is None:
            if args.json_output:
                print(json.dumps(result.to_dict(), indent=2))
            else:
                print(f"Refused to display unverified baseline ({result.status}): {result.message}")
            return 1

        doc = result.document
        if args.json_output:
            print(json.dumps(doc.to_dict(), indent=2))
        else:
            print(f"Baseline: {baseline_file}")
            print(
                f"Schema: v{doc.schema_version} | Baseline Version: v{doc.baseline_version} | "
                f"Algorithm: {doc.algorithm}"
            )
            print(f"Created: {doc.created_at} | Updated: {doc.updated_at}")
            print(f"Monitored roots ({len(doc.monitored_roots)}):")
            for root in doc.monitored_roots:
                print(f"  - {root}")
            print(f"Entries ({len(doc.entries)}):")
            for entry in doc.entries:
                print(f"  {entry.sha256}  {entry.size_bytes:>10} B  {entry.relative_path}")
            print(f"History ({len(doc.history)}):")
            for item in doc.history:
                backup_note = f" (backup: {item.previous_baseline_backup})" if item.previous_baseline_backup else ""
                print(
                    f"  v{item.baseline_version} {item.operation} @ {item.timestamp} "
                    f"[{item.entry_count} entries]{backup_note}"
                )
        return 0

    if args.baseline_action == "update":
        if not args.confirm:
            msg = "Baseline update requires explicit --confirm flag."
            audit_store.record_event(
                event_type=BaselineAuditEventType.BASELINE_REJECTED,
                baseline_path=baseline_file,
                status="confirmation_required",
                details=msg,
            )
            if args.json_output:
                print(json.dumps({"success": False, "error": msg}, indent=2))
            else:
                print(f"Error: {msg}")
            return 1

        try:
            _, scan_result = _run_scan_for_baseline(args, settings)
            new_doc, backup_path = manager.update_baseline(
                scan_result,
                baseline_file,
                confirm=True,
                backup_dir=args.backup_dir,
            )
        except (BaselineError, BaselineIntegrityError, ValueError, OSError) as exc:
            cli_logger.error("Baseline update failed: %s", exc)
            if args.json_output:
                print(json.dumps({"success": False, "error": str(exc)}, indent=2))
            else:
                print(f"Error: {exc}")
            return 1

        if args.json_output:
            print(
                json.dumps(
                    {
                        "success": True,
                        "baseline_path": str(baseline_file),
                        "baseline_version": new_doc.baseline_version,
                        "entry_count": len(new_doc.entries),
                        "previous_backup": str(backup_path),
                    },
                    indent=2,
                )
            )
        else:
            print(
                f"Baseline updated to v{new_doc.baseline_version} ({len(new_doc.entries)} entries). "
                f"Previous baseline preserved at '{backup_path}'."
            )
        return 0

    baseline_parser.print_help()
    return 1


def _print_detection_text_report(
    report: DetectionReport,
    *,
    include_unchanged: bool = False,
) -> None:
    """Render structured detection events and statistics to stdout."""
    print(
        f"Detection Run: {report.run_id} | Baseline v{report.baseline_version} "
        f"({report.baseline_path})"
    )
    print(f"Timestamp: {report.detection_timestamp}")

    events_to_show = report.events if include_unchanged else report.change_events
    if events_to_show:
        print("Events:")
        for event in events_to_show:
            tag = str(event.event_type).upper()
            sev = str(event.severity).upper()
            path_desc = (
                f"{event.previous_path} -> {event.file_path}"
                if event.previous_path is not None
                else event.file_path
            )
            print(f"  [{tag}] ({sev}) {path_desc} | status={event.verification_status}")
    else:
        print("Events: none (all baseline entries verified unchanged)")

    stats = report.statistics
    print("---")
    print(
        f"Baseline entries: {stats.total_baseline_entries} | "
        f"Scanned files: {stats.total_scanned_files} | "
        f"Unchanged: {stats.unchanged_files} | "
        f"Modified: {stats.modified_files} | "
        f"Deleted: {stats.deleted_files} | "
        f"Created: {stats.created_files} | "
        f"Likely renamed: {stats.likely_renamed_files} | "
        f"Ambiguous candidates: {stats.ambiguous_rename_candidates} | "
        f"Inconclusive: {stats.inconclusive_files} | "
        f"Scan errors: {stats.scan_errors}"
    )


def _handle_scan(args: argparse.Namespace) -> int:
    """Verify baseline authenticity, scan paths, detect changes, and store results."""
    cli_logger = get_logger("cli")

    try:
        settings, baseline_file, key_file, env_var, audit_db, prefer_key_file = (
            _resolve_baseline_context(args)
        )
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        cli_logger.error("Failed loading scan configuration: %s", exc)
        if args.json_output:
            print(json.dumps({"success": False, "error": str(exc)}, indent=2))
        else:
            print(f"Error: {exc}")
        return 1

    audit_store = BaselineAuditStore(audit_db)
    manager = BaselineManager(
        env_var=env_var,
        key_file=key_file,
        prefer_key_file=prefer_key_file,
        audit_store=audit_store,
    )

    verification = manager.verify_and_load(baseline_file)
    if not verification.verified or verification.document is None:
        if args.json_output:
            print(
                json.dumps(
                    {
                        "success": False,
                        "error": verification.message,
                        "verification": verification.to_dict(),
                    },
                    indent=2,
                )
            )
        else:
            print(
                f"Refused comparison: baseline verification failed "
                f"({verification.status}): {verification.message}"
            )
        return 1

    try:
        if args.paths:
            targets = list(args.paths)
        elif settings is not None and settings.monitoring_paths:
            targets = settings.monitoring_paths
        else:
            targets = [Path(root) for root in verification.document.monitored_roots]

        if settings is not None:
            scanner = build_scanner_from_settings(
                settings,
                extra_dirs=tuple(args.exclude_dir),
                extra_exts=tuple(args.exclude_ext),
                extra_patterns=tuple(args.exclude_pattern),
                no_recursive=bool(args.no_recursive),
                force_follow_symlinks=bool(args.follow_symlinks),
                chunk_size=args.chunk_size,
            )
        else:
            scanner = DirectoryScanner(
                recursive=not args.no_recursive,
                follow_symlinks=bool(args.follow_symlinks),
                exclusions=ExclusionRules(
                    directories=tuple(args.exclude_dir),
                    extensions=tuple(args.exclude_ext),
                    patterns=tuple(args.exclude_pattern),
                ),
                chunk_size=args.chunk_size,
            )

        scan_result = scanner.scan(targets)
        engine = ChangeDetectionEngine()
        report = engine.detect(verification, scan_result)

        if not args.no_save:
            event_store = DetectionEventStore(audit_db)
            event_store.record_report(report, include_unchanged=False)
    except (BaselineError, ValueError, OSError) as exc:
        cli_logger.error("Integrity scan failed: %s", exc)
        if args.json_output:
            print(json.dumps({"success": False, "error": str(exc)}, indent=2))
        else:
            print(f"Error: {exc}")
        return 1

    if args.json_output:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        _print_detection_text_report(report, include_unchanged=bool(args.include_unchanged))

    return 2 if report.has_findings else 0


def _wait_for_monitor_stop(duration: float | None) -> None:
    """Block until monitoring duration expires or KeyboardInterrupt arrives."""
    stop_wait = threading.Event()
    if duration is not None:
        stop_wait.wait(timeout=duration)
    else:
        while not stop_wait.wait(timeout=0.5):
            pass


def _handle_monitor(args: argparse.Namespace) -> int:
    """Start real-time Watchdog monitoring and periodic integrity verification."""
    cli_logger = get_logger("cli")

    try:
        settings, baseline_file, key_file, env_var, audit_db, prefer_key_file = (
            _resolve_baseline_context(args)
        )
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        cli_logger.error("Failed loading monitoring configuration: %s", exc)
        if args.json_output:
            print(json.dumps({"success": False, "error": str(exc)}, indent=2))
        else:
            print(f"Error: {exc}")
        return 1

    if not math.isfinite(float(args.debounce)) or args.debounce < 0 or args.debounce > MAX_DEBOUNCE_SECONDS:
        print(f"Error: --debounce must be a finite value between 0 and {MAX_DEBOUNCE_SECONDS}.")
        return 1
    if args.max_queue_size <= 0 or args.max_queue_size > MAX_QUEUE_SIZE_LIMIT:
        print(f"Error: --max-queue-size must be between 1 and {MAX_QUEUE_SIZE_LIMIT}.")
        return 1
    if args.duration is not None and (
        not math.isfinite(float(args.duration)) or args.duration < 0 or args.duration > MAX_SCAN_INTERVAL_SECONDS
    ):
        print(f"Error: --duration must be a finite value between 0 and {MAX_SCAN_INTERVAL_SECONDS}.")
        return 1

    interval_seconds = (
        args.interval
        if args.interval is not None
        else (settings.periodic_scan_interval_seconds if settings else 300.0)
    )
    if (
        not math.isfinite(float(interval_seconds))
        or interval_seconds <= 0
        or interval_seconds > MAX_SCAN_INTERVAL_SECONDS
    ):
        print(f"Error: --interval must be a finite value between 0 and {MAX_SCAN_INTERVAL_SECONDS}.")
        return 1

    try:
        validate_chunk_size(args.chunk_size)
    except ValueError as exc:
        print(f"Error: {exc}")
        return 1

    # Verify baseline first to determine fallback roots safely without trusting invalid baselines
    precheck_manager = BaselineManager(
        env_var=env_var,
        key_file=key_file,
        prefer_key_file=prefer_key_file,
        audit_store=BaselineAuditStore(audit_db),
    )
    precheck = precheck_manager.verify_and_load(baseline_file, record_audit=False)
    if not precheck.verified or precheck.document is None:
        if args.json_output:
            print(
                json.dumps(
                    {
                        "success": False,
                        "error": precheck.message,
                        "verification": precheck.to_dict(),
                    },
                    indent=2,
                )
            )
        else:
            print(
                f"Refused monitoring startup: baseline verification failed "
                f"({precheck.status}): {precheck.message}"
            )
        return 1

    if args.paths:
        targets = list(args.paths)
    elif settings is not None and settings.monitoring_paths:
        targets = settings.monitoring_paths
    else:
        targets = [Path(root) for root in precheck.document.monitored_roots]

    if settings is not None:
        exclusions = ExclusionRules(
            directories=settings.exclusions.directories + tuple(args.exclude_dir),
            extensions=settings.exclusions.extensions + tuple(args.exclude_ext),
            patterns=settings.exclusions.patterns + tuple(args.exclude_pattern),
            case_sensitive=settings.exclusions.case_sensitive,
        )
        recursive = False if args.no_recursive else settings.recursive
        follow_symlinks = True if args.follow_symlinks else settings.follow_symlinks
    else:
        exclusions = ExclusionRules(
            directories=tuple(args.exclude_dir),
            extensions=tuple(args.exclude_ext),
            patterns=tuple(args.exclude_pattern),
        )
        recursive = not args.no_recursive
        follow_symlinks = bool(args.follow_symlinks)

    mon_config = MonitoringConfig(
        monitored_paths=targets,
        baseline_file=baseline_file,
        database_path=audit_db,
        key_file=key_file,
        env_var=env_var,
        prefer_key_file=prefer_key_file,
        recursive=recursive,
        follow_symlinks=follow_symlinks,
        exclusions=exclusions,
        chunk_size=args.chunk_size,
        scan_interval_seconds=interval_seconds,
        debounce_seconds=float(args.debounce),
        max_queue_size=int(args.max_queue_size),
        run_initial_scan=bool(args.initial_scan),
        log_file=args.log_file,
    )

    output_lock = threading.Lock()

    def _on_event_report(report: DetectionReport, sample_paths: list[str], coalesced: int) -> None:
        with output_lock:
            if args.json_output:
                print(
                    json.dumps(
                        {
                            "type": "event_verification",
                            "coalesced_events": coalesced,
                            "sample_paths": sample_paths[:10],
                            "report": report.to_dict(),
                        }
                    ),
                    flush=True,
                )
            else:
                st = report.statistics
                print(
                    f"[EVENT VERIFICATION] run={report.run_id} coalesced={coalesced} | "
                    f"modified={st.modified_files} deleted={st.deleted_files} "
                    f"created={st.created_files} renamed={st.likely_renamed_files} "
                    f"inconclusive={st.inconclusive_files}",
                    flush=True,
                )
                for ev in report.change_events:
                    path_desc = (
                        f"{ev.previous_path} -> {ev.file_path}"
                        if ev.previous_path is not None
                        else ev.file_path
                    )
                    print(
                        f"  [{str(ev.event_type).upper()}] ({str(ev.severity).upper()}) {path_desc}",
                        flush=True,
                    )

    def _on_scheduled_report(report: DetectionReport) -> None:
        with output_lock:
            if args.json_output:
                print(
                    json.dumps({"type": "scheduled_scan", "report": report.to_dict()}),
                    flush=True,
                )
            else:
                st = report.statistics
                print(
                    f"[SCHEDULED SCAN] run={report.run_id} | "
                    f"unchanged={st.unchanged_files} modified={st.modified_files} "
                    f"deleted={st.deleted_files} created={st.created_files} "
                    f"renamed={st.likely_renamed_files} inconclusive={st.inconclusive_files}",
                    flush=True,
                )

    def _on_error(error_type: str, path: str, message: str) -> None:
        with output_lock:
            if args.json_output:
                print(
                    json.dumps(
                        {
                            "type": "monitoring_error",
                            "error_type": error_type,
                            "path": path,
                            "message": message,
                        }
                    ),
                    flush=True,
                )
            else:
                loc = f" ({path})" if path else ""
                print(f"[MONITOR ERROR] {error_type}{loc}: {message}", flush=True)

    controller = MonitoringController(
        mon_config,
        on_event_report=_on_event_report,
        on_scheduled_report=_on_scheduled_report,
        on_error=_on_error,
    )

    try:
        started_targets = controller.start()
    except (BaselineError, WatcherError, ValueError, OSError) as exc:
        cli_logger.error("Monitoring startup failed: %s", exc)
        if args.json_output:
            print(json.dumps({"success": False, "error": str(exc)}, indent=2))
        else:
            print(f"Error starting monitoring: {exc}")
        return 1

    with output_lock:
        if args.json_output:
            print(
                json.dumps(
                    {
                        "type": "session_started",
                        "session_id": controller.session_id,
                        "baseline_path": str(baseline_file),
                        "baseline_version": precheck.document.baseline_version,
                        "monitored_roots": [str(t.configured_root) for t in started_targets],
                        "scan_interval_seconds": interval_seconds,
                        "debounce_seconds": args.debounce,
                    }
                ),
                flush=True,
            )
        else:
            print(f"Sentinel FIM Monitoring Started (session: {controller.session_id})")
            print(
                f"Baseline: {baseline_file} (v{precheck.document.baseline_version}, verified)"
            )
            print(
                f"Recursive: {recursive} | Follow symlinks: {follow_symlinks} | "
                f"Debounce: {args.debounce}s | Periodic scan: {interval_seconds}s"
            )
            print("Monitored directories/files:")
            for target in started_targets:
                print(f"  - {target.configured_root}")
            print("Monitoring active. Press Ctrl+C to stop gracefully.", flush=True)

    try:
        _wait_for_monitor_stop(args.duration)
    except KeyboardInterrupt:
        if not args.json_output:
            print("\nShutdown requested (Ctrl+C). Draining events and closing cleanly...")
    finally:
        final_status = controller.stop()

    with output_lock:
        if args.json_output:
            print(json.dumps({"type": "session_stopped", "status": final_status.to_dict()}))
        else:
            print(
                f"Monitoring stopped ({final_status.session_id}): "
                f"received={final_status.events_received}, "
                f"processed={final_status.events_processed}, "
                f"dropped={final_status.events_dropped}, "
                f"verifications={final_status.verifications_completed}, "
                f"scheduled_scans={final_status.scheduled_scans_completed}, "
                f"errors={final_status.errors_count}"
            )
    return 0


def _resolve_report_output_path(
    output_arg: Path | None,
    *,
    fmt: ReportFormat,
    default_dir: Path,
) -> Path:
    ext_map = {
        ReportFormat.JSON: ".json",
        ReportFormat.CSV: ".csv",
        ReportFormat.MARKDOWN: ".md",
    }
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    default_filename = f"sentinel_report_{stamp}{ext_map[fmt]}"

    if output_arg is None:
        return default_dir / default_filename
    if output_arg.exists() and output_arg.is_dir():
        return output_arg / default_filename
    return output_arg


def _handle_report(args: argparse.Namespace, report_parser: argparse.ArgumentParser) -> int:
    """Handle `report summary`, `report alerts`, and `report export` commands."""
    cli_logger = get_logger("cli")

    if args.report_action is None:
        report_parser.print_help()
        return 0

    try:
        settings: RuntimeSettings | None = (
            load_runtime_settings(args.config) if args.config is not None else None
        )
        db_path = (
            args.report_db
            if args.report_db is not None
            else (settings.database_path if settings else _DEFAULT_AUDIT_DB)
        )
        default_report_dir = (
            settings.reporting_output_directory if settings else _DEFAULT_REPORT_DIR
        )
        report_filter = ReportFilter.from_inputs(
            since=args.since,
            until=args.until,
            min_severity=args.severity,
            event_types=args.event_types,
            limit=args.limit,
            deduplicate=not bool(args.no_deduplicate),
            include_unchanged=bool(args.include_unchanged),
        )
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        cli_logger.error("Invalid report filter or configuration: %s", exc)
        if getattr(args, "json_output", False):
            print(json.dumps({"success": False, "error": str(exc)}, indent=2))
        else:
            print(f"Error: {exc}")
        return 1

    if not db_path.is_file():
        msg = f"Event database not found at '{db_path}'. Run 'scan' or 'monitor' first."
        if getattr(args, "json_output", False):
            print(json.dumps({"success": False, "error": msg}, indent=2))
        else:
            print(f"Error: {msg}")
        return 1

    try:
        event_store = DetectionEventStore(db_path)
        audit_store = BaselineAuditStore(db_path)
        service = ReportService(AlertEngine())
        report = service.build_report(
            event_store=event_store,
            audit_store=audit_store,
            report_filter=report_filter,
        )
    except (DatabaseIntegrityError, ValueError, OSError) as exc:
        cli_logger.error("Failed reading database for report: %s", exc)
        if getattr(args, "json_output", False):
            print(json.dumps({"success": False, "error": str(exc)}, indent=2))
        else:
            print(f"Error: {exc}")
        return 1

    if args.report_action == "summary":
        if args.json_output:
            print(
                json.dumps(
                    {
                        "report_schema_version": report.report_schema_version,
                        "generated_at": report.generated_at,
                        "filters": report.filters.to_dict(),
                        "monitoring_period": report.monitoring_period,
                        "summary": report.summary,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            summary = report.summary
            sev = summary["severity_breakdown"]
            period = report.monitoring_period
            print(f"Sentinel FIM Report Summary (db: {db_path})")
            print(
                f"Period: {period['earliest_record'] or 'N/A'} -> "
                f"{period['latest_record'] or 'N/A'}"
            )
            print(
                f"Runs: {summary['total_detection_runs']} | "
                f"Sessions: {summary['total_monitoring_sessions']} | "
                f"Raw events: {summary['total_raw_events']} | "
                f"Alerts: {summary['total_alerts']}"
            )
            print(
                f"Severities: CRITICAL={sev['critical']} HIGH={sev['high']} "
                f"MEDIUM={sev['medium']} LOW={sev['low']} INFO={sev['info']}"
            )
            print(
                f"Inconclusive: {summary['inconclusive_count']} | "
                f"Health issues: {summary['monitoring_health_issues_count']}"
            )
        return 0

    if args.report_action == "alerts":
        if args.json_output:
            print(
                json.dumps(
                    {
                        "report_schema_version": report.report_schema_version,
                        "generated_at": report.generated_at,
                        "total_alerts": len(report.alerts),
                        "alerts": [alert.to_dict() for alert in report.alerts],
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            if not report.alerts:
                print("No alerts matched the specified filters.")
                return 0
            print(f"Alerts ({len(report.alerts)}):")
            for alert in report.alerts:
                print(
                    f"  [{str(alert.severity).upper()}] {alert.alert_id} | {alert.event_type} | "
                    f"{alert.primary_path} | count={alert.occurrence_count} | last={alert.last_seen}"
                )
                print(f"    Fact: {alert.explanation}")
        return 0

    if args.report_action == "export":
        fmt = ReportFormat(args.report_format)
        protected_targets: list[Path] = [
            db_path,
            _DEFAULT_AUDIT_DB,
            _DEFAULT_BASELINE_FILE,
            signature_path_for(_DEFAULT_BASELINE_FILE),
            _DEFAULT_KEY_FILE,
        ]
        if settings is not None:
            protected_targets.extend(
                [
                    settings.baseline_file,
                    signature_path_for(settings.baseline_file),
                    settings.hmac_secret_file,
                    settings.database_path,
                ]
            )
        # Also protect any baseline paths referenced anywhere in this database
        try:
            for run_rec in event_store.query_runs(limit=100):
                if run_rec.baseline_path:
                    protected_targets.append(Path(run_rec.baseline_path))
            for sess_rec in event_store.query_monitoring_sessions(limit=100):
                if sess_rec.baseline_path:
                    protected_targets.append(Path(sess_rec.baseline_path))
            for audit_rec in audit_store.list_events(limit=100):
                if audit_rec.baseline_path:
                    protected_targets.append(Path(audit_rec.baseline_path))
        except (DatabaseIntegrityError, ValueError, OSError):
            pass
        try:
            output_path = _resolve_report_output_path(
                args.output,
                fmt=fmt,
                default_dir=default_report_dir,
            )
            written_path = export_report_file(
                report,
                output_path,
                fmt=fmt,
                overwrite=bool(args.overwrite),
                protected_paths=protected_targets,
            )
        except (FileExistsError, IsADirectoryError, ValueError, OSError) as exc:
            cli_logger.error("Report export failed: %s", exc)
            if args.json_output:
                print(json.dumps({"success": False, "error": str(exc)}, indent=2))
            else:
                print(f"Error: {exc}")
            return 1

        if args.json_output:
            print(
                json.dumps(
                    {
                        "success": True,
                        "format": str(fmt),
                        "output_path": str(written_path),
                        "total_alerts": report.summary["total_alerts"],
                    },
                    indent=2,
                )
            )
        else:
            print(
                f"Exported {str(fmt).upper()} report ({report.summary['total_alerts']} alert(s)) "
                f"to '{written_path}'."
            )
        return 0

    report_parser.print_help()
    return 1


def main(argv: Sequence[str] | None = None) -> int:
    """Parse CLI arguments, configure logging, and dispatch subcommands."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help()
        return 0

    try:
        package_logger = configure_logging(level=args.log_level, log_file=args.log_file)
    except ValueError as exc:
        print(f"Error: {exc}")
        return 1
    cli_logger = get_logger("cli")

    try:
        if args.command == "status":
            cli_logger.debug("Running status command.")
            return _handle_status(args)

        if args.command == "hash":
            cli_logger.debug("Running Phase 2 hash scan command.")
            return _handle_hash(args)

        if args.command == "baseline":
            cli_logger.debug("Running Phase 3 baseline command.")
            subparsers_actions = [
                action
                for action in parser._actions
                if isinstance(action, argparse._SubParsersAction)
            ]
            baseline_parser = subparsers_actions[0].choices["baseline"]
            return _handle_baseline(args, baseline_parser)

        if args.command == "scan":
            cli_logger.debug("Running Phase 4 change detection scan command.")
            return _handle_scan(args)

        if args.command == "monitor":
            cli_logger.debug("Running Phase 5 real-time monitoring command.")
            return _handle_monitor(args)

        if args.command == "report":
            cli_logger.debug("Running Phase 6 alert/reporting command.")
            subparsers_actions = [
                action
                for action in parser._actions
                if isinstance(action, argparse._SubParsersAction)
            ]
            report_parser = subparsers_actions[0].choices["report"]
            return _handle_report(args, report_parser)

        planned_phase = _PLANNED_PHASE_BY_COMMAND.get(args.command)
        if planned_phase is not None:
            message = (
                f"Command '{args.command}' is a CLI placeholder and is not yet "
                f"implemented (scheduled for {planned_phase})."
            )
            cli_logger.warning(message)
            print(message)
            return 1

        parser.print_help()
        return 1
    finally:
        if args.log_file is not None:
            close_logger_handlers(package_logger)
