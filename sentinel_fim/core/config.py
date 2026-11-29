"""Shared configuration loading helpers for Sentinel FIM."""

from __future__ import annotations

import math
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentinel_fim.alerts.engine import parse_severity
from sentinel_fim.core.scanner import (
    DirectoryScanner,
    ExclusionRules,
    load_json_config_object,
    require_bool_setting,
)
from sentinel_fim.logging_config import MAX_LOG_BACKUP_COUNT, MAX_LOG_BYTES, VALID_LOG_LEVELS
from sentinel_fim.security.baseline_integrity import DEFAULT_ENV_VAR

MAX_SCAN_INTERVAL_CONFIG_SECONDS = 86_400.0 * 30.0


@dataclass(frozen=True, slots=True)
class RuntimeSettings:
    """Resolved runtime configuration loaded from a Sentinel FIM JSON file."""

    monitoring_paths: list[Path]
    recursive: bool
    follow_symlinks: bool
    exclusions: ExclusionRules
    baseline_file: Path
    hmac_secret_env_var: str
    hmac_secret_file: Path
    database_path: Path
    periodic_scan_interval_seconds: float = 300.0
    alerts_minimum_severity: str = "LOW"
    reporting_output_directory: Path = Path("reports")


def _resolve_cli_path(raw_value: str) -> Path:
    candidate = Path(raw_value)
    if not candidate.is_absolute():
        return Path(os.path.abspath(candidate))
    return candidate


def _require_non_empty_str(value: Any, *, field_name: str, default: str | None = None) -> str:
    """Validate string configuration values without silently coercing non-strings."""
    if value is None and default is not None:
        return default
    if not isinstance(value, str):
        raise ValueError(f"Configuration field '{field_name}' must be a string.")
    if "\x00" in value:
        raise ValueError(f"Configuration field '{field_name}' must not contain NUL bytes.")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"Configuration field '{field_name}' must not be empty.")
    return cleaned


def load_runtime_settings(config_path: str | Path) -> RuntimeSettings:
    """Parse monitoring, baseline, and storage settings from a JSON config file."""
    raw = load_json_config_object(config_path)

    monitoring = raw.get("monitoring", {})
    if not isinstance(monitoring, dict):
        raise ValueError("Configuration 'monitoring' section must be a JSON object.")

    raw_paths = monitoring.get("paths", [])
    if not isinstance(raw_paths, list):
        raise ValueError("'monitoring.paths' must be a list.")

    monitoring_paths: list[Path] = []
    for item in raw_paths:
        text = _require_non_empty_str(item, field_name="monitoring.paths[]")
        monitoring_paths.append(_resolve_cli_path(text))

    baseline_cfg = raw.get("baseline", {})
    if not isinstance(baseline_cfg, dict):
        raise ValueError("Configuration 'baseline' section must be a JSON object.")

    storage_cfg = raw.get("storage", {})
    if not isinstance(storage_cfg, dict):
        raise ValueError("Configuration 'storage' section must be a JSON object.")

    baseline_file_raw = _require_non_empty_str(
        baseline_cfg.get("file_path"),
        field_name="baseline.file_path",
        default="data/baseline.json",
    )
    hmac_env_raw = _require_non_empty_str(
        baseline_cfg.get("hmac_secret_env_var"),
        field_name="baseline.hmac_secret_env_var",
        default=DEFAULT_ENV_VAR,
    )
    if "=" in hmac_env_raw or any(ch.isspace() for ch in hmac_env_raw):
        raise ValueError(
            "Configuration field 'baseline.hmac_secret_env_var' must be a valid environment variable name."
        )
    hmac_file_raw = _require_non_empty_str(
        baseline_cfg.get("hmac_secret_file"),
        field_name="baseline.hmac_secret_file",
        default="secrets/hmac.key",
    )
    db_path_raw = _require_non_empty_str(
        storage_cfg.get("database_path"),
        field_name="storage.database_path",
        default="data/sentinel_fim.db",
    )

    interval_raw = monitoring.get("periodic_scan_interval_seconds", 300.0)
    if (
        isinstance(interval_raw, bool)
        or not isinstance(interval_raw, (int, float))
        or not math.isfinite(float(interval_raw))
        or float(interval_raw) <= 0
        or float(interval_raw) > MAX_SCAN_INTERVAL_CONFIG_SECONDS
    ):
        raise ValueError(
            f"'monitoring.periodic_scan_interval_seconds' must be a finite number between 0 and {MAX_SCAN_INTERVAL_CONFIG_SECONDS}."
        )

    alerts_cfg = raw.get("alerts", {})
    if not isinstance(alerts_cfg, dict):
        raise ValueError("Configuration 'alerts' section must be a JSON object.")
    min_severity_str = _require_non_empty_str(
        alerts_cfg.get("minimum_severity"),
        field_name="alerts.minimum_severity",
        default="LOW",
    )
    min_severity_raw = str(parse_severity(min_severity_str)).upper()

    reporting_cfg = raw.get("reporting", {})
    if not isinstance(reporting_cfg, dict):
        raise ValueError("Configuration 'reporting' section must be a JSON object.")
    report_dir_raw = _require_non_empty_str(
        reporting_cfg.get("output_directory"),
        field_name="reporting.output_directory",
        default="reports",
    )

    logging_cfg = raw.get("logging", {})
    if logging_cfg is not None:
        if not isinstance(logging_cfg, dict):
            raise ValueError("Configuration 'logging' section must be a JSON object.")
        if "level" in logging_cfg and logging_cfg["level"] is not None:
            level_str = _require_non_empty_str(
                logging_cfg["level"], field_name="logging.level"
            ).upper()
            if level_str not in VALID_LOG_LEVELS:
                raise ValueError(f"Unsupported 'logging.level': {level_str}")
        for log_key in ("file_path", "file"):
            if log_key in logging_cfg and logging_cfg[log_key] is not None:
                _require_non_empty_str(logging_cfg[log_key], field_name=f"logging.{log_key}")
        if "max_bytes" in logging_cfg and logging_cfg["max_bytes"] is not None:
            mb = logging_cfg["max_bytes"]
            if isinstance(mb, bool) or not isinstance(mb, int) or mb <= 0 or mb > MAX_LOG_BYTES:
                raise ValueError(
                    f"'logging.max_bytes' must be an integer between 1 and {MAX_LOG_BYTES}."
                )
        if "backup_count" in logging_cfg and logging_cfg["backup_count"] is not None:
            bc = logging_cfg["backup_count"]
            if (
                isinstance(bc, bool)
                or not isinstance(bc, int)
                or bc < 0
                or bc > MAX_LOG_BACKUP_COUNT
            ):
                raise ValueError(
                    f"'logging.backup_count' must be an integer between 0 and {MAX_LOG_BACKUP_COUNT}."
                )

    recursive = require_bool_setting(
        monitoring.get("recursive"), field_name="monitoring.recursive", default=True
    )
    follow_symlinks = require_bool_setting(
        monitoring.get("follow_symlinks"), field_name="monitoring.follow_symlinks", default=False
    )

    return RuntimeSettings(
        monitoring_paths=monitoring_paths,
        recursive=recursive,
        follow_symlinks=follow_symlinks,
        exclusions=ExclusionRules.from_dict(monitoring.get("exclusions")),
        baseline_file=_resolve_cli_path(baseline_file_raw),
        hmac_secret_env_var=hmac_env_raw,
        hmac_secret_file=_resolve_cli_path(hmac_file_raw),
        database_path=_resolve_cli_path(db_path_raw),
        periodic_scan_interval_seconds=float(interval_raw),
        alerts_minimum_severity=min_severity_raw,
        reporting_output_directory=_resolve_cli_path(report_dir_raw),
    )


def build_scanner_from_settings(
    settings: RuntimeSettings,
    *,
    extra_dirs: tuple[str, ...] = (),
    extra_exts: tuple[str, ...] = (),
    extra_patterns: tuple[str, ...] = (),
    no_recursive: bool = False,
    force_follow_symlinks: bool = False,
    chunk_size: int = 65_536,
) -> DirectoryScanner:
    """Create a DirectoryScanner combining config file settings and CLI overrides."""
    merged_exclusions = ExclusionRules(
        directories=settings.exclusions.directories + extra_dirs,
        extensions=settings.exclusions.extensions + extra_exts,
        patterns=settings.exclusions.patterns + extra_patterns,
        case_sensitive=settings.exclusions.case_sensitive,
    )
    return DirectoryScanner(
        recursive=False if no_recursive else settings.recursive,
        follow_symlinks=True if force_follow_symlinks else settings.follow_symlinks,
        exclusions=merged_exclusions,
        chunk_size=chunk_size,
    )
