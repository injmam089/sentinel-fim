"""Baseline creation, validation, HMAC-authenticated loading, and controlled updates."""

from __future__ import annotations

import json
import math
import ntpath
import os
import tempfile
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Any, Sequence

from sentinel_fim.core.models import FileMetadata, ScanResult
from sentinel_fim.crypto.hasher import HASH_ALGORITHM
from sentinel_fim.logging_config import get_logger
from sentinel_fim.security.baseline_integrity import (
    DEFAULT_ENV_VAR,
    KeyUnavailableError,
    SignatureVerificationStatus,
    atomic_write_bytes,
    compute_hmac_sha256,
    resolve_hmac_secret,
    serialize_signature_document,
    signature_path_for,
    verify_baseline_signature,
)
from sentinel_fim.storage.audit import BaselineAuditEventType, BaselineAuditStore

BASELINE_SCHEMA_VERSION = "1.0"
SUPPORTED_SCHEMA_VERSIONS = (BASELINE_SCHEMA_VERSION,)
SUPPORTED_HASH_ALGORITHMS = (HASH_ALGORITHM,)
_SHA256_HEX_LEN = 64

_REQUIRED_TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "baseline_version",
        "algorithm",
        "created_at",
        "updated_at",
        "monitored_roots",
        "entries",
        "history",
    }
)
_REQUIRED_ENTRY_KEYS = frozenset(
    {
        "relative_path",
        "root_path",
        "sha256",
        "size_bytes",
        "modified_timestamp",
        "modified_iso",
        "file_type",
        "extension",
    }
)
_REQUIRED_HISTORY_KEYS = frozenset(
    {
        "baseline_version",
        "operation",
        "timestamp",
        "entry_count",
        "previous_baseline_backup",
    }
)

_LOGGER = get_logger("baseline.manager")


class BaselineVerificationStatus(StrEnum):
    """Structured outcome states for baseline loading and verification."""

    VERIFIED = "verified"
    MISSING_BASELINE = "missing_baseline"
    MISSING_SIGNATURE = "missing_signature"
    MALFORMED_SIGNATURE = "malformed_signature"
    INVALID_SIGNATURE = "invalid_signature"
    KEY_UNAVAILABLE = "key_unavailable"
    MALFORMED_JSON = "malformed_json"
    SCHEMA_INVALID = "schema_invalid"
    UNSUPPORTED_VERSION = "unsupported_version"
    UNSUPPORTED_ALGORITHM = "unsupported_algorithm"


class BaselineError(Exception):
    """Base exception for Sentinel FIM baseline operations."""


class BaselineExistsError(BaselineError):
    """Raised when attempting to create a baseline over an existing trusted baseline."""


class BaselineNotFoundError(BaselineError):
    """Raised when an expected baseline file does not exist."""


class IncompleteScanError(BaselineError):
    """Raised when refusing to create or update a baseline from an incomplete scan."""


class ConfirmationRequiredError(BaselineError):
    """Raised when attempting a controlled update without explicit confirmation."""


class BaselineVerificationError(BaselineError):
    """Raised when an existing baseline fails HMAC or schema verification."""


class BaselineValidationError(BaselineError):
    """Raised when a baseline JSON document fails parsing or schema validation."""

    def __init__(
        self,
        message: str,
        *,
        status: BaselineVerificationStatus = BaselineVerificationStatus.SCHEMA_INVALID,
    ) -> None:
        super().__init__(message)
        self.status = status


@dataclass(frozen=True, slots=True)
class BaselineEntry:
    """Trusted file fingerprint record persisted inside a Sentinel FIM baseline."""

    relative_path: str
    root_path: str
    sha256: str
    size_bytes: int
    modified_timestamp: float
    modified_iso: str
    file_type: str
    extension: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize the entry to JSON-compatible primitives."""
        return asdict(self)


@dataclass(frozen=True, slots=True)
class BaselineHistoryEntry:
    """Audit trail item embedded inside the baseline document."""

    baseline_version: int
    operation: str
    timestamp: str
    entry_count: int
    previous_baseline_backup: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the history entry to JSON-compatible primitives."""
        return asdict(self)


@dataclass(slots=True)
class BaselineDocument:
    """Complete versioned baseline structure."""

    schema_version: str
    baseline_version: int
    algorithm: str
    created_at: str
    updated_at: str
    monitored_roots: list[str]
    entries: list[BaselineEntry]
    history: list[BaselineHistoryEntry]

    def to_dict(self) -> dict[str, Any]:
        """Serialize the entire baseline document to a JSON-compatible dictionary."""
        return {
            "schema_version": self.schema_version,
            "baseline_version": self.baseline_version,
            "algorithm": self.algorithm,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "monitored_roots": list(self.monitored_roots),
            "entries": [entry.to_dict() for entry in self.entries],
            "history": [item.to_dict() for item in self.history],
        }

    def to_json_bytes(self) -> bytes:
        """Encode the baseline deterministically as UTF-8 JSON bytes."""
        return (json.dumps(self.to_dict(), indent=2, ensure_ascii=False) + "\n").encode("utf-8")


@dataclass(frozen=True, slots=True)
class BaselineVerificationResult:
    """Structured result returned by :meth:`BaselineManager.verify_and_load`."""

    verified: bool
    status: BaselineVerificationStatus
    message: str
    baseline_path: str
    signature_path: str
    document: BaselineDocument | None = None
    key_source: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize verification outcome without leaking secret material."""
        return {
            "verified": self.verified,
            "status": str(self.status),
            "message": self.message,
            "baseline_path": self.baseline_path,
            "signature_path": self.signature_path,
            "key_source": self.key_source,
            "baseline_version": self.document.baseline_version if self.document else None,
            "schema_version": self.document.schema_version if self.document else None,
            "entry_count": len(self.document.entries) if self.document else None,
        }


def _is_valid_sha256_hex(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != _SHA256_HEX_LEN:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def _validate_iso_timestamp(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise BaselineValidationError(f"Field '{field_name}' must be a non-empty ISO timestamp string.")
    try:
        datetime.fromisoformat(value)
    except ValueError as exc:
        raise BaselineValidationError(f"Field '{field_name}' is not a valid ISO-8601 timestamp: {exc}") from exc
    return value


def _validate_relative_path(raw: Any) -> str:
    """Validate and normalize a safe relative POSIX path without traversal."""
    if not isinstance(raw, str) or not raw.strip():
        raise BaselineValidationError("Entry 'relative_path' must be a non-empty string.")
    if "\x00" in raw:
        raise BaselineValidationError("Entry 'relative_path' must not contain NUL bytes.")
    if raw.startswith(("/", "\\")):
        raise BaselineValidationError(f"Entry 'relative_path' must not be absolute: {raw!r}")

    drive, _ = ntpath.splitdrive(raw)
    if drive:
        raise BaselineValidationError(f"Entry 'relative_path' must not contain a drive prefix: {raw!r}")

    parts = raw.replace("\\", "/").split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise BaselineValidationError(
            f"Entry 'relative_path' contains unsafe or traversal segments: {raw!r}"
        )
    return "/".join(parts)


def _validate_root_path(raw: Any) -> str:
    """Validate a monitored root path string against traversal and NUL bytes."""
    if not isinstance(raw, str) or not raw.strip():
        raise BaselineValidationError("Monitored root path must be a non-empty string.")
    if "\x00" in raw:
        raise BaselineValidationError("Monitored root path must not contain NUL bytes.")
    parts = PurePosixPath(raw.replace("\\", "/")).parts
    if ".." in parts:
        raise BaselineValidationError(f"Monitored root path must not contain '..' traversal: {raw!r}")
    return raw


def _validate_history_entry(raw: Any) -> BaselineHistoryEntry:
    if not isinstance(raw, dict):
        raise BaselineValidationError("Each history record must be a JSON object.")
    missing = _REQUIRED_HISTORY_KEYS - set(raw.keys())
    if missing:
        raise BaselineValidationError(
            f"History record missing required fields: {', '.join(sorted(missing))}"
        )

    version = raw["baseline_version"]
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise BaselineValidationError("History 'baseline_version' must be a positive integer.")

    operation = raw["operation"]
    if operation not in ("created", "updated"):
        raise BaselineValidationError(f"Invalid history operation: {operation!r}")

    timestamp = _validate_iso_timestamp(raw["timestamp"], "history.timestamp")
    entry_count = raw["entry_count"]
    if isinstance(entry_count, bool) or not isinstance(entry_count, int) or entry_count < 0:
        raise BaselineValidationError("History 'entry_count' must be a non-negative integer.")

    backup = raw["previous_baseline_backup"]
    if backup is not None and (
        not isinstance(backup, str)
        or "\x00" in backup
        or ".." in backup.replace("\\", "/").split("/")
    ):
        raise BaselineValidationError(
            "History 'previous_baseline_backup' must be null or a valid traversal-free string."
        )

    return BaselineHistoryEntry(
        baseline_version=version,
        operation=operation,
        timestamp=timestamp,
        entry_count=entry_count,
        previous_baseline_backup=backup,
    )


def validate_and_parse_baseline(raw_bytes: bytes) -> BaselineDocument:
    """Parse raw baseline JSON bytes and enforce size, schema, version, and path safety."""
    if len(raw_bytes) > 100 * 1024 * 1024:
        raise BaselineValidationError(
            "Baseline payload exceeds maximum allowed size of 104857600 bytes.",
            status=BaselineVerificationStatus.MALFORMED_JSON,
        )
    try:
        decoded = raw_bytes.decode("utf-8")
        data = json.loads(decoded)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BaselineValidationError(
            f"Malformed baseline JSON: {exc}",
            status=BaselineVerificationStatus.MALFORMED_JSON,
        ) from exc

    if not isinstance(data, dict):
        raise BaselineValidationError("Baseline JSON root must be a JSON object.")

    missing_top = _REQUIRED_TOP_LEVEL_KEYS - set(data.keys())
    if missing_top:
        raise BaselineValidationError(
            f"Baseline missing required fields: {', '.join(sorted(missing_top))}"
        )

    schema_version = data["schema_version"]
    if not isinstance(schema_version, str) or schema_version not in SUPPORTED_SCHEMA_VERSIONS:
        raise BaselineValidationError(
            f"Unsupported baseline schema version: {schema_version!r}",
            status=BaselineVerificationStatus.UNSUPPORTED_VERSION,
        )

    algorithm = data["algorithm"]
    if not isinstance(algorithm, str) or algorithm not in SUPPORTED_HASH_ALGORITHMS:
        raise BaselineValidationError(
            f"Unsupported baseline hash algorithm: {algorithm!r}",
            status=BaselineVerificationStatus.UNSUPPORTED_ALGORITHM,
        )

    baseline_version = data["baseline_version"]
    if isinstance(baseline_version, bool) or not isinstance(baseline_version, int) or baseline_version < 1:
        raise BaselineValidationError("Field 'baseline_version' must be a positive integer.")

    created_at = _validate_iso_timestamp(data["created_at"], "created_at")
    updated_at = _validate_iso_timestamp(data["updated_at"], "updated_at")

    raw_roots = data["monitored_roots"]
    if not isinstance(raw_roots, list) or not raw_roots:
        raise BaselineValidationError("Field 'monitored_roots' must be a non-empty list.")

    monitored_roots: list[str] = []
    seen_roots: set[str] = set()
    for raw_root in raw_roots:
        validated_root = _validate_root_path(raw_root)
        norm_root = os.path.normcase(validated_root)
        if norm_root in seen_roots:
            raise BaselineValidationError(f"Duplicate monitored root in baseline: {validated_root!r}")
        seen_roots.add(norm_root)
        monitored_roots.append(validated_root)

    raw_entries = data["entries"]
    if not isinstance(raw_entries, list):
        raise BaselineValidationError("Field 'entries' must be a list.")

    entries: list[BaselineEntry] = []
    seen_entry_keys: set[tuple[str, str]] = set()
    for raw_entry in raw_entries:
        if not isinstance(raw_entry, dict):
            raise BaselineValidationError("Each baseline entry must be a JSON object.")

        missing_entry = _REQUIRED_ENTRY_KEYS - set(raw_entry.keys())
        if missing_entry:
            raise BaselineValidationError(
                f"Baseline entry missing required fields: {', '.join(sorted(missing_entry))}"
            )

        rel_path = _validate_relative_path(raw_entry["relative_path"])
        root_path = _validate_root_path(raw_entry["root_path"])
        if os.path.normcase(root_path) not in seen_roots:
            raise BaselineValidationError(
                f"Entry 'root_path' {root_path!r} is not listed in 'monitored_roots'."
            )

        entry_key = (os.path.normcase(root_path), os.path.normcase(rel_path))
        if entry_key in seen_entry_keys:
            raise BaselineValidationError(
                f"Duplicate baseline entry path detected: root={root_path!r}, relative_path={rel_path!r}"
            )
        seen_entry_keys.add(entry_key)

        sha256 = raw_entry["sha256"]
        if not _is_valid_sha256_hex(sha256):
            raise BaselineValidationError(f"Invalid SHA-256 digest for '{rel_path}'.")

        size_bytes = raw_entry["size_bytes"]
        if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or size_bytes < 0:
            raise BaselineValidationError(f"Invalid 'size_bytes' for '{rel_path}'.")

        mod_ts = raw_entry["modified_timestamp"]
        if (
            isinstance(mod_ts, bool)
            or not isinstance(mod_ts, (int, float))
            or not math.isfinite(float(mod_ts))
            or float(mod_ts) < 0
        ):
            raise BaselineValidationError(f"Invalid 'modified_timestamp' for '{rel_path}'.")

        mod_iso = _validate_iso_timestamp(raw_entry["modified_iso"], "entries.modified_iso")

        file_type = raw_entry["file_type"]
        if not isinstance(file_type, str) or not file_type.strip():
            raise BaselineValidationError(f"Invalid 'file_type' for '{rel_path}'.")

        extension = raw_entry["extension"]
        if not isinstance(extension, str):
            raise BaselineValidationError(f"Invalid 'extension' for '{rel_path}'.")

        entries.append(
            BaselineEntry(
                relative_path=rel_path,
                root_path=root_path,
                sha256=sha256.lower(),
                size_bytes=size_bytes,
                modified_timestamp=float(mod_ts),
                modified_iso=mod_iso,
                file_type=file_type,
                extension=extension,
            )
        )

    raw_history = data["history"]
    if not isinstance(raw_history, list) or not raw_history:
        raise BaselineValidationError("Field 'history' must be a non-empty list.")
    history = [_validate_history_entry(item) for item in raw_history]

    return BaselineDocument(
        schema_version=schema_version,
        baseline_version=baseline_version,
        algorithm=algorithm,
        created_at=created_at,
        updated_at=updated_at,
        monitored_roots=monitored_roots,
        entries=entries,
        history=history,
    )


def _derive_roots(scan_result: ScanResult, monitored_roots: Sequence[str | Path] | None) -> list[str]:
    """Determine deduplicated monitored root strings from scan_result or override."""
    raw_candidates: list[str] = []
    if monitored_roots is not None:
        raw_candidates.extend(str(Path(p).resolve()) if Path(p).exists() else str(p) for p in monitored_roots)
    elif scan_result.roots:
        raw_candidates.extend(scan_result.roots)
    else:
        raw_candidates.extend(item.root_path for item in scan_result.files)

    roots: list[str] = []
    seen: set[str] = set()
    for raw in raw_candidates:
        validated = _validate_root_path(raw)
        key = os.path.normcase(validated)
        if key not in seen:
            seen.add(key)
            roots.append(validated)
    return roots


def _build_entries_from_scan(
    scan_result: ScanResult,
    *,
    monitored_roots: Sequence[str | Path] | None = None,
) -> tuple[list[str], list[BaselineEntry]]:
    """Validate scan completeness and convert FileMetadata records into BaselineEntry items."""
    stats = scan_result.statistics
    if stats.roots_configured <= 0:
        raise IncompleteScanError("Scan contains no configured monitoring roots.")
    if stats.roots_scanned < stats.roots_configured:
        raise IncompleteScanError(
            f"Incomplete scan: only {stats.roots_scanned} of {stats.roots_configured} configured roots completed."
        )
    if scan_result.errors or stats.errors_count > 0:
        raise IncompleteScanError(
            f"Cannot build trusted baseline from scan with {max(len(scan_result.errors), stats.errors_count)} error(s)."
        )

    roots = _derive_roots(scan_result, monitored_roots)
    if not roots:
        raise IncompleteScanError("Unable to determine monitored roots from scan result.")

    root_keys = {os.path.normcase(r) for r in roots}
    entries: list[BaselineEntry] = []
    seen_entry_keys: set[tuple[str, str]] = set()

    for item in scan_result.files:
        if not isinstance(item, FileMetadata):
            raise IncompleteScanError("Scan result contains invalid file metadata object.")
        if not _is_valid_sha256_hex(item.sha256):
            raise IncompleteScanError(f"Incomplete or invalid SHA-256 digest for '{item.relative_path}'.")
        if isinstance(item.size_bytes, bool) or item.size_bytes < 0:
            raise IncompleteScanError(f"Invalid size_bytes for '{item.relative_path}'.")
        if not math.isfinite(item.modified_timestamp) or item.modified_timestamp < 0:
            raise IncompleteScanError(f"Invalid modified_timestamp for '{item.relative_path}'.")

        rel_path = _validate_relative_path(item.relative_path)
        root_path = _validate_root_path(item.root_path)
        if os.path.normcase(root_path) not in root_keys:
            roots.append(root_path)
            root_keys.add(os.path.normcase(root_path))

        entry_key = (os.path.normcase(root_path), os.path.normcase(rel_path))
        if entry_key in seen_entry_keys:
            raise IncompleteScanError(
                f"Duplicate file path in scan result: root={root_path!r}, relative_path={rel_path!r}"
            )
        seen_entry_keys.add(entry_key)

        entries.append(
            BaselineEntry(
                relative_path=rel_path,
                root_path=root_path,
                sha256=item.sha256.lower(),
                size_bytes=item.size_bytes,
                modified_timestamp=float(item.modified_timestamp),
                modified_iso=item.modified_iso,
                file_type=item.file_type,
                extension=item.extension,
            )
        )

    entries.sort(key=lambda e: (e.root_path, e.relative_path))
    return roots, entries


def _write_signed_baseline_pair(
    *,
    baseline_path: Path,
    signature_path: Path,
    baseline_bytes: bytes,
    signature_bytes: bytes,
    previous_baseline_bytes: bytes | None = None,
    previous_signature_bytes: bytes | None = None,
) -> None:
    """Atomically write both baseline JSON and detached HMAC signature files."""
    baseline_path.parent.mkdir(parents=True, exist_ok=True)
    signature_path.parent.mkdir(parents=True, exist_ok=True)

    tmp_baseline: Path | None = None
    tmp_signature: Path | None = None
    baseline_replaced = False

    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=baseline_path.parent,
            prefix=f".{baseline_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_baseline = Path(handle.name)
            handle.write(baseline_bytes)
            handle.flush()
            os.fsync(handle.fileno())

        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=signature_path.parent,
            prefix=f".{signature_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_signature = Path(handle.name)
            handle.write(signature_bytes)
            handle.flush()
            os.fsync(handle.fileno())

        os.replace(tmp_baseline, baseline_path)
        tmp_baseline = None
        baseline_replaced = True

        os.replace(tmp_signature, signature_path)
        tmp_signature = None
    except BaseException:
        if baseline_replaced:
            if previous_baseline_bytes is not None:
                try:
                    atomic_write_bytes(baseline_path, previous_baseline_bytes)
                except OSError:
                    _LOGGER.error("Failed restoring previous baseline after interrupted write.")
            elif baseline_path.exists():
                try:
                    baseline_path.unlink()
                except OSError:
                    _LOGGER.error("Failed removing unsigned partial baseline '%s'.", baseline_path)

            if previous_signature_bytes is not None:
                try:
                    atomic_write_bytes(signature_path, previous_signature_bytes)
                except OSError:
                    _LOGGER.error("Failed restoring previous signature after interrupted write.")
        raise
    finally:
        for leftover in (tmp_baseline, tmp_signature):
            if leftover is not None and leftover.exists():
                try:
                    leftover.unlink()
                except OSError:
                    _LOGGER.warning("Unable to remove temp file '%s'.", leftover)


class BaselineManager:
    """Manages creation, HMAC-verified loading, and controlled updates of baselines."""

    def __init__(
        self,
        *,
        env_var: str | None = DEFAULT_ENV_VAR,
        key_file: str | Path | None = None,
        prefer_key_file: bool = False,
        audit_store: BaselineAuditStore | None = None,
    ) -> None:
        self.env_var = env_var
        self.key_file = Path(key_file) if key_file is not None else None
        self.prefer_key_file = prefer_key_file
        self.audit_store = audit_store

    def _audit(
        self,
        *,
        event_type: BaselineAuditEventType,
        baseline_path: Path,
        status: str,
        details: str,
        baseline_version: int | None = None,
    ) -> None:
        if self.audit_store is not None:
            self.audit_store.record_event(
                event_type=event_type,
                baseline_path=baseline_path,
                status=status,
                details=details,
                baseline_version=baseline_version,
            )
        else:
            _LOGGER.info(
                "Baseline operation event=%s status=%s baseline=%s version=%s details=%s",
                str(event_type),
                status,
                baseline_path,
                baseline_version,
                details,
            )

    def _resolve_secret(self, secret: bytes | None) -> tuple[bytes, str]:
        if secret is not None:
            cleaned = secret.strip()
            if len(cleaned) < 16:
                raise KeyUnavailableError("Provided HMAC secret is shorter than 16 bytes.")
            if len(cleaned) > 4096:
                raise KeyUnavailableError("Provided HMAC secret exceeds maximum allowed size of 4096 bytes.")
            if len(set(cleaned)) < 4:
                raise KeyUnavailableError(
                    "Provided HMAC secret has insufficient character diversity (at least 4 distinct byte values required)."
                )
            return cleaned, "explicit secret"
        resolution = resolve_hmac_secret(
            env_var=self.env_var,
            key_file=self.key_file,
            prefer_key_file=self.prefer_key_file,
        )
        return resolution.secret, resolution.source

    @staticmethod
    def _validate_target_path(path: str | Path, *, label: str) -> Path:
        raw_text = str(path)
        if not raw_text.strip() or "\x00" in raw_text:
            raise ValueError(f"{label} must be non-empty and free of NUL bytes.")
        return Path(raw_text)

    def create_baseline(
        self,
        scan_result: ScanResult,
        baseline_path: str | Path,
        *,
        signature_path: str | Path | None = None,
        monitored_roots: Sequence[str | Path] | None = None,
        secret: bytes | None = None,
    ) -> BaselineDocument:
        """Create and HMAC-sign an initial baseline from a completed scan."""
        target = self._validate_target_path(baseline_path, label="Baseline path")
        sig_target = (
            self._validate_target_path(signature_path, label="Signature path")
            if signature_path is not None
            else signature_path_for(target)
        )
        if target.is_symlink() or sig_target.is_symlink():
            raise BaselineValidationError(
                f"Refusing to write baseline or signature to a symbolic link target: '{target}'."
            )

        if target.exists() or sig_target.exists():
            msg = f"Baseline or signature already exists at '{target}'. Use 'baseline update --confirm' instead."
            self._audit(
                event_type=BaselineAuditEventType.BASELINE_REJECTED,
                baseline_path=target,
                status="baseline_exists",
                details=msg,
            )
            raise BaselineExistsError(msg)

        try:
            roots, entries = _build_entries_from_scan(
                scan_result,
                monitored_roots=monitored_roots,
            )
        except (IncompleteScanError, BaselineValidationError) as exc:
            self._audit(
                event_type=BaselineAuditEventType.BASELINE_REJECTED,
                baseline_path=target,
                status="incomplete_scan",
                details=str(exc),
            )
            raise

        try:
            hmac_secret, key_source = self._resolve_secret(secret)
        except KeyUnavailableError as exc:
            self._audit(
                event_type=BaselineAuditEventType.KEY_UNAVAILABLE,
                baseline_path=target,
                status="key_unavailable",
                details=str(exc),
            )
            raise

        now_iso = datetime.now(timezone.utc).isoformat()
        document = BaselineDocument(
            schema_version=BASELINE_SCHEMA_VERSION,
            baseline_version=1,
            algorithm=HASH_ALGORITHM,
            created_at=now_iso,
            updated_at=now_iso,
            monitored_roots=roots,
            entries=entries,
            history=[
                BaselineHistoryEntry(
                    baseline_version=1,
                    operation="created",
                    timestamp=now_iso,
                    entry_count=len(entries),
                    previous_baseline_backup=None,
                )
            ],
        )

        baseline_bytes = document.to_json_bytes()
        signature_hex = compute_hmac_sha256(baseline_bytes, hmac_secret)
        sig_bytes = serialize_signature_document(signature_hex, target.name)

        _write_signed_baseline_pair(
            baseline_path=target,
            signature_path=sig_target,
            baseline_bytes=baseline_bytes,
            signature_bytes=sig_bytes,
        )

        self._audit(
            event_type=BaselineAuditEventType.BASELINE_CREATED,
            baseline_path=target,
            baseline_version=1,
            status="created",
            details=f"Created baseline with {len(entries)} entries across {len(roots)} root(s) using {key_source}.",
        )
        return document

    def verify_and_load(
        self,
        baseline_path: str | Path,
        *,
        signature_path: str | Path | None = None,
        secret: bytes | None = None,
        record_audit: bool = True,
    ) -> BaselineVerificationResult:
        """Verify HMAC signature first, then validate schema and load baseline."""
        target = self._validate_target_path(baseline_path, label="Baseline path")
        sig_target = (
            self._validate_target_path(signature_path, label="Signature path")
            if signature_path is not None
            else signature_path_for(target)
        )

        sig_check = verify_baseline_signature(
            target,
            signature_path=sig_target,
            env_var=self.env_var,
            key_file=self.key_file,
            prefer_key_file=self.prefer_key_file,
            secret=secret,
        )

        if not sig_check.valid or sig_check.baseline_bytes is None:
            status_map = {
                SignatureVerificationStatus.MISSING_BASELINE: BaselineVerificationStatus.MISSING_BASELINE,
                SignatureVerificationStatus.MISSING_SIGNATURE: BaselineVerificationStatus.MISSING_SIGNATURE,
                SignatureVerificationStatus.MALFORMED_SIGNATURE: BaselineVerificationStatus.MALFORMED_SIGNATURE,
                SignatureVerificationStatus.INVALID_SIGNATURE: BaselineVerificationStatus.INVALID_SIGNATURE,
                SignatureVerificationStatus.KEY_UNAVAILABLE: BaselineVerificationStatus.KEY_UNAVAILABLE,
            }
            mapped_status = status_map[sig_check.status]
            if record_audit:
                audit_type = (
                    BaselineAuditEventType.KEY_UNAVAILABLE
                    if mapped_status == BaselineVerificationStatus.KEY_UNAVAILABLE
                    else BaselineAuditEventType.BASELINE_VERIFICATION_FAILED
                )
                self._audit(
                    event_type=audit_type,
                    baseline_path=target,
                    status=str(mapped_status),
                    details=sig_check.message,
                )
            return BaselineVerificationResult(
                verified=False,
                status=mapped_status,
                message=sig_check.message,
                baseline_path=str(target),
                signature_path=str(sig_target),
                document=None,
                key_source=sig_check.key_source,
            )

        try:
            document = validate_and_parse_baseline(sig_check.baseline_bytes)
        except BaselineValidationError as exc:
            if record_audit:
                self._audit(
                    event_type=BaselineAuditEventType.BASELINE_VERIFICATION_FAILED,
                    baseline_path=target,
                    status=str(exc.status),
                    details=str(exc),
                )
            return BaselineVerificationResult(
                verified=False,
                status=exc.status,
                message=str(exc),
                baseline_path=str(target),
                signature_path=str(sig_target),
                document=None,
                key_source=sig_check.key_source,
            )

        if record_audit:
            self._audit(
                event_type=BaselineAuditEventType.BASELINE_VERIFIED,
                baseline_path=target,
                baseline_version=document.baseline_version,
                status="verified",
                details=f"Verified baseline v{document.baseline_version} ({len(document.entries)} entries) via {sig_check.key_source}.",
            )
        return BaselineVerificationResult(
            verified=True,
            status=BaselineVerificationStatus.VERIFIED,
            message=f"Baseline v{document.baseline_version} verified successfully.",
            baseline_path=str(target),
            signature_path=str(sig_target),
            document=document,
            key_source=sig_check.key_source,
        )

    def update_baseline(
        self,
        scan_result: ScanResult,
        baseline_path: str | Path,
        *,
        confirm: bool = False,
        signature_path: str | Path | None = None,
        backup_dir: str | Path | None = None,
        monitored_roots: Sequence[str | Path] | None = None,
        secret: bytes | None = None,
    ) -> tuple[BaselineDocument, Path]:
        """Explicitly update a verified baseline while preserving the prior baseline."""
        target = self._validate_target_path(baseline_path, label="Baseline path")
        sig_target = (
            self._validate_target_path(signature_path, label="Signature path")
            if signature_path is not None
            else signature_path_for(target)
        )
        if target.is_symlink() or sig_target.is_symlink():
            raise BaselineVerificationError(
                f"Refusing to update baseline or signature via symbolic link: '{target}'."
            )
        if backup_dir is not None:
            self._validate_target_path(backup_dir, label="Backup directory")

        if not confirm:
            msg = "Baseline update requires explicit confirmation (confirm=True / --confirm)."
            self._audit(
                event_type=BaselineAuditEventType.BASELINE_REJECTED,
                baseline_path=target,
                status="confirmation_required",
                details=msg,
            )
            raise ConfirmationRequiredError(msg)

        verification = self.verify_and_load(
            target,
            signature_path=sig_target,
            secret=secret,
            record_audit=False,
        )
        if not verification.verified or verification.document is None:
            if verification.status == BaselineVerificationStatus.MISSING_BASELINE:
                self._audit(
                    event_type=BaselineAuditEventType.BASELINE_REJECTED,
                    baseline_path=target,
                    status="missing_baseline",
                    details=verification.message,
                )
                raise BaselineNotFoundError(verification.message)
            if verification.status == BaselineVerificationStatus.KEY_UNAVAILABLE:
                self._audit(
                    event_type=BaselineAuditEventType.KEY_UNAVAILABLE,
                    baseline_path=target,
                    status="key_unavailable",
                    details=verification.message,
                )
                raise KeyUnavailableError(verification.message)
            self._audit(
                event_type=BaselineAuditEventType.BASELINE_REJECTED,
                baseline_path=target,
                status=str(verification.status),
                details=f"Refused baseline update: {verification.message}",
            )
            raise BaselineVerificationError(
                f"Existing baseline failed verification before update: {verification.message}"
            )

        previous_doc = verification.document

        try:
            roots, entries = _build_entries_from_scan(
                scan_result,
                monitored_roots=monitored_roots,
            )
        except (IncompleteScanError, BaselineValidationError) as exc:
            self._audit(
                event_type=BaselineAuditEventType.BASELINE_REJECTED,
                baseline_path=target,
                baseline_version=previous_doc.baseline_version,
                status="incomplete_scan",
                details=str(exc),
            )
            raise

        hmac_secret, key_source = self._resolve_secret(secret)

        previous_baseline_bytes = target.read_bytes()
        previous_signature_bytes = sig_target.read_bytes()

        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()
        stamp = now.strftime("%Y%m%dT%H%M%S%fZ")
        resolved_backup_dir = Path(backup_dir) if backup_dir is not None else (target.parent / "backups")
        if resolved_backup_dir.is_symlink():
            raise BaselineVerificationError(
                f"Refusing symbolic link as baseline backup directory: '{resolved_backup_dir}'."
            )
        backup_baseline_path = (
            resolved_backup_dir / f"{target.stem}.v{previous_doc.baseline_version}.{stamp}{target.suffix}"
        )
        backup_sig_path = signature_path_for(backup_baseline_path)

        atomic_write_bytes(backup_baseline_path, previous_baseline_bytes)
        atomic_write_bytes(backup_sig_path, previous_signature_bytes)

        new_version = previous_doc.baseline_version + 1
        new_history = [
            *previous_doc.history,
            BaselineHistoryEntry(
                baseline_version=new_version,
                operation="updated",
                timestamp=now_iso,
                entry_count=len(entries),
                previous_baseline_backup=str(backup_baseline_path),
            ),
        ]
        new_doc = BaselineDocument(
            schema_version=BASELINE_SCHEMA_VERSION,
            baseline_version=new_version,
            algorithm=HASH_ALGORITHM,
            created_at=previous_doc.created_at,
            updated_at=now_iso,
            monitored_roots=roots,
            entries=entries,
            history=new_history,
        )

        new_bytes = new_doc.to_json_bytes()
        new_sig_hex = compute_hmac_sha256(new_bytes, hmac_secret)
        new_sig_bytes = serialize_signature_document(new_sig_hex, target.name)

        _write_signed_baseline_pair(
            baseline_path=target,
            signature_path=sig_target,
            baseline_bytes=new_bytes,
            signature_bytes=new_sig_bytes,
            previous_baseline_bytes=previous_baseline_bytes,
            previous_signature_bytes=previous_signature_bytes,
        )

        self._audit(
            event_type=BaselineAuditEventType.BASELINE_UPDATED,
            baseline_path=target,
            baseline_version=new_version,
            status="updated",
            details=(
                f"Updated baseline v{previous_doc.baseline_version} -> v{new_version} "
                f"({len(entries)} entries, backup={backup_baseline_path}) using {key_source}."
            ),
        )
        return new_doc, backup_baseline_path
