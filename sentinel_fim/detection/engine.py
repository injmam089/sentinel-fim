"""File change detection engine comparing live scans against verified baselines."""

from __future__ import annotations

import os
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from sentinel_fim.baseline.manager import (
    BaselineDocument,
    BaselineEntry,
    BaselineManager,
    BaselineVerificationError,
    BaselineVerificationResult,
)
from sentinel_fim.core.models import FileMetadata, ScanError, ScanResult
from sentinel_fim.detection.models import (
    DetectionEvent,
    DetectionEventType,
    DetectionReport,
    DetectionSeverity,
    DetectionStatistics,
)
from sentinel_fim.logging_config import get_logger

_LOGGER = get_logger("detection.engine")


def _entry_key(root_path: str, relative_path: str) -> tuple[str, str]:
    """Build a platform-consistent key pairing root_path and relative_path."""
    return (os.path.normcase(root_path), os.path.normcase(relative_path))


def _norm_path_key(path: str | Path) -> str:
    """Normalize a path string for comparison without following symlinks."""
    return os.path.normcase(os.path.normpath(str(path)))


def _baseline_entry_paths(entry: BaselineEntry) -> tuple[Path, ...]:
    """Return candidate filesystem paths represented by a BaselineEntry."""
    root = Path(entry.root_path)
    if root.name == entry.relative_path and not root.is_dir():
        return (root,)
    return (root / entry.relative_path, root)


def _matching_scan_error(
    entry: BaselineEntry,
    error_index: list[tuple[Path, ScanError]],
) -> ScanError | None:
    """Return a ScanError that covers or prevents verifying ``entry``, if any."""
    candidates = _baseline_entry_paths(entry)
    entry_file = candidates[0]
    entry_root = Path(entry.root_path)

    for err_path, err in error_index:
        err_norm = _norm_path_key(err_path)
        if _norm_path_key(entry_file) == err_norm or _norm_path_key(entry_root) == err_norm:
            return err
        try:
            if entry_file.is_relative_to(err_path):
                return err
        except ValueError:
            continue
    return None


class ChangeDetectionEngine:
    """Compares live scan results against an HMAC-verified trusted baseline."""

    def detect_from_baseline_file(
        self,
        baseline_path: str | Path,
        scan_result: ScanResult,
        *,
        baseline_manager: BaselineManager,
        signature_path: str | Path | None = None,
        secret: bytes | None = None,
    ) -> tuple[BaselineVerificationResult, DetectionReport]:
        """Verify baseline authenticity first, then detect changes against ``scan_result``.

        Raises:
            BaselineVerificationError: If baseline verification fails for any reason.
        """
        verification = baseline_manager.verify_and_load(
            baseline_path,
            signature_path=signature_path,
            secret=secret,
        )
        if not verification.verified or verification.document is None:
            raise BaselineVerificationError(
                f"Refused change detection: baseline verification failed "
                f"({verification.status}): {verification.message}"
            )
        report = self.detect(verification, scan_result)
        return verification, report

    def detect(
        self,
        verification: BaselineVerificationResult,
        scan_result: ScanResult,
        *,
        scoped_roots: Sequence[str | Path] | None = None,
    ) -> DetectionReport:
        """Compare ``scan_result`` against an already-verified ``BaselineVerificationResult``.

        Args:
            verification: Verified baseline verification result.
            scan_result: Live scan output from :class:`DirectoryScanner`.
            scoped_roots: Optional subset of monitored roots covered by this
                targeted check (e.g. a single root triggered by real-time
                monitoring). When None, all baseline entries are evaluated.

        Raises:
            BaselineVerificationError: If ``verification`` is not verified.
        """
        if not verification.verified or verification.document is None:
            raise BaselineVerificationError(
                f"Cannot perform change detection with an unverified baseline "
                f"({verification.status}): {verification.message}"
            )

        baseline_doc: BaselineDocument = verification.document
        if scoped_roots is not None:
            scoped_keys = {_norm_path_key(r) for r in scoped_roots}
            evaluated_entries = [
                entry
                for entry in baseline_doc.entries
                if _norm_path_key(entry.root_path) in scoped_keys
            ]
        else:
            evaluated_entries = list(baseline_doc.entries)

        run_id = f"det-{uuid.uuid4().hex[:12]}"
        detected_at = datetime.now(timezone.utc).isoformat()
        event_counter = 0

        def _next_event_id() -> str:
            nonlocal event_counter
            event_counter += 1
            return f"{run_id}-{event_counter:05d}"

        stats = DetectionStatistics(
            total_baseline_entries=len(evaluated_entries),
            total_scanned_files=len(scan_result.files),
            scan_errors=len(scan_result.errors),
        )

        # Index scanned files keyed by (root_path, relative_path), rejecting collisions
        scanned_by_key: dict[tuple[str, str], FileMetadata] = {}
        duplicate_scan_keys: set[tuple[str, str]] = set()
        for meta in scan_result.files:
            key = _entry_key(meta.root_path, meta.relative_path)
            if key in scanned_by_key:
                duplicate_scan_keys.add(key)
            else:
                scanned_by_key[key] = meta

        scanned_root_keys = {_norm_path_key(r) for r in scan_result.roots}
        error_index: list[tuple[Path, ScanError]] = [
            (Path(os.path.normpath(err.path)), err) for err in scan_result.errors
        ]

        events: list[DetectionEvent] = []
        matched_scan_keys: set[tuple[str, str]] = set()
        unmatched_deleted: list[BaselineEntry] = []
        active_hashes_in_existing_files: set[str] = set()
        matched_error_paths: set[str] = set()

        # Pass 1: Evaluate every baseline entry deterministically
        for entry in evaluated_entries:
            key = _entry_key(entry.root_path, entry.relative_path)

            if key in duplicate_scan_keys:
                stats.inconclusive_files += 1
                stats.inconclusive_baseline_entries += 1
                events.append(
                    DetectionEvent(
                        event_id=_next_event_id(),
                        event_type=DetectionEventType.INCONCLUSIVE,
                        file_path=entry.relative_path,
                        previous_hash=entry.sha256,
                        current_hash=None,
                        previous_size=entry.size_bytes,
                        current_size=None,
                        detection_timestamp=detected_at,
                        severity=DetectionSeverity.MEDIUM,
                        verification_status="duplicate_scan_identity_collision",
                        root_path=entry.root_path,
                        details={"reason": "Multiple scan records shared the same normalized path key."},
                    )
                )
                matched_scan_keys.add(key)
                continue

            current_meta = scanned_by_key.get(key)
            if current_meta is not None:
                matched_scan_keys.add(key)
                if current_meta.sha256 == entry.sha256:
                    stats.unchanged_files += 1
                    if entry.size_bytes > 0:
                        active_hashes_in_existing_files.add(entry.sha256)
                    events.append(
                        DetectionEvent(
                            event_id=_next_event_id(),
                            event_type=DetectionEventType.UNCHANGED,
                            file_path=entry.relative_path,
                            previous_hash=entry.sha256,
                            current_hash=current_meta.sha256,
                            previous_size=entry.size_bytes,
                            current_size=current_meta.size_bytes,
                            detection_timestamp=detected_at,
                            severity=DetectionSeverity.INFO,
                            verification_status="verified_baseline_match",
                            root_path=entry.root_path,
                            details={
                                "absolute_path": current_meta.absolute_path,
                                "previous_modified_iso": entry.modified_iso,
                                "current_modified_iso": current_meta.modified_iso,
                            },
                        )
                    )
                else:
                    stats.modified_files += 1
                    if entry.size_bytes > 0:
                        active_hashes_in_existing_files.add(entry.sha256)
                    if current_meta.size_bytes > 0:
                        active_hashes_in_existing_files.add(current_meta.sha256)
                    events.append(
                        DetectionEvent(
                            event_id=_next_event_id(),
                            event_type=DetectionEventType.MODIFIED,
                            file_path=entry.relative_path,
                            previous_hash=entry.sha256,
                            current_hash=current_meta.sha256,
                            previous_size=entry.size_bytes,
                            current_size=current_meta.size_bytes,
                            detection_timestamp=detected_at,
                            severity=DetectionSeverity.MEDIUM,
                            verification_status="sha256_hash_mismatch",
                            root_path=entry.root_path,
                            details={
                                "absolute_path": current_meta.absolute_path,
                                "previous_modified_iso": entry.modified_iso,
                                "current_modified_iso": current_meta.modified_iso,
                            },
                        )
                    )
                continue

            # Entry missing from successful scan files: check scan errors & root coverage first
            # so inaccessible/unscanned entries are NEVER falsely classified as DELETED.
            covering_err = _matching_scan_error(entry, error_index)
            if covering_err is not None:
                matched_error_paths.add(_norm_path_key(covering_err.path))
                stats.inconclusive_files += 1
                stats.inconclusive_baseline_entries += 1
                events.append(
                    DetectionEvent(
                        event_id=_next_event_id(),
                        event_type=DetectionEventType.INCONCLUSIVE,
                        file_path=entry.relative_path,
                        previous_hash=entry.sha256,
                        current_hash=None,
                        previous_size=entry.size_bytes,
                        current_size=None,
                        detection_timestamp=detected_at,
                        severity=DetectionSeverity.MEDIUM,
                        verification_status=f"inconclusive_{covering_err.status}",
                        root_path=entry.root_path,
                        details={
                            "error_path": covering_err.path,
                            "error_status": covering_err.status,
                            "error_message": covering_err.message,
                        },
                    )
                )
                continue

            if _norm_path_key(entry.root_path) not in scanned_root_keys:
                stats.inconclusive_files += 1
                stats.inconclusive_baseline_entries += 1
                events.append(
                    DetectionEvent(
                        event_id=_next_event_id(),
                        event_type=DetectionEventType.INCONCLUSIVE,
                        file_path=entry.relative_path,
                        previous_hash=entry.sha256,
                        current_hash=None,
                        previous_size=entry.size_bytes,
                        current_size=None,
                        detection_timestamp=detected_at,
                        severity=DetectionSeverity.MEDIUM,
                        verification_status="inconclusive_root_not_scanned",
                        root_path=entry.root_path,
                        details={
                            "reason": "Configured baseline root was not covered by the current scan.",
                        },
                    )
                )
                continue

            unmatched_deleted.append(entry)

        # Pass 2: Collect newly observed files not present in baseline
        unmatched_created: list[FileMetadata] = [
            meta
            for meta in scan_result.files
            if _entry_key(meta.root_path, meta.relative_path) not in matched_scan_keys
        ]

        # Pass 3: Conservative rename/move correlation (non-empty files with matching SHA-256)
        deleted_by_hash: dict[str, list[BaselineEntry]] = defaultdict(list)
        for entry in unmatched_deleted:
            if entry.size_bytes > 0:
                deleted_by_hash[entry.sha256].append(entry)

        created_by_hash: dict[str, list[FileMetadata]] = defaultdict(list)
        for meta in unmatched_created:
            if meta.size_bytes > 0:
                created_by_hash[meta.sha256].append(meta)

        handled_deleted_keys: set[tuple[str, str]] = set()
        handled_created_keys: set[tuple[str, str]] = set()
        ambiguous_deleted_hints: dict[tuple[str, str], list[str]] = {}
        ambiguous_created_hints: dict[tuple[str, str], list[str]] = {}

        common_non_empty_hashes = sorted(set(deleted_by_hash) & set(created_by_hash))
        for digest in common_non_empty_hashes:
            del_group = deleted_by_hash[digest]
            cre_group = created_by_hash[digest]

            is_unique_one_to_one = (
                len(del_group) == 1
                and len(cre_group) == 1
                and digest not in active_hashes_in_existing_files
            )
            if is_unique_one_to_one:
                old_entry = del_group[0]
                new_meta = cre_group[0]
                handled_deleted_keys.add(_entry_key(old_entry.root_path, old_entry.relative_path))
                handled_created_keys.add(_entry_key(new_meta.root_path, new_meta.relative_path))
                stats.likely_renamed_files += 1
                events.append(
                    DetectionEvent(
                        event_id=_next_event_id(),
                        event_type=DetectionEventType.LIKELY_RENAMED,
                        file_path=new_meta.relative_path,
                        previous_path=old_entry.relative_path,
                        root_path=new_meta.root_path,
                        previous_hash=old_entry.sha256,
                        current_hash=new_meta.sha256,
                        previous_size=old_entry.size_bytes,
                        current_size=new_meta.size_bytes,
                        detection_timestamp=detected_at,
                        severity=DetectionSeverity.LOW,
                        verification_status="heuristic_unique_sha256_match",
                        details={
                            "previous_root": old_entry.root_path,
                            "current_root": new_meta.root_path,
                            "absolute_path": new_meta.absolute_path,
                            "mtime_matches": abs(
                                old_entry.modified_timestamp - new_meta.modified_timestamp
                            )
                            < 1e-3,
                        },
                    )
                )
            else:
                # Ambiguous duplicate contents: record uncertain rename candidate AND keep
                # missing/new files visible as DELETED and CREATED so nothing is masked.
                old_paths = [item.relative_path for item in del_group]
                new_paths = [item.relative_path for item in cre_group]
                for item in del_group:
                    ambiguous_deleted_hints[
                        _entry_key(item.root_path, item.relative_path)
                    ] = new_paths
                for item in cre_group:
                    ambiguous_created_hints[
                        _entry_key(item.root_path, item.relative_path)
                    ] = old_paths

                stats.ambiguous_rename_candidates += 1
                events.append(
                    DetectionEvent(
                        event_id=_next_event_id(),
                        event_type=DetectionEventType.RENAME_CANDIDATE,
                        file_path=", ".join(new_paths),
                        previous_path=", ".join(old_paths),
                        root_path=cre_group[0].root_path,
                        previous_hash=digest,
                        current_hash=digest,
                        previous_size=del_group[0].size_bytes,
                        current_size=cre_group[0].size_bytes,
                        detection_timestamp=detected_at,
                        severity=DetectionSeverity.LOW,
                        verification_status="ambiguous_duplicate_sha256_match",
                        details={
                            "candidate_previous_paths": old_paths,
                            "candidate_current_paths": new_paths,
                            "hash_present_in_unchanged_or_modified": (
                                digest in active_hashes_in_existing_files
                            ),
                            "reason": (
                                "Multiple matching files or duplicate content prevent "
                                "certain rename attribution."
                            ),
                        },
                    )
                )

        # Pass 4: Emit remaining DELETED and CREATED events
        for entry in unmatched_deleted:
            key = _entry_key(entry.root_path, entry.relative_path)
            if key in handled_deleted_keys:
                continue
            stats.deleted_files += 1
            details: dict[str, Any] = {"previous_modified_iso": entry.modified_iso}
            if key in ambiguous_deleted_hints:
                details["ambiguous_rename_candidates"] = ambiguous_deleted_hints[key]
            events.append(
                DetectionEvent(
                    event_id=_next_event_id(),
                    event_type=DetectionEventType.DELETED,
                    file_path=entry.relative_path,
                    previous_hash=entry.sha256,
                    current_hash=None,
                    previous_size=entry.size_bytes,
                    current_size=None,
                    detection_timestamp=detected_at,
                    severity=DetectionSeverity.MEDIUM,
                    verification_status="missing_from_verified_scan",
                    root_path=entry.root_path,
                    details=details,
                )
            )

        for meta in unmatched_created:
            key = _entry_key(meta.root_path, meta.relative_path)
            if key in handled_created_keys:
                continue
            stats.created_files += 1
            details = {
                "absolute_path": meta.absolute_path,
                "current_modified_iso": meta.modified_iso,
            }
            if key in ambiguous_created_hints:
                details["ambiguous_rename_candidates"] = ambiguous_created_hints[key]
            events.append(
                DetectionEvent(
                    event_id=_next_event_id(),
                    event_type=DetectionEventType.CREATED,
                    file_path=meta.relative_path,
                    previous_hash=None,
                    current_hash=meta.sha256,
                    previous_size=None,
                    current_size=meta.size_bytes,
                    detection_timestamp=detected_at,
                    severity=DetectionSeverity.LOW,
                    verification_status="unbaselined_file",
                    root_path=meta.root_path,
                    details=details,
                )
            )

        # Pass 5: Surface any scan errors that did not already match a baseline entry
        # (e.g. unreadable newly created file or boundary violation) as INCONCLUSIVE.
        for err in scan_result.errors:
            if _norm_path_key(err.path) in matched_error_paths:
                continue
            stats.inconclusive_files += 1
            events.append(
                DetectionEvent(
                    event_id=_next_event_id(),
                    event_type=DetectionEventType.INCONCLUSIVE,
                    file_path=err.path,
                    previous_hash=None,
                    current_hash=None,
                    previous_size=None,
                    current_size=None,
                    detection_timestamp=detected_at,
                    severity=DetectionSeverity.MEDIUM,
                    verification_status=f"inconclusive_{err.status}",
                    root_path=None,
                    details={
                        "error_status": err.status,
                        "error_message": err.message,
                    },
                )
            )

        _LOGGER.info(
            "Detection run=%s baseline_v=%d unchanged=%d modified=%d deleted=%d "
            "created=%d likely_renamed=%d ambiguous=%d inconclusive=%d errors=%d",
            run_id,
            baseline_doc.baseline_version,
            stats.unchanged_files,
            stats.modified_files,
            stats.deleted_files,
            stats.created_files,
            stats.likely_renamed_files,
            stats.ambiguous_rename_candidates,
            stats.inconclusive_files,
            stats.scan_errors,
        )

        return DetectionReport(
            run_id=run_id,
            detection_timestamp=detected_at,
            baseline_path=verification.baseline_path,
            baseline_version=baseline_doc.baseline_version,
            baseline_schema_version=baseline_doc.schema_version,
            events=events,
            statistics=stats,
            scan_errors=list(scan_result.errors),
        )
