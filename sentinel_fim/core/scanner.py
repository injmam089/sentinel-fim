"""Safe directory and multi-path filesystem scanner for Sentinel FIM."""

from __future__ import annotations

import fnmatch
import json
import os
import stat
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Mapping, Sequence

from sentinel_fim.core.models import FileMetadata, ScanError, ScanResult, ScanStatistics
from sentinel_fim.crypto.hasher import (
    DEFAULT_CHUNK_SIZE,
    MAX_CHUNK_SIZE,
    HashStatus,
    hash_file,
    validate_chunk_size,
)
from sentinel_fim.logging_config import get_logger

MAX_CONFIG_BYTES = 1 * 1024 * 1024  # 1 MiB cap protects against malformed config DoS

_LOGGER = get_logger("core.scanner")


def require_bool_setting(value: Any, *, field_name: str, default: bool) -> bool:
    """Validate boolean configuration values strictly without truthy string coercion."""
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ValueError(f"Configuration field '{field_name}' must be a boolean.")
    return value


def validate_string_sequence(value: Any, *, field_name: str) -> tuple[str, ...]:
    """Validate a configuration array of strings free of NUL bytes."""
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"Configuration field '{field_name}' must be a list of strings.")
    cleaned: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise ValueError(f"Configuration field '{field_name}' must contain only strings.")
        if "\x00" in item:
            raise ValueError(f"Configuration field '{field_name}' must not contain NUL bytes.")
        cleaned.append(item)
    return tuple(cleaned)


def load_json_config_object(
    config_path: str | Path,
    *,
    max_bytes: int = MAX_CONFIG_BYTES,
) -> dict[str, Any]:
    """Read, size-bound, and validate a JSON configuration object."""
    raw_path = str(config_path)
    if not raw_path.strip() or "\x00" in raw_path:
        raise ValueError("Configuration path must be non-empty and free of NUL bytes.")

    path = Path(raw_path)
    if path.is_symlink():
        raise ValueError(f"Refusing to load configuration from symbolic link: {path}")

    st = path.stat()
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Configuration path must refer to a regular file: {path}")
    if st.st_size > max_bytes:
        raise ValueError(
            f"Configuration file '{path}' ({st.st_size} bytes) exceeds maximum allowed size of {max_bytes} bytes."
        )

    raw = json.loads(path.read_bytes().decode("utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Configuration file root must be a JSON object.")
    return raw


def _normalize_for_match(value: str, *, case_sensitive: bool) -> str:
    return value if case_sensitive else value.lower()


def _normalize_extension(ext: str) -> str:
    cleaned = ext.strip().lower()
    if not cleaned:
        return ""
    return cleaned if cleaned.startswith(".") else f".{cleaned}"


@dataclass(frozen=True, slots=True)
class ExclusionRules:
    """Exclusion filters for directories, file extensions, and glob patterns."""

    directories: tuple[str, ...] = ()
    extensions: tuple[str, ...] = ()
    patterns: tuple[str, ...] = ()
    case_sensitive: bool = os.name != "nt"

    def __post_init__(self) -> None:
        for collection in (self.directories, self.extensions, self.patterns):
            for entry in collection:
                if "\x00" in str(entry):
                    raise ValueError("Exclusion rules must not contain NUL bytes.")
        normalized_dirs = tuple(d.strip().replace("\\", "/").strip("/") for d in self.directories if d.strip())
        normalized_exts = tuple(
            ext for raw in self.extensions if (ext := _normalize_extension(raw))
        )
        normalized_patterns = tuple(p.strip().replace("\\", "/") for p in self.patterns if p.strip())
        object.__setattr__(self, "directories", normalized_dirs)
        object.__setattr__(self, "extensions", normalized_exts)
        object.__setattr__(self, "patterns", normalized_patterns)

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any] | None,
        *,
        case_sensitive: bool | None = None,
    ) -> ExclusionRules:
        """Build :class:`ExclusionRules` from a configuration dictionary."""
        if not data:
            return cls(
                case_sensitive=(os.name != "nt") if case_sensitive is None else case_sensitive
            )
        if not isinstance(data, Mapping):
            raise ValueError("Configuration field 'monitoring.exclusions' must be a JSON object.")
        return cls(
            directories=validate_string_sequence(
                data.get("directories"), field_name="monitoring.exclusions.directories"
            ),
            extensions=validate_string_sequence(
                data.get("extensions"), field_name="monitoring.exclusions.extensions"
            ),
            patterns=validate_string_sequence(
                data.get("patterns"), field_name="monitoring.exclusions.patterns"
            ),
            case_sensitive=(os.name != "nt") if case_sensitive is None else case_sensitive,
        )

    def is_dir_excluded(self, dir_name: str, relative_posix: str) -> bool:
        """Return True if a directory name or relative path matches directory exclusions."""
        name_cmp = _normalize_for_match(dir_name, case_sensitive=self.case_sensitive)
        rel_cmp = _normalize_for_match(relative_posix, case_sensitive=self.case_sensitive)
        for rule in self.directories:
            rule_cmp = _normalize_for_match(rule, case_sensitive=self.case_sensitive)
            if "/" in rule_cmp:
                if fnmatch.fnmatchcase(rel_cmp, rule_cmp):
                    return True
            elif fnmatch.fnmatchcase(name_cmp, rule_cmp):
                return True
        return False

    def is_file_excluded(self, file_name: str, relative_posix: str, extension: str) -> bool:
        """Return True if a file matches configured extensions or glob patterns."""
        if extension and extension.lower() in self.extensions:
            return True

        name_cmp = _normalize_for_match(file_name, case_sensitive=self.case_sensitive)
        rel_cmp = _normalize_for_match(relative_posix, case_sensitive=self.case_sensitive)
        for pattern in self.patterns:
            pat_cmp = _normalize_for_match(pattern, case_sensitive=self.case_sensitive)
            if "/" in pat_cmp:
                if fnmatch.fnmatchcase(rel_cmp, pat_cmp):
                    return True
            elif fnmatch.fnmatchcase(name_cmp, pat_cmp):
                return True
        return False


_IO_REPARSE_TAG_MOUNT_POINT = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)


def is_junction_path(path: Path) -> bool:
    """Return True if path is a Windows NTFS junction point (Python 3.11+ compatible)."""
    checker = getattr(path, "is_junction", None)
    if checker is not None:
        try:
            return bool(checker())
        except OSError:
            return False
    if os.name != "nt":
        return False
    try:
        lstat_res = os.lstat(path)
    except OSError:
        return False
    return getattr(lstat_res, "st_reparse_tag", 0) == _IO_REPARSE_TAG_MOUNT_POINT


def _is_junction(path: Path) -> bool:
    """Internal helper wrapper preserved for deterministic testing."""
    return is_junction_path(path)


def _is_within_boundary(candidate: Path, boundary: Path) -> bool:
    """Check whether resolved ``candidate`` stays inside resolved ``boundary``."""
    return candidate.is_relative_to(boundary)


def _normalize_target_paths(paths: str | Path | Sequence[str | Path]) -> list[Path]:
    """Validate and coerce single or multiple scan targets into a Path list."""
    raw_list: Sequence[str | Path] = (
        [paths] if isinstance(paths, (str, Path)) else list(paths)
    )
    normalized: list[Path] = []
    for item in raw_list:
        text = str(item)
        if "\x00" in text:
            raise ValueError("Scan path must not contain NUL bytes.")
        normalized.append(Path(item))
    return normalized


class DirectoryScanner:
    """Walks configured files and directories safely and computes SHA-256 metadata."""

    def __init__(
        self,
        *,
        recursive: bool = True,
        follow_symlinks: bool = False,
        exclusions: ExclusionRules | None = None,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        allowed_boundaries: Sequence[str | Path] | None = None,
    ) -> None:
        validated_chunk = validate_chunk_size(chunk_size)

        self.recursive = recursive
        self.follow_symlinks = follow_symlinks
        self.exclusions = exclusions or ExclusionRules()
        self.chunk_size = validated_chunk
        if allowed_boundaries is not None:
            resolved_bounds: list[Path] = []
            for boundary in allowed_boundaries:
                if "\x00" in str(boundary):
                    raise ValueError("Allowed boundary path must not contain NUL bytes.")
                resolved_bounds.append(Path(boundary).resolve())
            self.allowed_boundaries: tuple[Path, ...] | None = tuple(resolved_bounds)
        else:
            self.allowed_boundaries = None

    def scan(self, paths: str | Path | Sequence[str | Path]) -> ScanResult:
        """Scan one or more configured filesystem targets and collect metadata."""
        targets = _normalize_target_paths(paths)
        started_at = datetime.now(timezone.utc).isoformat()
        start_monotonic = time.monotonic()

        stats = ScanStatistics(roots_configured=len(targets))
        files: list[FileMetadata] = []
        errors: list[ScanError] = []
        seen_paths: set[str] = set()
        scanned_roots: list[str] = []

        for target in targets:
            self._scan_target(
                target=target,
                files=files,
                errors=errors,
                stats=stats,
                seen_paths=seen_paths,
                scanned_roots=scanned_roots,
            )

        files.sort(key=lambda item: (item.root_path, item.relative_path))
        stats.duration_seconds = round(time.monotonic() - start_monotonic, 6)
        completed_at = datetime.now(timezone.utc).isoformat()

        return ScanResult(
            files=files,
            errors=errors,
            statistics=stats,
            started_at=started_at,
            completed_at=completed_at,
            roots=scanned_roots,
        )

    def _check_allowed_boundaries(self, resolved_target: Path, original_target: Path, errors: list[ScanError], stats: ScanStatistics) -> bool:
        """Return True if resolved_target is inside allowed_boundaries (if configured)."""
        if self.allowed_boundaries is None:
            return True
        if any(_is_within_boundary(resolved_target, boundary) for boundary in self.allowed_boundaries):
            return True

        stats.boundary_violations += 1
        stats.errors_count += 1
        message = f"Path '{original_target}' resolves outside configured monitoring boundaries."
        _LOGGER.warning(message)
        errors.append(ScanError(path=str(original_target), status="outside_boundary", message=message))
        return False

    def _scan_target(
        self,
        *,
        target: Path,
        files: list[FileMetadata],
        errors: list[ScanError],
        stats: ScanStatistics,
        seen_paths: set[str],
        scanned_roots: list[str],
    ) -> None:
        """Validate and scan a single configured root file or directory."""
        try:
            root_lstat = os.lstat(target)
        except FileNotFoundError:
            stats.errors_count += 1
            errors.append(
                ScanError(
                    path=str(target),
                    status="missing_root",
                    message=f"Configured path does not exist: {target}",
                )
            )
            return
        except PermissionError as exc:
            stats.errors_count += 1
            _LOGGER.warning("Permission denied accessing root '%s': %s", target, exc)
            errors.append(
                ScanError(
                    path=str(target),
                    status="permission_denied",
                    message=f"Permission denied accessing '{target}': {exc}",
                )
            )
            return
        except OSError as exc:
            stats.errors_count += 1
            _LOGGER.warning("OS error accessing root '%s': %s", target, exc)
            errors.append(
                ScanError(
                    path=str(target),
                    status="io_error",
                    message=f"Failed to inspect '{target}': {exc}",
                )
            )
            return

        if not self.follow_symlinks and (stat.S_ISLNK(root_lstat.st_mode) or _is_junction(target)):
            stats.symlinks_skipped += 1
            _LOGGER.warning("Skipped root symlink/junction (follow_symlinks=False): %s", target)
            return

        try:
            resolved_root = target.resolve(strict=True)
        except (OSError, RuntimeError) as exc:
            stats.errors_count += 1
            errors.append(
                ScanError(
                    path=str(target),
                    status="broken_symlink" if stat.S_ISLNK(root_lstat.st_mode) else "io_error",
                    message=f"Unable to resolve root path '{target}': {exc}",
                )
            )
            return

        if not self._check_allowed_boundaries(resolved_root, target, errors, stats):
            return

        if resolved_root.is_file():
            stats.roots_scanned += 1
            scanned_roots.append(str(resolved_root))
            stats.files_discovered += 1
            dedup_key = os.path.normcase(str(resolved_root))
            if dedup_key in seen_paths:
                stats.duplicates_skipped += 1
                return
            seen_paths.add(dedup_key)

            extension = resolved_root.suffix.lower()
            if self.exclusions.is_file_excluded(resolved_root.name, resolved_root.name, extension):
                stats.files_excluded += 1
                return

            self._hash_and_record(
                file_path=resolved_root,
                relative_path=resolved_root.name,
                root_path=str(resolved_root),
                files=files,
                errors=errors,
                stats=stats,
            )
            return

        if resolved_root.is_dir():
            stats.roots_scanned += 1
            scanned_roots.append(str(resolved_root))
            self._walk_directory(
                resolved_root=resolved_root,
                files=files,
                errors=errors,
                stats=stats,
                seen_paths=seen_paths,
            )
            return

        stats.errors_count += 1
        errors.append(
            ScanError(
                path=str(target),
                status="not_regular_file",
                message=f"Configured path is neither a regular file nor a directory: {target}",
            )
        )

    def _walk_directory(
        self,
        *,
        resolved_root: Path,
        files: list[FileMetadata],
        errors: list[ScanError],
        stats: ScanStatistics,
        seen_paths: set[str],
    ) -> None:
        """Iteratively walk a root directory while enforcing boundaries and exclusions."""
        stack: list[tuple[Path, PurePosixPath | None]] = [(resolved_root, None)]
        visited_dirs: set[tuple[int, int] | str] = set()

        while stack:
            current_dir, rel_prefix = stack.pop()

            try:
                dir_stat = os.stat(current_dir)
            except PermissionError as exc:
                stats.errors_count += 1
                errors.append(
                    ScanError(
                        path=str(current_dir),
                        status="permission_denied",
                        message=f"Permission denied accessing directory '{current_dir}': {exc}",
                    )
                )
                continue
            except OSError as exc:
                stats.errors_count += 1
                errors.append(
                    ScanError(
                        path=str(current_dir),
                        status="io_error",
                        message=f"Failed to stat directory '{current_dir}': {exc}",
                    )
                )
                continue

            dir_key: tuple[int, int] | str = (
                (dir_stat.st_dev, dir_stat.st_ino)
                if dir_stat.st_ino
                else os.path.normcase(str(current_dir))
            )
            if dir_key in visited_dirs:
                continue
            visited_dirs.add(dir_key)
            stats.directories_visited += 1

            try:
                with os.scandir(current_dir) as iterator:
                    entries = sorted(iterator, key=lambda item: item.name)
            except PermissionError as exc:
                stats.errors_count += 1
                _LOGGER.warning("Permission denied listing '%s': %s", current_dir, exc)
                errors.append(
                    ScanError(
                        path=str(current_dir),
                        status="permission_denied",
                        message=f"Permission denied listing directory '{current_dir}': {exc}",
                    )
                )
                continue
            except OSError as exc:
                stats.errors_count += 1
                _LOGGER.warning("OS error listing '%s': %s", current_dir, exc)
                errors.append(
                    ScanError(
                        path=str(current_dir),
                        status="io_error",
                        message=f"Failed to list directory '{current_dir}': {exc}",
                    )
                )
                continue

            subdirectories: list[tuple[Path, PurePosixPath]] = []

            for entry in entries:
                entry_path = current_dir / entry.name
                rel_posix = (
                    PurePosixPath(entry.name)
                    if rel_prefix is None
                    else rel_prefix / entry.name
                )
                rel_str = rel_posix.as_posix()

                try:
                    is_link = entry.is_symlink() or _is_junction(entry_path)
                except OSError as exc:
                    stats.errors_count += 1
                    errors.append(
                        ScanError(
                            path=str(entry_path),
                            status="io_error",
                            message=f"Failed to inspect entry '{entry_path}': {exc}",
                        )
                    )
                    continue

                if is_link:
                    if not self.follow_symlinks:
                        stats.symlinks_skipped += 1
                        _LOGGER.debug("Skipped symlink/junction: %s", entry_path)
                        continue
                    try:
                        candidate_path = entry_path.resolve(strict=True)
                    except (OSError, RuntimeError) as exc:
                        stats.errors_count += 1
                        errors.append(
                            ScanError(
                                path=str(entry_path),
                                status="broken_symlink",
                                message=f"Broken or cyclic symlink '{entry_path}': {exc}",
                            )
                        )
                        continue

                    if not _is_within_boundary(candidate_path, resolved_root):
                        stats.boundary_violations += 1
                        stats.errors_count += 1
                        message = (
                            f"Blocked symlink pointing outside monitoring boundary "
                            f"'{resolved_root}': {entry_path} -> {candidate_path}"
                        )
                        _LOGGER.warning(message)
                        errors.append(
                            ScanError(
                                path=str(entry_path),
                                status="outside_boundary",
                                message=message,
                            )
                        )
                        continue
                else:
                    candidate_path = entry_path
                    if not _is_within_boundary(candidate_path, resolved_root):
                        stats.boundary_violations += 1
                        stats.errors_count += 1
                        errors.append(
                            ScanError(
                                path=str(entry_path),
                                status="outside_boundary",
                                message=f"Entry escapes monitoring boundary '{resolved_root}': {entry_path}",
                            )
                        )
                        continue

                try:
                    is_dir = entry.is_dir(follow_symlinks=self.follow_symlinks)
                    is_file = False if is_dir else entry.is_file(follow_symlinks=self.follow_symlinks)
                except OSError as exc:
                    stats.errors_count += 1
                    errors.append(
                        ScanError(
                            path=str(entry_path),
                            status="io_error",
                            message=f"Failed to classify entry '{entry_path}': {exc}",
                        )
                    )
                    continue

                if is_dir:
                    if self.exclusions.is_dir_excluded(entry.name, rel_str):
                        stats.directories_excluded += 1
                        continue
                    if self.recursive:
                        subdirectories.append((candidate_path, rel_posix))
                elif is_file:
                    stats.files_discovered += 1
                    dedup_key = os.path.normcase(str(candidate_path))
                    if dedup_key in seen_paths:
                        stats.duplicates_skipped += 1
                        continue
                    seen_paths.add(dedup_key)

                    extension = entry_path.suffix.lower()
                    if self.exclusions.is_file_excluded(entry.name, rel_str, extension):
                        stats.files_excluded += 1
                        continue

                    self._hash_and_record(
                        file_path=candidate_path,
                        relative_path=rel_str,
                        root_path=str(resolved_root),
                        files=files,
                        errors=errors,
                        stats=stats,
                    )
                else:
                    stats.errors_count += 1
                    errors.append(
                        ScanError(
                            path=str(entry_path),
                            status="not_regular_file",
                            message=f"Skipped non-regular filesystem entry: {entry_path}",
                        )
                    )

            # Push in reverse order so LIFO stack visits subdirectories in sorted order.
            for subdir in reversed(subdirectories):
                stack.append(subdir)

    def _hash_and_record(
        self,
        *,
        file_path: Path,
        relative_path: str,
        root_path: str,
        files: list[FileMetadata],
        errors: list[ScanError],
        stats: ScanStatistics,
    ) -> None:
        """Hash a single file and record either FileMetadata or a ScanError."""
        hash_result = hash_file(
            file_path,
            chunk_size=self.chunk_size,
            follow_symlinks=self.follow_symlinks,
        )
        if hash_result.success and hash_result.sha256 is not None:
            assert hash_result.size_bytes is not None
            assert hash_result.modified_timestamp is not None
            assert hash_result.modified_iso is not None

            files.append(
                FileMetadata(
                    absolute_path=str(file_path),
                    relative_path=relative_path,
                    root_path=root_path,
                    size_bytes=hash_result.size_bytes,
                    modified_timestamp=hash_result.modified_timestamp,
                    modified_iso=hash_result.modified_iso,
                    sha256=hash_result.sha256,
                    file_type="regular_file",
                    extension=file_path.suffix.lower(),
                )
            )
            stats.files_hashed += 1
            stats.total_bytes_hashed += hash_result.bytes_read
            return

        if hash_result.status == HashStatus.SKIPPED_SYMLINK:
            stats.symlinks_skipped += 1
            return

        stats.errors_count += 1
        errors.append(
            ScanError(
                path=str(file_path),
                status=str(hash_result.status),
                message=hash_result.error or f"Failed to hash file '{file_path}'.",
            )
        )


def scan_paths(
    paths: str | Path | Sequence[str | Path],
    *,
    recursive: bool = True,
    follow_symlinks: bool = False,
    exclusions: ExclusionRules | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    allowed_boundaries: Sequence[str | Path] | None = None,
) -> ScanResult:
    """Convenience wrapper executing a single :class:`DirectoryScanner` run."""
    scanner = DirectoryScanner(
        recursive=recursive,
        follow_symlinks=follow_symlinks,
        exclusions=exclusions,
        chunk_size=chunk_size,
        allowed_boundaries=allowed_boundaries,
    )
    return scanner.scan(paths)


def load_scanner_settings_from_config(
    config_path: str | Path,
) -> tuple[list[Path], DirectoryScanner]:
    """Load monitoring paths and scanner options from a Sentinel FIM JSON config."""
    raw = load_json_config_object(config_path)

    monitoring = raw.get("monitoring")
    if not isinstance(monitoring, dict):
        raise ValueError("Configuration file must contain a 'monitoring' object.")

    raw_paths = monitoring.get("paths", [])
    if not isinstance(raw_paths, list) or not raw_paths:
        raise ValueError("'monitoring.paths' must be a non-empty list of paths.")

    resolved_paths: list[Path] = []
    for item in raw_paths:
        if not isinstance(item, str):
            raise ValueError("'monitoring.paths' entries must be strings.")
        if "\x00" in item:
            raise ValueError("Scan path must not contain NUL bytes.")
        raw_text = item.strip()
        if not raw_text:
            raise ValueError("'monitoring.paths' must not contain empty paths.")
        candidate = Path(raw_text)
        if not candidate.is_absolute():
            candidate = Path(os.path.abspath(candidate))
        resolved_paths.append(candidate)

    exclusions = ExclusionRules.from_dict(monitoring.get("exclusions"))
    recursive = require_bool_setting(
        monitoring.get("recursive"), field_name="monitoring.recursive", default=True
    )
    follow_symlinks = require_bool_setting(
        monitoring.get("follow_symlinks"), field_name="monitoring.follow_symlinks", default=False
    )
    scanner = DirectoryScanner(
        recursive=recursive,
        follow_symlinks=follow_symlinks,
        exclusions=exclusions,
    )
    return resolved_paths, scanner
