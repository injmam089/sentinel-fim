"""Cryptographic SHA-256 file hashing engine for Sentinel FIM."""

from __future__ import annotations

import errno
import hashlib
import io
import os
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from pathlib import Path
from typing import Any

from sentinel_fim.logging_config import get_logger

HASH_ALGORITHM = "sha256"
DEFAULT_CHUNK_SIZE = 65_536  # 64 KiB read chunks keep memory bounded for large files
MAX_CHUNK_SIZE = 16 * 1024 * 1024  # 16 MiB cap prevents excessive memory allocation

_LOGGER = get_logger("crypto.hasher")


def validate_chunk_size(chunk_size: int) -> int:
    """Validate streaming read chunk size bounds."""
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer.")
    if chunk_size > MAX_CHUNK_SIZE:
        raise ValueError(
            f"chunk_size ({chunk_size}) exceeds maximum allowed limit of {MAX_CHUNK_SIZE} bytes."
        )
    return chunk_size


class HashStatus(StrEnum):
    """Outcome states returned by :func:`hash_file`."""

    OK = "ok"
    MISSING = "missing"
    PERMISSION_DENIED = "permission_denied"
    SKIPPED_SYMLINK = "skipped_symlink"
    NOT_REGULAR_FILE = "not_regular_file"
    CHANGED_DURING_HASH = "changed_during_hash"
    IO_ERROR = "io_error"


@dataclass(frozen=True, slots=True)
class HashResult:
    """Structured result of hashing a single filesystem path."""

    path: Path
    sha256: str | None
    algorithm: str = HASH_ALGORITHM
    size_bytes: int | None = None
    modified_timestamp: float | None = None
    modified_iso: str | None = None
    bytes_read: int = 0
    success: bool = False
    status: HashStatus = HashStatus.IO_ERROR
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the hash result into JSON-compatible primitives."""
        return {
            "path": str(self.path),
            "sha256": self.sha256,
            "algorithm": self.algorithm,
            "size_bytes": self.size_bytes,
            "modified_timestamp": self.modified_timestamp,
            "modified_iso": self.modified_iso,
            "bytes_read": self.bytes_read,
            "success": self.success,
            "status": str(self.status),
            "error": self.error,
        }


def _format_utc_iso(timestamp: float) -> str:
    """Convert a POSIX timestamp to an ISO-8601 UTC string."""
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat()


def _stat_target(path: Path, *, follow_symlinks: bool) -> os.stat_result:
    """Inspect path metadata with or without following symbolic links."""
    return os.stat(path) if follow_symlinks else os.lstat(path)


def _inodes_differ(first: os.stat_result, second: os.stat_result) -> bool:
    """Return True when two stat results refer to different filesystem objects."""
    if first.st_ino and second.st_ino:
        return (first.st_dev, first.st_ino) != (second.st_dev, second.st_ino)
    return False


def _open_readonly_binary(path: Path, *, follow_symlinks: bool) -> io.BufferedReader:
    """Open a file strictly read-only in binary mode, honoring symlink policy."""
    nofollow_flag = getattr(os, "O_NOFOLLOW", 0)
    if not follow_symlinks and nofollow_flag:
        def _nofollow_opener(file_path: str | bytes, flags: int) -> int:
            return os.open(file_path, flags | nofollow_flag)

        return open(path, "rb", opener=_nofollow_opener)  # type: ignore[return-value]
    return open(path, "rb")


def _try_fstat(handle: Any) -> os.stat_result | None:
    """Return fstat for real file handles, or None for in-memory test streams."""
    fileno_fn = getattr(handle, "fileno", None)
    if fileno_fn is None:
        return None
    try:
        fd = fileno_fn()
    except (AttributeError, io.UnsupportedOperation):
        return None
    return os.fstat(fd)


def _detect_mid_hash_change(
    *,
    pre_stat: os.stat_result,
    fd_stat: os.stat_result | None,
    post_stat: os.stat_result | None,
    path_post_stat: os.stat_result,
    bytes_read: int,
) -> str | None:
    """Return a human-readable reason if the file changed while hashing, else None."""
    if bytes_read != pre_stat.st_size:
        return (
            f"Bytes read ({bytes_read}) differed from initial file size ({pre_stat.st_size})."
        )
    if post_stat is not None:
        if bytes_read != post_stat.st_size:
            return (
                f"Bytes read ({bytes_read}) differed from post-read size ({post_stat.st_size})."
            )
        if post_stat.st_size != pre_stat.st_size:
            return (
                f"File size changed during read ({pre_stat.st_size} -> {post_stat.st_size})."
            )
        if post_stat.st_mtime_ns != pre_stat.st_mtime_ns:
            return "File modification timestamp changed during hashing."
        if fd_stat is not None and _inodes_differ(fd_stat, path_post_stat):
            return "File was replaced during hashing."
    if path_post_stat.st_size != pre_stat.st_size:
        return (
            f"Path size changed during hashing ({pre_stat.st_size} -> {path_post_stat.st_size})."
        )
    if path_post_stat.st_mtime_ns != pre_stat.st_mtime_ns:
        return "Path modification timestamp changed during hashing."
    return None


def hash_file(
    path: str | Path,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    follow_symlinks: bool = False,
) -> HashResult:
    """Compute the SHA-256 digest of a file using bounded-memory chunk reads.

    The target file is opened read-only and never modified. Pre-read, descriptor,
    and post-read stat checks are compared to detect files modified concurrently
    while hashing.

    Args:
        path: Filesystem path to hash.
        chunk_size: Positive integer read chunk size in bytes.
        follow_symlinks: When False (default), symbolic links are skipped safely.

    Returns:
        A :class:`HashResult` describing either the computed SHA-256 digest or a
        structured non-fatal failure status.

    Raises:
        ValueError: If ``chunk_size`` is not a positive integer or ``path``
            contains NUL bytes.
    """
    chunk_size = validate_chunk_size(chunk_size)

    raw_path = str(path)
    if "\x00" in raw_path:
        raise ValueError("Path must not contain NUL bytes.")

    target = Path(path)

    try:
        pre_stat = _stat_target(target, follow_symlinks=follow_symlinks)
    except FileNotFoundError:
        return HashResult(
            path=target,
            sha256=None,
            status=HashStatus.MISSING,
            error=f"File not found: {target}",
        )
    except PermissionError as exc:
        _LOGGER.warning("Permission denied inspecting '%s': %s", target, exc)
        return HashResult(
            path=target,
            sha256=None,
            status=HashStatus.PERMISSION_DENIED,
            error=f"Permission denied inspecting '{target}': {exc}",
        )
    except OSError as exc:
        _LOGGER.warning("OS error inspecting '%s': %s", target, exc)
        return HashResult(
            path=target,
            sha256=None,
            status=HashStatus.IO_ERROR,
            error=f"Failed to inspect '{target}': {exc}",
        )

    if not follow_symlinks and stat.S_ISLNK(pre_stat.st_mode):
        return HashResult(
            path=target,
            sha256=None,
            status=HashStatus.SKIPPED_SYMLINK,
            error=f"Skipped symbolic link (follow_symlinks=False): {target}",
        )

    if not stat.S_ISREG(pre_stat.st_mode):
        return HashResult(
            path=target,
            sha256=None,
            status=HashStatus.NOT_REGULAR_FILE,
            error=f"Target is not a regular file: {target}",
        )

    hasher = hashlib.sha256()
    bytes_read = 0
    fd_stat: os.stat_result | None = None
    post_stat: os.stat_result | None = None

    try:
        with _open_readonly_binary(target, follow_symlinks=follow_symlinks) as handle:
            fd_stat = _try_fstat(handle)
            if fd_stat is not None:
                if not stat.S_ISREG(fd_stat.st_mode):
                    return HashResult(
                        path=target,
                        sha256=None,
                        status=HashStatus.NOT_REGULAR_FILE,
                        error=f"Opened target is not a regular file: {target}",
                    )
                if _inodes_differ(pre_stat, fd_stat):
                    return HashResult(
                        path=target,
                        sha256=None,
                        status=HashStatus.CHANGED_DURING_HASH,
                        error=f"File identity changed before read started: {target}",
                    )

            while True:
                chunk = handle.read(chunk_size)
                if not chunk:
                    break
                hasher.update(chunk)
                bytes_read += len(chunk)

            post_stat = _try_fstat(handle)
    except FileNotFoundError:
        return HashResult(
            path=target,
            sha256=None,
            bytes_read=bytes_read,
            status=HashStatus.MISSING,
            error=f"File vanished before or during hashing: {target}",
        )
    except PermissionError as exc:
        _LOGGER.warning("Permission denied reading '%s': %s", target, exc)
        return HashResult(
            path=target,
            sha256=None,
            bytes_read=bytes_read,
            status=HashStatus.PERMISSION_DENIED,
            error=f"Permission denied reading '{target}': {exc}",
        )
    except IsADirectoryError:
        return HashResult(
            path=target,
            sha256=None,
            status=HashStatus.NOT_REGULAR_FILE,
            error=f"Target is a directory, not a regular file: {target}",
        )
    except OSError as exc:
        if not follow_symlinks and getattr(exc, "errno", None) == getattr(
            errno, "ELOOP", -1
        ):
            return HashResult(
                path=target,
                sha256=None,
                status=HashStatus.SKIPPED_SYMLINK,
                error=f"Blocked symbolic link traversal on open: {target}",
            )
        _LOGGER.warning("I/O error hashing '%s': %s", target, exc)
        return HashResult(
            path=target,
            sha256=None,
            bytes_read=bytes_read,
            status=HashStatus.IO_ERROR,
            error=f"I/O error reading '{target}': {exc}",
        )

    try:
        path_post_stat = _stat_target(target, follow_symlinks=follow_symlinks)
    except FileNotFoundError:
        return HashResult(
            path=target,
            sha256=None,
            bytes_read=bytes_read,
            status=HashStatus.CHANGED_DURING_HASH,
            error=f"File was deleted or moved while hashing: {target}",
        )
    except OSError as exc:
        _LOGGER.warning("Post-hash stat failed for '%s': %s", target, exc)
        return HashResult(
            path=target,
            sha256=None,
            bytes_read=bytes_read,
            status=HashStatus.IO_ERROR,
            error=f"Post-hash stat error for '{target}': {exc}",
        )

    change_reason = _detect_mid_hash_change(
        pre_stat=pre_stat,
        fd_stat=fd_stat,
        post_stat=post_stat,
        path_post_stat=path_post_stat,
        bytes_read=bytes_read,
    )
    if change_reason is not None:
        _LOGGER.warning("File changed during hashing '%s': %s", target, change_reason)
        return HashResult(
            path=target,
            sha256=None,
            size_bytes=path_post_stat.st_size,
            modified_timestamp=path_post_stat.st_mtime,
            modified_iso=_format_utc_iso(path_post_stat.st_mtime),
            bytes_read=bytes_read,
            success=False,
            status=HashStatus.CHANGED_DURING_HASH,
            error=change_reason,
        )

    final_stat = post_stat if post_stat is not None else path_post_stat
    return HashResult(
        path=target,
        sha256=hasher.hexdigest(),
        algorithm=HASH_ALGORITHM,
        size_bytes=final_stat.st_size,
        modified_timestamp=final_stat.st_mtime,
        modified_iso=_format_utc_iso(final_stat.st_mtime),
        bytes_read=bytes_read,
        success=True,
        status=HashStatus.OK,
        error=None,
    )


def compute_sha256(
    path: str | Path,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    follow_symlinks: bool = False,
) -> str:
    """Compute and return the hex SHA-256 digest of ``path``, raising on error."""
    result = hash_file(path, chunk_size=chunk_size, follow_symlinks=follow_symlinks)
    if result.success and result.sha256 is not None:
        return result.sha256

    if result.status == HashStatus.MISSING:
        raise FileNotFoundError(result.error or f"File not found: {path}")
    if result.status == HashStatus.PERMISSION_DENIED:
        raise PermissionError(result.error or f"Permission denied: {path}")
    raise OSError(result.error or f"Unable to hash file '{path}' ({result.status})")
