"""Watchdog filesystem observer integration for Sentinel FIM (Phase 5)."""

from __future__ import annotations

import os
import stat
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Sequence

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from sentinel_fim.core.scanner import ExclusionRules, is_junction_path
from sentinel_fim.logging_config import get_logger

_LOGGER = get_logger("monitoring.watcher")

_EVENT_TYPE_MAP = {
    "created": "created",
    "modified": "modified",
    "deleted": "deleted",
    "moved": "moved",
}


class WatcherError(Exception):
    """Base exception for Watchdog observer lifecycle and validation errors."""


class WatcherStartupError(WatcherError):
    """Raised when monitored paths are invalid or Watchdog observer fails to start."""


@dataclass(frozen=True, slots=True)
class RawFilesystemEvent:
    """Normalized non-authoritative trigger emitted by Watchdog observers."""

    event_type: str
    src_path: Path
    dest_path: Path | None
    root_path: Path
    is_directory: bool
    observed_at: float
    timestamp_iso: str


@dataclass(frozen=True, slots=True)
class WatchedTarget:
    """Validated monitoring target scheduled with Watchdog."""

    configured_root: Path
    watch_dir: Path
    is_file_target: bool
    recursive: bool


def _is_junction(path: Path) -> bool:
    return is_junction_path(path)


def _norm_key(path: str | Path) -> str:
    return os.path.normcase(os.path.normpath(str(path)))


def validate_watch_target(
    raw_path: str | Path,
    *,
    recursive: bool = True,
    follow_symlinks: bool = False,
) -> WatchedTarget:
    """Validate a configured path and convert it into a Watchdog schedule target."""
    text = str(raw_path).strip()
    if not text or "\x00" in text:
        raise WatcherStartupError(f"Invalid monitored path: {raw_path!r}")

    candidate = Path(text)
    try:
        lstat_res = os.lstat(candidate)
    except FileNotFoundError as exc:
        raise WatcherStartupError(f"Monitored path does not exist: {candidate}") from exc
    except PermissionError as exc:
        raise WatcherStartupError(f"Permission denied accessing monitored path: {candidate}") from exc
    except OSError as exc:
        raise WatcherStartupError(f"Failed inspecting monitored path '{candidate}': {exc}") from exc

    if not follow_symlinks and (stat.S_ISLNK(lstat_res.st_mode) or _is_junction(candidate)):
        raise WatcherStartupError(
            f"Refused monitoring symbolic link/junction (follow_symlinks=False): {candidate}"
        )

    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise WatcherStartupError(f"Unable to resolve monitored path '{candidate}': {exc}") from exc

    if resolved.is_dir():
        return WatchedTarget(
            configured_root=resolved,
            watch_dir=resolved,
            is_file_target=False,
            recursive=recursive,
        )
    if resolved.is_file():
        return WatchedTarget(
            configured_root=resolved,
            watch_dir=resolved.parent,
            is_file_target=True,
            recursive=False,
        )

    raise WatcherStartupError(f"Monitored path is neither a regular file nor directory: {candidate}")


class _SentinelWatchdogHandler(FileSystemEventHandler):
    """Watchdog event handler that filters, validates boundaries, and forwards events."""

    def __init__(
        self,
        *,
        target: WatchedTarget,
        exclusions: ExclusionRules,
        follow_symlinks: bool,
        internal_exclude_keys: frozenset[str],
        on_event: Callable[[RawFilesystemEvent], None],
        on_error: Callable[[str, str, str], None] | None = None,
    ) -> None:
        super().__init__()
        self.target = target
        self.exclusions = exclusions
        self.follow_symlinks = follow_symlinks
        self.internal_exclude_keys = internal_exclude_keys
        self._on_event = on_event
        self._on_error = on_error
        self._file_target_key = _norm_key(target.configured_root)

    def _is_path_excluded(self, candidate: Path) -> bool:
        if _norm_key(candidate) in self.internal_exclude_keys:
            return True

        if self.target.is_file_target:
            if _norm_key(candidate) != self._file_target_key:
                return True
            return self.exclusions.is_file_excluded(
                candidate.name,
                candidate.name,
                candidate.suffix.lower(),
            )

        try:
            rel = candidate.relative_to(self.target.configured_root)
        except ValueError:
            return True

        rel_parts = rel.parts
        if not rel_parts:
            return False

        # Check directory exclusions along every intermediate segment
        if len(rel_parts) > 1:
            acc = PurePosixPath(rel_parts[0])
            for idx, part in enumerate(rel_parts[:-1]):
                if idx > 0:
                    acc = acc / part
                if self.exclusions.is_dir_excluded(part, acc.as_posix()):
                    return True

        rel_posix = PurePosixPath(*rel_parts).as_posix()
        return self.exclusions.is_file_excluded(
            candidate.name,
            rel_posix,
            candidate.suffix.lower(),
        )

    def _is_safe_path(self, candidate: Path) -> bool:
        """Verify candidate stays inside monitored boundary and respects symlink rules."""
        if self.target.is_file_target:
            in_bounds = _norm_key(candidate) == self._file_target_key
        else:
            try:
                in_bounds = candidate.is_relative_to(self.target.configured_root)
            except ValueError:
                in_bounds = False

        if not in_bounds:
            if self._on_error is not None:
                self._on_error(
                    "boundary_violation",
                    str(candidate),
                    f"Blocked Watchdog event outside monitored boundary '{self.target.configured_root}'.",
                )
            return False

        # For existing targets on disk, verify symlink policy
        try:
            lstat_res = os.lstat(candidate)
        except FileNotFoundError:
            return True
        except OSError:
            return True

        is_link = stat.S_ISLNK(lstat_res.st_mode) or _is_junction(candidate)
        if is_link and not self.follow_symlinks:
            _LOGGER.debug("Ignoring symlink event (follow_symlinks=False): %s", candidate)
            return False

        if is_link and self.follow_symlinks:
            try:
                resolved_target = candidate.resolve(strict=True)
            except (OSError, RuntimeError) as exc:
                if self._on_error is not None:
                    self._on_error(
                        "broken_symlink",
                        str(candidate),
                        f"Broken symlink in Watchdog event: {exc}",
                    )
                return False
            boundary = (
                self.target.configured_root.parent
                if self.target.is_file_target
                else self.target.configured_root
            )
            if not resolved_target.is_relative_to(boundary):
                if self._on_error is not None:
                    self._on_error(
                        "boundary_violation",
                        str(candidate),
                        f"Blocked symlink target outside boundary '{boundary}': {resolved_target}",
                    )
                return False

        return True

    def _handle_fs_event(self, event: FileSystemEvent) -> None:
        mapped_type = _EVENT_TYPE_MAP.get(event.event_type)
        if mapped_type is None:
            return

        # Directory created/modified events are noisy container updates; keep moved/deleted
        # directory events because renaming/deleting a directory affects contained files.
        if event.is_directory and mapped_type in ("created", "modified"):
            return

        src_path = Path(os.path.normpath(os.fsdecode(event.src_path)))
        dest_raw = getattr(event, "dest_path", None)
        dest_path = (
            Path(os.path.normpath(os.fsdecode(dest_raw)))
            if dest_raw
            else None
        )

        # For single-file watch targets, ignore sibling files in the parent directory
        if self.target.is_file_target:
            src_matches = _norm_key(src_path) == self._file_target_key
            dest_matches = dest_path is not None and _norm_key(dest_path) == self._file_target_key
            if not src_matches and not dest_matches:
                return

        src_excluded = self._is_path_excluded(src_path)
        dest_excluded = True if dest_path is None else self._is_path_excluded(dest_path)

        # Preserve atomic temp-file replacement moves (e.g. `.tmp` -> `target.txt`)
        if src_excluded and dest_excluded:
            return

        if not src_excluded and not self._is_safe_path(src_path):
            if dest_path is None or dest_excluded:
                return
        if dest_path is not None and not dest_excluded and not self._is_safe_path(dest_path):
            return

        payload = RawFilesystemEvent(
            event_type=mapped_type,
            src_path=src_path,
            dest_path=dest_path,
            root_path=self.target.configured_root,
            is_directory=bool(event.is_directory),
            observed_at=time.monotonic(),
            timestamp_iso=datetime.now(timezone.utc).isoformat(),
        )
        self._on_event(payload)

    def on_any_event(self, event: FileSystemEvent) -> None:
        try:
            self._handle_fs_event(event)
        except Exception as exc:  # pragma: no cover - defensive guard for observer thread
            _LOGGER.exception("Watchdog event handler error on '%s': %s", event.src_path, exc)
            if self._on_error is not None:
                self._on_error("observer_handler_error", str(event.src_path), str(exc))


class DirectoryWatcher:
    """Manages Watchdog observers across one or more monitored filesystem roots."""

    def __init__(
        self,
        paths: Sequence[str | Path],
        *,
        on_event: Callable[[RawFilesystemEvent], None],
        on_error: Callable[[str, str, str], None] | None = None,
        recursive: bool = True,
        follow_symlinks: bool = False,
        exclusions: ExclusionRules | None = None,
        internal_exclude_paths: Sequence[str | Path] = (),
        observer_factory: Callable[[], Any] | None = None,
    ) -> None:
        if not paths:
            raise WatcherStartupError("At least one monitored path must be provided.")

        self.raw_paths = [Path(p) for p in paths]
        self.on_event = on_event
        self.on_error = on_error
        self.recursive = recursive
        self.follow_symlinks = follow_symlinks
        self.exclusions = exclusions or ExclusionRules()
        self.internal_exclude_keys = frozenset(_norm_key(p) for p in internal_exclude_paths)
        self._observer_factory = observer_factory or Observer

        self._lock = threading.RLock()
        self._observer: Any = None
        self._targets: list[WatchedTarget] = []

    @property
    def targets(self) -> list[WatchedTarget]:
        """Return validated Watchdog schedule targets."""
        return list(self._targets)

    def start(self) -> list[WatchedTarget]:
        """Validate targets, schedule Watchdog handlers, and start the observer."""
        with self._lock:
            if self._observer is not None and self.is_alive():
                return list(self._targets)

            validated: list[WatchedTarget] = []
            seen_roots: set[str] = set()
            for raw in self.raw_paths:
                target = validate_watch_target(
                    raw,
                    recursive=self.recursive,
                    follow_symlinks=self.follow_symlinks,
                )
                key = _norm_key(target.configured_root)
                if key not in seen_roots:
                    seen_roots.add(key)
                    validated.append(target)

            observer = self._observer_factory()
            try:
                for target in validated:
                    handler = _SentinelWatchdogHandler(
                        target=target,
                        exclusions=self.exclusions,
                        follow_symlinks=self.follow_symlinks,
                        internal_exclude_keys=self.internal_exclude_keys,
                        on_event=self.on_event,
                        on_error=self.on_error,
                    )
                    observer.schedule(
                        handler,
                        str(target.watch_dir),
                        recursive=target.recursive,
                    )
                observer.start()
            except Exception as exc:
                try:
                    observer.stop()
                    observer.join(timeout=2.0)
                except Exception:
                    pass
                raise WatcherStartupError(f"Failed starting Watchdog observer: {exc}") from exc

            self._targets = validated
            self._observer = observer
            _LOGGER.info(
                "Started Watchdog observer (%s) for %d target(s).",
                type(observer).__name__,
                len(validated),
            )
            return list(validated)

    def stop(self, timeout: float = 5.0) -> None:
        """Stop the Watchdog observer cleanly and wait for its thread to terminate."""
        with self._lock:
            observer = self._observer
            self._observer = None
        if observer is None:
            return
        try:
            observer.stop()
            observer.join(timeout=timeout)
        except Exception as exc:
            _LOGGER.warning("Error while stopping Watchdog observer: %s", exc)
            if self.on_error is not None:
                self.on_error("observer_stop_error", "", str(exc))

    def is_alive(self) -> bool:
        """Return True if the underlying Watchdog observer thread is running."""
        observer = self._observer
        if observer is None:
            return False
        alive_fn = getattr(observer, "is_alive", None)
        if alive_fn is None:
            return True
        return bool(alive_fn())
