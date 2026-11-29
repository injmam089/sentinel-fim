"""Real-time Watchdog monitoring and periodic scan engine for Sentinel FIM (Phase 5)."""

from sentinel_fim.monitoring.controller import (
    MonitoringConfig,
    MonitoringController,
    MonitoringHealthStatus,
)
from sentinel_fim.monitoring.processor import EventProcessor, ProcessorMetrics
from sentinel_fim.monitoring.scheduler import ScheduledScanRunner, SchedulerMetrics
from sentinel_fim.monitoring.watcher import (
    DirectoryWatcher,
    RawFilesystemEvent,
    WatchedTarget,
    WatcherError,
    WatcherStartupError,
    validate_watch_target,
)

__all__ = [
    "DirectoryWatcher",
    "EventProcessor",
    "MonitoringConfig",
    "MonitoringController",
    "MonitoringHealthStatus",
    "ProcessorMetrics",
    "RawFilesystemEvent",
    "ScheduledScanRunner",
    "SchedulerMetrics",
    "WatchedTarget",
    "WatcherError",
    "WatcherStartupError",
    "validate_watch_target",
]
