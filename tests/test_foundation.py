"""Foundation smoke tests for Sentinel FIM (Phase 1)."""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

import pytest

from sentinel_fim import __app_name__, __version__
from sentinel_fim.cli import build_parser, main
from sentinel_fim.logging_config import close_logger_handlers, configure_logging, get_logger

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_python_version_requirement() -> None:
    """Verify runtime Python satisfies the minimum 3.11+ requirement."""
    assert sys.version_info >= (3, 11)


@pytest.mark.parametrize(
    "module_name",
    [
        "sentinel_fim",
        "sentinel_fim.cli",
        "sentinel_fim.logging_config",
        "sentinel_fim.core",
        "sentinel_fim.crypto",
        "sentinel_fim.baseline",
        "sentinel_fim.detection",
        "sentinel_fim.monitoring",
        "sentinel_fim.alerts",
        "sentinel_fim.storage",
        "sentinel_fim.reporting",
        "sentinel_fim.security",
    ],
)
def test_package_imports(module_name: str) -> None:
    """Verify all foundation packages and placeholders import cleanly."""
    module = importlib.import_module(module_name)
    assert module is not None


@pytest.mark.parametrize(
    "dependency_name",
    [
        "watchdog",
        "pytest",
        "hashlib",
        "hmac",
        "sqlite3",
        "json",
        "csv",
        "logging",
        "argparse",
        "pathlib",
    ],
)
def test_planned_dependencies_importable(dependency_name: str) -> None:
    """Verify required third-party and standard-library modules are available."""
    module = importlib.import_module(dependency_name)
    assert module is not None


def test_package_metadata() -> None:
    """Verify top-level package metadata constants."""
    assert __app_name__ == "Sentinel FIM"
    assert isinstance(__version__, str) and len(__version__) > 0


def test_cli_help_exits_cleanly(capsys: pytest.CaptureFixture[str]) -> None:
    """Verify CLI --help exits cleanly and advertises registered subcommands."""
    parser = build_parser()
    with pytest.raises(SystemExit) as exc_info:
        parser.parse_args(["--help"])

    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    for token in ("Sentinel FIM", "status", "baseline", "scan", "monitor", "report"):
        assert token in captured.out


def test_cli_version_exits_cleanly(capsys: pytest.CaptureFixture[str]) -> None:
    """Verify CLI --version prints the package version and exits 0."""
    parser = build_parser()
    with pytest.raises(SystemExit) as exc_info:
        parser.parse_args(["--version"])

    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert __version__ in captured.out


def test_cli_no_args_returns_zero(capsys: pytest.CaptureFixture[str]) -> None:
    """Verify invoking CLI without subcommands displays help and exits 0."""
    exit_code = main([])
    assert exit_code == 0
    captured = capsys.readouterr()
    assert "sentinel-fim" in captured.out


def test_cli_status_returns_zero(capsys: pytest.CaptureFixture[str]) -> None:
    """Verify foundation status command executes cleanly."""
    exit_code = main(["status"])
    assert exit_code == 0
    captured = capsys.readouterr()
    assert "Phase 1 (Project Foundation)" in captured.out


@pytest.mark.parametrize(
    "argv",
    [
        ["--config", str(PROJECT_ROOT / "config" / "config.example.json"), "status"],
        ["status", "--config", str(PROJECT_ROOT / "config" / "config.example.json")],
    ],
)
def test_cli_status_accepts_config_before_or_after_subcommand(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify global options work both before and after subcommand names."""
    exit_code = main(argv)
    assert exit_code == 0
    captured = capsys.readouterr()
    assert "(found)" in captured.out


def test_cli_report_without_subcommand_prints_help(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify invoking `report` without an action displays report subcommands."""
    exit_code = main(["report"])
    assert exit_code == 0
    captured = capsys.readouterr()
    for action in ("summary", "alerts", "export"):
        assert action in captured.out


def test_cli_baseline_without_subcommand_prints_help(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify invoking `baseline` without an action displays baseline subcommands."""
    exit_code = main(["baseline"])
    assert exit_code == 0
    captured = capsys.readouterr()
    for action in ("create", "verify", "show", "update"):
        assert action in captured.out


def test_logging_configuration_console_and_file(tmp_path: Path) -> None:
    """Verify logger creates parent directories and writes formatted file logs."""
    log_file = tmp_path / "nested" / "sentinel_test.log"
    logger = configure_logging(level="DEBUG", log_file=log_file, console=False)
    try:
        test_logger = get_logger("tests.smoke")
        test_logger.info("Foundation smoke log message")
    finally:
        close_logger_handlers(logger)

    assert log_file.exists()
    content = log_file.read_text(encoding="utf-8")
    assert "INFO" in content
    assert "sentinel_fim.tests.smoke" in content
    assert "Foundation smoke log message" in content


def test_logging_invalid_level_raises() -> None:
    """Verify invalid log level strings raise a clear ValueError."""
    with pytest.raises(ValueError, match="Unsupported log level"):
        configure_logging(level="NOT_A_LEVEL", console=False)


def test_config_example_structure_and_security_defaults() -> None:
    """Verify config.example.json is valid JSON with expected security defaults."""
    config_path = PROJECT_ROOT / "config" / "config.example.json"
    assert config_path.is_file()

    data = json.loads(config_path.read_text(encoding="utf-8"))
    for section in (
        "application",
        "monitoring",
        "baseline",
        "storage",
        "alerts",
        "reporting",
        "logging",
    ):
        assert section in data

    assert data["monitoring"]["follow_symlinks"] is False
    assert "hmac_secret_env_var" in data["baseline"]
    assert "hmac_secret_file" in data["baseline"]


def test_gitignore_covers_required_categories() -> None:
    """Verify .gitignore excludes virtualenvs, caches, secrets, DBs, reports, temp."""
    gitignore_path = PROJECT_ROOT / ".gitignore"
    assert gitignore_path.is_file()
    content = gitignore_path.read_text(encoding="utf-8")

    for pattern in (
        ".venv/",
        "__pycache__/",
        ".env",
        "*.key",
        "secrets/",
        "*.db",
        "*.sqlite",
        "reports/",
        "logs/",
        "*.tmp",
    ):
        assert pattern in content
