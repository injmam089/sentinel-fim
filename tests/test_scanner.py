"""Comprehensive tests for Sentinel FIM scanner, metadata, and CLI hash command (Phase 2)."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import pytest

from sentinel_fim.cli import main
from sentinel_fim.core.scanner import (
    DirectoryScanner,
    ExclusionRules,
    load_scanner_settings_from_config,
    scan_paths,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_scan_single_file_collects_metadata_without_contents(tmp_path: Path) -> None:
    """Verify scanning a single file captures all metadata fields cleanly."""
    payload = b"confidential-token-never-store-in-metadata"
    target = tmp_path / "secret_notes.txt"
    target.write_bytes(payload)

    result = scan_paths(target)
    assert result.statistics.roots_configured == 1
    assert result.statistics.roots_scanned == 1
    assert result.statistics.files_hashed == 1
    assert result.statistics.errors_count == 0
    assert len(result.files) == 1

    meta = result.files[0]
    assert meta.absolute_path == str(target.resolve())
    assert meta.relative_path == "secret_notes.txt"
    assert meta.root_path == str(target.resolve())
    assert meta.size_bytes == len(payload)
    assert meta.sha256 == _sha256_bytes(payload)
    assert meta.file_type == "regular_file"
    assert meta.extension == ".txt"
    assert meta.modified_timestamp > 0
    assert "T" in meta.modified_iso

    serialized = json.dumps(result.to_dict())
    assert "confidential-token-never-store-in-metadata" not in serialized


def test_directory_scan_non_recursive_vs_recursive(tmp_path: Path) -> None:
    """Verify recursive=False skips subdirectories while recursive=True includes them."""
    (tmp_path / "top.txt").write_bytes(b"top")
    nested = tmp_path / "level1" / "level2"
    nested.mkdir(parents=True)
    (nested / "deep.py").write_bytes(b"print('deep')")

    shallow_result = scan_paths(tmp_path, recursive=False)
    assert [f.relative_path for f in shallow_result.files] == ["top.txt"]
    assert shallow_result.statistics.directories_visited == 1

    deep_result = scan_paths(tmp_path, recursive=True)
    assert [f.relative_path for f in deep_result.files] == [
        "level1/level2/deep.py",
        "top.txt",
    ]
    assert deep_result.statistics.directories_visited == 3
    assert deep_result.statistics.files_hashed == 2


def test_empty_directory_scan(tmp_path: Path) -> None:
    """Verify empty directories scan without errors."""
    empty_dir = tmp_path / "empty_dir"
    empty_dir.mkdir()

    result = scan_paths(empty_dir)
    assert result.files == []
    assert result.errors == []
    assert result.statistics.roots_scanned == 1
    assert result.statistics.directories_visited == 1
    assert result.statistics.files_hashed == 0


def test_multiple_and_overlapping_paths_avoid_duplicate_scanning(tmp_path: Path) -> None:
    """Verify multiple configured roots and overlapping paths hash each file once."""
    dir_a = tmp_path / "dir_a"
    dir_b = tmp_path / "dir_a" / "nested"
    dir_c = tmp_path / "dir_c"
    dir_b.mkdir(parents=True)
    dir_c.mkdir()

    (dir_a / "a.txt").write_bytes(b"alpha")
    (dir_b / "b.txt").write_bytes(b"beta")
    (dir_c / "c.txt").write_bytes(b"gamma")

    result = scan_paths([dir_a, dir_b, dir_c, dir_a / "a.txt"])
    hashed_paths = [Path(item.absolute_path) for item in result.files]

    assert sorted(hashed_paths) == sorted(
        [
            (dir_a / "a.txt").resolve(),
            (dir_b / "b.txt").resolve(),
            (dir_c / "c.txt").resolve(),
        ]
    )
    assert result.statistics.files_hashed == 3
    assert result.statistics.duplicates_skipped == 2
    assert result.statistics.errors_count == 0


def test_exclusion_rules_directories_extensions_and_patterns(tmp_path: Path) -> None:
    """Verify directory, extension, and glob pattern exclusions filter properly."""
    (tmp_path / "keep.py").write_bytes(b"keep")
    (tmp_path / "temp.tmp").write_bytes(b"skip-ext")
    (tmp_path / "UPPER.LOG").write_bytes(b"skip-upper-ext")
    (tmp_path / "~$draft.docx").write_bytes(b"skip-prefix")
    (tmp_path / "backup.bak").write_bytes(b"skip-bak")

    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    (git_dir / "config").write_bytes(b"skip-git")

    cache_dir = tmp_path / "__pycache__"
    cache_dir.mkdir()
    (cache_dir / "mod.pyc").write_bytes(b"skip-cache")

    sub = tmp_path / "sub"
    sub.mkdir()
    (sub / "notes.md").write_bytes(b"keep-md")
    (sub / "ignore_me.dat").write_bytes(b"skip-sub-glob")

    exclusions = ExclusionRules(
        directories=(".git", "__pycache__"),
        extensions=(".tmp", "log"),
        patterns=("~$*", "*.bak", "sub/ignore_*.dat"),
        case_sensitive=False,
    )
    result = scan_paths(tmp_path, exclusions=exclusions)

    assert [f.relative_path for f in result.files] == ["keep.py", "sub/notes.md"]
    assert result.statistics.directories_excluded == 2
    assert result.statistics.files_excluded == 5
    assert result.statistics.files_hashed == 2


def test_missing_root_and_permission_errors_do_not_halt_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify missing roots and directory permission failures record ScanError cleanly."""
    good_dir = tmp_path / "good"
    restricted_dir = tmp_path / "restricted"
    missing_dir = tmp_path / "missing"
    good_dir.mkdir()
    restricted_dir.mkdir()
    (good_dir / "ok.txt").write_bytes(b"ok")
    (restricted_dir / "hidden.txt").write_bytes(b"hidden")

    real_scandir = os.scandir

    def _guarded_scandir(path: Any) -> Any:
        if Path(path) == restricted_dir.resolve():
            raise PermissionError("Denied listing directory")
        return real_scandir(path)

    monkeypatch.setattr("os.scandir", _guarded_scandir)

    result = scan_paths([missing_dir, restricted_dir, good_dir])

    assert [f.relative_path for f in result.files] == ["ok.txt"]
    assert result.statistics.files_hashed == 1
    assert result.statistics.errors_count == 2
    statuses = {err.status for err in result.errors}
    assert statuses == {"missing_root", "permission_denied"}


def test_symlink_handling_default_skip_and_boundary_enforcement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify symlinks are skipped by default and boundary escapes are blocked if enabled."""
    monitored = tmp_path / "monitored"
    outside = tmp_path / "outside"
    monitored.mkdir()
    outside.mkdir()

    inside_file = monitored / "inside.txt"
    inside_file.write_bytes(b"inside")
    outside_file = outside / "secret.txt"
    outside_file.write_bytes(b"outside-secret")

    # Simulate directory entries including a symlink pointing outside monitoring boundary
    class _FakeDirEntry:
        def __init__(self, path: Path, *, symlink: bool, is_dir: bool) -> None:
            self.name = path.name
            self.path = str(path)
            self._symlink = symlink
            self._is_dir = is_dir

        def is_symlink(self) -> bool:
            return self._symlink

        def is_dir(self, *, follow_symlinks: bool = True) -> bool:
            return self._is_dir

        def is_file(self, *, follow_symlinks: bool = True) -> bool:
            return not self._is_dir

    resolved_monitored = monitored.resolve()
    resolved_outside_file = outside_file.resolve()
    fake_link_path = resolved_monitored / "escape_link.txt"

    class _FakeScandirCtx:
        def __init__(self, entries: list[Any]) -> None:
            self._entries = entries

        def __enter__(self) -> list[Any]:
            return self._entries

        def __exit__(self, *args: object) -> None:
            return None

    def _fake_scandir(path: Any) -> Any:
        if Path(path) == resolved_monitored:
            return _FakeScandirCtx(
                [
                    _FakeDirEntry(inside_file, symlink=False, is_dir=False),
                    _FakeDirEntry(fake_link_path, symlink=True, is_dir=False),
                ]
            )
        raise AssertionError(f"Unexpected scandir on {path}")

    real_resolve = Path.resolve

    def _fake_resolve(self: Path, strict: bool = False) -> Path:
        if self == fake_link_path:
            return resolved_outside_file
        return real_resolve(self, strict=strict)

    monkeypatch.setattr("os.scandir", _fake_scandir)
    monkeypatch.setattr(Path, "resolve", _fake_resolve)

    # Default follow_symlinks=False skips the symlink safely
    default_result = scan_paths(monitored, follow_symlinks=False)
    assert [f.relative_path for f in default_result.files] == ["inside.txt"]
    assert default_result.statistics.symlinks_skipped == 1
    assert default_result.statistics.boundary_violations == 0

    # Even when follow_symlinks=True, escaping the monitored root is blocked
    follow_result = scan_paths(monitored, follow_symlinks=True)
    assert [f.relative_path for f in follow_result.files] == ["inside.txt"]
    assert follow_result.statistics.boundary_violations == 1
    assert follow_result.statistics.errors_count == 1
    assert follow_result.errors[0].status == "outside_boundary"


def test_junction_skipped_when_follow_symlinks_false_and_boundary_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify NTFS-style directory junctions are treated as reparse links safely."""
    monitored = tmp_path / "monitored"
    outside = tmp_path / "outside"
    monitored.mkdir()
    outside.mkdir()
    (monitored / "local.txt").write_bytes(b"local")
    (outside / "external.txt").write_bytes(b"external")

    junction = monitored / "junction_to_outside"
    junction.mkdir()
    resolved_junction = junction.resolve()
    resolved_outside = outside.resolve()

    from sentinel_fim.core import scanner as scanner_mod

    monkeypatch.setattr(
        scanner_mod,
        "_is_junction",
        lambda p: p == resolved_junction or p == junction,
    )
    real_resolve = Path.resolve

    def _fake_resolve(self: Path, strict: bool = False) -> Path:
        if self == resolved_junction or self == junction:
            return resolved_outside
        return real_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", _fake_resolve)

    default_res = scan_paths(monitored, follow_symlinks=False)
    assert [f.relative_path for f in default_res.files] == ["local.txt"]
    assert default_res.statistics.symlinks_skipped == 1

    follow_res = scan_paths(monitored, follow_symlinks=True)
    assert [f.relative_path for f in follow_res.files] == ["local.txt"]
    assert follow_res.statistics.boundary_violations == 1
    assert follow_res.errors[0].status == "outside_boundary"


def test_allowed_boundaries_prevents_path_traversal(tmp_path: Path) -> None:
    """Verify configured roots outside allowed_boundaries are rejected."""
    allowed = tmp_path / "allowed"
    forbidden = tmp_path / "forbidden"
    allowed.mkdir()
    forbidden.mkdir()
    (allowed / "good.txt").write_bytes(b"good")
    (forbidden / "bad.txt").write_bytes(b"bad")

    scanner = DirectoryScanner(allowed_boundaries=[allowed])
    traversal_target = allowed / ".." / "forbidden"
    result = scanner.scan([allowed, traversal_target])

    assert [f.relative_path for f in result.files] == ["good.txt"]
    assert result.statistics.boundary_violations == 1
    assert result.errors[0].status == "outside_boundary"


def test_scan_never_modifies_monitored_files(tmp_path: Path) -> None:
    """Verify scanning leaves file contents and nanosecond timestamps intact."""
    target = tmp_path / "immutable.txt"
    payload = b"do-not-touch"
    target.write_bytes(payload)
    before = target.stat()

    result = scan_paths(tmp_path)
    after = target.stat()

    assert result.statistics.files_hashed == 1
    assert target.read_bytes() == payload
    assert before.st_mtime_ns == after.st_mtime_ns
    assert before.st_size == after.st_size


def test_load_scanner_settings_from_example_config() -> None:
    """Verify config/config.example.json loads cleanly into DirectoryScanner."""
    config_path = PROJECT_ROOT / "config" / "config.example.json"
    paths, scanner = load_scanner_settings_from_config(config_path)

    assert len(paths) == 1
    assert scanner.recursive is True
    assert scanner.follow_symlinks is False
    assert ".git" in scanner.exclusions.directories
    assert ".tmp" in scanner.exclusions.extensions


def test_cli_hash_text_and_json_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify Phase 2 `hash` CLI subcommand outputs digests and valid JSON."""
    (tmp_path / "alpha.txt").write_bytes(b"abc")
    (tmp_path / "skip.tmp").write_bytes(b"ignored")

    exit_text = main(["hash", str(tmp_path), "--exclude-ext", ".tmp"])
    assert exit_text == 0
    out_text = capsys.readouterr().out
    assert "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" in out_text
    assert "Hashed: 1" in out_text

    exit_json = main(["hash", str(tmp_path), "--exclude-ext", ".tmp", "--json"])
    assert exit_json == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["statistics"]["files_hashed"] == 1
    assert parsed["statistics"]["files_excluded"] == 1
    assert parsed["files"][0]["relative_path"] == "alpha.txt"


def test_cli_hash_missing_path_and_missing_args(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify CLI `hash` fails cleanly on missing arguments or missing targets."""
    assert main(["hash"]) == 2
    assert "Error:" in capsys.readouterr().out

    missing = tmp_path / "missing_dir"
    assert main(["hash", str(missing)]) == 1
    assert "missing_root" in capsys.readouterr().out


def test_cli_hash_with_config_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify CLI `hash --config` scans paths configured in JSON."""
    watched = tmp_path / "watched"
    watched.mkdir()
    (watched / "doc.txt").write_bytes(b"hello")
    (watched / "noise.log").write_bytes(b"log")

    cfg = tmp_path / "scan_config.json"
    cfg.write_text(
        json.dumps(
            {
                "monitoring": {
                    "paths": [str(watched)],
                    "recursive": True,
                    "follow_symlinks": False,
                    "exclusions": {"extensions": [".log"]},
                }
            }
        ),
        encoding="utf-8",
    )

    exit_code = main(["hash", "--config", str(cfg), "--json"])
    assert exit_code == 0
    data = json.loads(capsys.readouterr().out)
    assert [f["relative_path"] for f in data["files"]] == ["doc.txt"]
