"""Comprehensive tests for Sentinel FIM SHA-256 hashing engine (Phase 2)."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path
from typing import Any

import pytest

from sentinel_fim.crypto.hasher import (
    HASH_ALGORITHM,
    HashStatus,
    compute_sha256,
    hash_file,
)


@pytest.mark.parametrize(
    ("payload", "expected_sha256"),
    [
        (
            b"",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
        (
            b"a" * 1_000_000,
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
        ),
    ],
)
def test_known_sha256_test_vectors(
    tmp_path: Path, payload: bytes, expected_sha256: str
) -> None:
    """Verify SHA-256 digests match published NIST/standard test vectors."""
    file_path = tmp_path / "vector.bin"
    file_path.write_bytes(payload)

    result = hash_file(file_path)
    assert result.success is True
    assert result.status == HashStatus.OK
    assert result.algorithm == HASH_ALGORITHM
    assert result.sha256 == expected_sha256
    assert result.size_bytes == len(payload)
    assert result.bytes_read == len(payload)
    assert result.modified_timestamp is not None
    assert result.modified_iso is not None
    assert result.error is None
    assert compute_sha256(file_path) == expected_sha256


def test_empty_file_hash(tmp_path: Path) -> None:
    """Verify empty (0-byte) files hash cleanly without error."""
    empty_file = tmp_path / "empty.txt"
    empty_file.touch()

    result = hash_file(empty_file)
    assert result.success is True
    assert result.status == HashStatus.OK
    assert result.size_bytes == 0
    assert result.bytes_read == 0
    assert result.sha256 == hashlib.sha256(b"").hexdigest()


def test_small_and_binary_files_never_modified(tmp_path: Path) -> None:
    """Verify arbitrary binary data hashes accurately without altering mtime or bytes."""
    binary_data = bytes(range(256)) * 64 + b"\x00\xff\xfe\x00hello"
    bin_file = tmp_path / "sample.bin"
    bin_file.write_bytes(binary_data)

    stat_before = bin_file.stat()
    result = hash_file(bin_file, chunk_size=128)
    stat_after = bin_file.stat()

    assert result.success is True
    assert result.sha256 == hashlib.sha256(binary_data).hexdigest()
    assert bin_file.read_bytes() == binary_data
    assert stat_before.st_mtime_ns == stat_after.st_mtime_ns
    assert stat_before.st_size == stat_after.st_size


def test_large_file_uses_chunked_reading(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify multi-megabyte files are hashed via bounded chunk reads."""
    chunk_pattern = os.urandom(1024)
    large_data = chunk_pattern * 5120  # 5 MiB
    large_file = tmp_path / "large_5mb.bin"
    large_file.write_bytes(large_data)
    expected_digest = hashlib.sha256(large_data).hexdigest()

    read_sizes: list[int] = []
    real_open = open

    class _SpyReader:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def read(self, size: int = -1) -> bytes:
            read_sizes.append(size)
            return self._inner.read(size)

        def fileno(self) -> int:
            return self._inner.fileno()

        def __enter__(self) -> _SpyReader:
            return self

        def __exit__(self, *args: object) -> None:
            self._inner.__exit__(*args)

    def _spy_open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        handle = real_open(file, mode, *args, **kwargs)
        if Path(file) == large_file and "b" in mode:
            return _SpyReader(handle)
        return handle

    monkeypatch.setattr("builtins.open", _spy_open)

    chunk_size = 65_536
    result = hash_file(large_file, chunk_size=chunk_size)

    assert result.success is True
    assert result.sha256 == expected_digest
    assert result.bytes_read == len(large_data)
    assert len(read_sizes) > 10
    assert all(sz == chunk_size for sz in read_sizes)


def test_unicode_filename_and_directory(tmp_path: Path) -> None:
    """Verify Unicode filenames and nested directories hash cleanly."""
    unicode_dir = tmp_path / "папка_安全_🔒"
    unicode_dir.mkdir()
    unicode_file = unicode_dir / "tést_документ_文件.txt"
    payload = "Sentinel FIM Unicode payload ✓".encode("utf-8")
    unicode_file.write_bytes(payload)

    result = hash_file(unicode_file)
    assert result.success is True
    assert result.sha256 == hashlib.sha256(payload).hexdigest()
    assert result.to_dict()["path"] == str(unicode_file)


def test_missing_file_returns_structured_status(tmp_path: Path) -> None:
    """Verify missing files produce HashStatus.MISSING and compute_sha256 raises."""
    missing = tmp_path / "does_not_exist.txt"

    result = hash_file(missing)
    assert result.success is False
    assert result.status == HashStatus.MISSING
    assert result.sha256 is None
    assert result.error is not None

    with pytest.raises(FileNotFoundError):
        compute_sha256(missing)


def test_directory_target_rejected_as_not_regular_file(tmp_path: Path) -> None:
    """Verify directories are safely rejected with NOT_REGULAR_FILE."""
    result = hash_file(tmp_path)
    assert result.success is False
    assert result.status == HashStatus.NOT_REGULAR_FILE
    assert result.sha256 is None


def test_permission_error_on_stat_and_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify PermissionError during stat or read is captured safely."""
    target = tmp_path / "protected.txt"
    target.write_text("secret", encoding="utf-8")

    # 1. PermissionError during read/open
    def _deny_open(*args: Any, **kwargs: Any) -> Any:
        raise PermissionError("Access is denied")

    monkeypatch.setattr("builtins.open", _deny_open)
    result = hash_file(target)
    assert result.success is False
    assert result.status == HashStatus.PERMISSION_DENIED
    assert result.sha256 is None

    with pytest.raises(PermissionError):
        compute_sha256(target)

    # 2. PermissionError during pre-stat
    monkeypatch.undo()

    def _deny_lstat(path: Any) -> Any:
        raise PermissionError("Stat denied")

    monkeypatch.setattr("os.lstat", _deny_lstat)
    stat_result = hash_file(target)
    assert stat_result.success is False
    assert stat_result.status == HashStatus.PERMISSION_DENIED


def test_symlink_skipped_when_follow_symlinks_false(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify symbolic links are skipped safely when follow_symlinks=False."""
    target = tmp_path / "real.txt"
    target.write_text("real data", encoding="utf-8")
    link = tmp_path / "link.txt"

    try:
        link.symlink_to(target)
    except OSError:
        # Unprivileged Windows accounts cannot create NTFS symlinks natively;
        # simulate lstat returning S_IFLNK so symlink policy logic is always verified.
        real_lstat = os.lstat

        def _fake_lstat(path: Any) -> os.stat_result:
            st = real_lstat(target)
            values = list(st)
            values[0] = stat.S_IFLNK | 0o777
            return os.stat_result(values)

        monkeypatch.setattr("os.lstat", _fake_lstat)

    result = hash_file(link, follow_symlinks=False)
    assert result.success is False
    assert result.status == HashStatus.SKIPPED_SYMLINK
    assert result.sha256 is None


def test_detects_file_modified_during_hashing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify files altered mid-read fail safely with CHANGED_DURING_HASH."""
    target = tmp_path / "changing.bin"
    target.write_bytes(b"A" * 1024)

    real_open = open
    mutated = False

    class _MutatingReader:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def read(self, size: int = -1) -> bytes:
            nonlocal mutated
            data = self._inner.read(size)
            if data and not mutated:
                mutated = True
                # Append bytes to the underlying file while hashing is in progress
                with real_open(target, "ab") as writer:
                    writer.write(b"TAMPERED_TAIL")
            return data

        def fileno(self) -> int:
            return self._inner.fileno()

        def __enter__(self) -> _MutatingReader:
            return self

        def __exit__(self, *args: object) -> None:
            self._inner.__exit__(*args)

    def _wrapped_open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        handle = real_open(file, mode, *args, **kwargs)
        if Path(file) == target and mode == "rb":
            return _MutatingReader(handle)
        return handle

    monkeypatch.setattr("builtins.open", _wrapped_open)

    result = hash_file(target, chunk_size=256)
    assert result.success is False
    assert result.status == HashStatus.CHANGED_DURING_HASH
    assert result.sha256 is None
    assert result.error is not None


def test_detects_file_deleted_during_hashing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify files deleted mid-read are detected and never treated as valid."""
    target = tmp_path / "vanishing.bin"
    target.write_bytes(b"B" * 512)

    from sentinel_fim.crypto import hasher as hasher_mod

    real_stat_target = hasher_mod._stat_target
    call_count = 0

    def _vanish_on_post_stat(path: Path, *, follow_symlinks: bool) -> os.stat_result:
        nonlocal call_count
        call_count += 1
        if call_count == 2 and path == target:
            target.unlink()
            raise FileNotFoundError(f"Missing after read: {path}")
        return real_stat_target(path, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(hasher_mod, "_stat_target", _vanish_on_post_stat)

    result = hash_file(target, chunk_size=128)
    assert result.success is False
    assert result.status == HashStatus.CHANGED_DURING_HASH
    assert result.sha256 is None
    assert result.error is not None


@pytest.mark.parametrize("bad_chunk_size", [0, -1, True, False])
def test_invalid_chunk_size_raises_value_error(
    tmp_path: Path, bad_chunk_size: Any
) -> None:
    """Verify invalid chunk sizes raise ValueError."""
    sample = tmp_path / "sample.txt"
    sample.write_text("ok", encoding="utf-8")
    with pytest.raises(ValueError, match="chunk_size"):
        hash_file(sample, chunk_size=bad_chunk_size)


def test_nul_byte_in_path_raises_value_error() -> None:
    """Verify NUL bytes in paths are rejected immediately."""
    with pytest.raises(ValueError, match="NUL"):
        hash_file("bad\x00path.txt")
