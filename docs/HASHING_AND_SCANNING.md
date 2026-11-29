# Sentinel FIM — Cryptographic Hashing & Filesystem Scanning (Phase 2)

## 1. Hashing Architecture (`sentinel_fim/crypto/hasher.py`)

Sentinel FIM uses **SHA-256 exclusively** (`hashlib.sha256`) for file fingerprinting.

### Design Principles
- **Bounded-Memory Chunked Reading:** Files are opened read-only (`"rb"`) and streamed in configurable chunks (`DEFAULT_CHUNK_SIZE = 65_536` bytes / 64 KiB) instead of loading entire files into memory. Empty files (`0` bytes) and multi-megabyte/gigabyte files are handled uniformly.
- **Read-Only Guarantee:** Target files are never modified, truncated, or locked exclusively.
- **Structured Outcomes (`HashResult` / `HashStatus`):** Every hashing attempt returns an immutable `HashResult` dataclass containing `sha256`, `algorithm`, `size_bytes`, `modified_timestamp`, `modified_iso` (UTC), `bytes_read`, `success`, `status`, and `error`.
  - `HashStatus.OK` — SHA-256 digest computed and pre/post checks passed.
  - `HashStatus.MISSING` — Target file does not exist or vanished before reading.
  - `HashStatus.PERMISSION_DENIED` — OS denied inspect or read permissions.
  - `HashStatus.SKIPPED_SYMLINK` — Symbolic link skipped when `follow_symlinks=False`.
  - `HashStatus.NOT_REGULAR_FILE` — Target is a directory, FIFO, socket, or special device.
  - `HashStatus.CHANGED_DURING_HASH` — File size, `st_mtime_ns`, or identity changed while hashing; digest is discarded (`sha256=None`, `success=False`).
  - `HashStatus.IO_ERROR` — Other OS-level I/O failure.
- **Mid-Hash Change Detection:** Before reading, `hash_file` records `lstat`/`stat` (`pre_stat`), validates the opened file descriptor via `os.fstat` (`fd_stat`), tracks exact `bytes_read`, and verifies `os.fstat` (`post_stat`) plus `lstat`/`stat` (`path_post_stat`) after EOF. Any discrepancy in byte count, file size, nanosecond modification time, or `(st_dev, st_ino)` marks the result as `CHANGED_DURING_HASH` rather than returning a torn or inconsistent digest.

---

## 2. File Metadata (`sentinel_fim/core/models.py`)

For each hashed regular file, `FileMetadata` captures strictly non-sensitive metadata:
- `absolute_path`: Canonical target file path
- `relative_path`: POSIX-formatted relative path from its monitored root (or filename when scanning a single file target)
- `root_path`: Configured monitored root path
- `size_bytes`: File size in bytes
- `modified_timestamp`: POSIX modification timestamp (`float`)
- `modified_iso`: UTC ISO-8601 timestamp string
- `sha256`: Lowercase 64-character hex SHA-256 digest
- `file_type`: Entry classification (`"regular_file"`)
- `extension`: Normalized lowercase file extension (e.g., `".py"`, `".txt"`, or `""`)

No file contents, byte previews, or MIME inspection reads are retained or logged.

---

## 3. Directory Scanner Behavior (`sentinel_fim/core/scanner.py`)

`DirectoryScanner` walks single files, directories, or multiple configured roots iteratively:

- **Recursive & Non-Recursive Modes:** Controlled via `recursive=True` (default) or `recursive=False`.
- **Exclusion Filtering (`ExclusionRules`):**
  - `directories`: Exact names or relative glob patterns pruned before recursion (e.g., `.git`, `__pycache__`, `.venv`).
  - `extensions`: Lowercase-normalized extension filters (e.g., `.tmp`, `.swp`, `.log`).
  - `patterns`: Glob patterns matched against filename and relative POSIX path (e.g., `~$*`, `*.bak`).
- **Duplicate Prevention:** Tracks canonical normalized file paths (`seen_paths`) across all configured roots within a single scan so overlapping paths (e.g., `./watched` and `./watched/subdir`) never hash or count the same file repeatedly (`duplicates_skipped`).
- **Symlink & Boundary Enforcement:**
  - When `follow_symlinks=False` (default), symbolic links and Windows NTFS junctions are skipped safely without traversing or opening targets (`symlinks_skipped`). On POSIX systems, `os.O_NOFOLLOW` is also applied at file open time.
  - When `follow_symlinks=True`, every symlink target is resolved and verified to remain strictly inside its configured root boundary (`is_relative_to`); links escaping boundaries are blocked (`status="outside_boundary"`, `boundary_violations += 1`). Per-root `(st_dev, st_ino)` directory tracking prevents cyclic symlink loops.
  - Optional `allowed_boundaries` restricts configured scan roots to approved base directories.
- **Statistics (`ScanStatistics`):** Records `roots_configured`, `roots_scanned`, `directories_visited`, `directories_excluded`, `files_discovered`, `files_hashed`, `files_excluded`, `symlinks_skipped`, `duplicates_skipped`, `boundary_violations`, `errors_count`, `total_bytes_hashed`, and `duration_seconds`.

---

## 4. Error Handling Policy

- Expected filesystem errors (`FileNotFoundError`, `PermissionError`, `IsADirectoryError`, `OSError`, broken/cyclic symlinks, boundary violations) are logged via `sentinel_fim.logging_config`, recorded as structured `HashResult` / `ScanError` entries, and never crash sibling directory scanning.
- Invalid caller inputs (`chunk_size <= 0`, non-integer `chunk_size`, NUL bytes in paths, malformed config JSON) raise explicit `ValueError` or JSON/OS errors rather than failing silently.
- Unexpected programming exceptions are never swallowed.

---

## 5. Security Limitations (Honest Scope)

1. **TOCTOU Window Between Stat and Open on Windows:** On POSIX, `O_NOFOLLOW` enforces symlink refusal atomically in `open()`. Windows lacks `O_NOFOLLOW`; although `lstat` + `is_junction` + `fstat` inode verification detects swaps before/during read, a privileged microsecond race remains theoretically possible on Windows.
2. **Metadata-Preserving Stealth Overwrites:** Mid-hash detection catches size, byte-count, inode, or `st_mtime_ns` changes during reading. An attacker with kernel/administrator privileges who alters bytes in place *and* restores the exact byte length and nanosecond timestamp during the read window cannot be caught purely by single-pass stat checks (future Phase 3/4 baseline comparison detects stored digest drift at rest).
3. **Exclusive File Locks on Windows:** Files locked exclusively by external Windows processes fail read attempts with `PermissionError`/`OSError` and are recorded in `ScanResult.errors`.
4. **Phase 2 Scope Boundaries:** Phase 2 computes live hashes and metadata only. Baseline persistence/HMAC signing (Phase 3), baseline comparison/change detection (Phase 4), real-time Watchdog monitoring (Phase 5), and SQLite/report persistence (Phase 6) are not yet implemented.

---

## 6. Usage Examples

### CLI Examples
```powershell
# Hash a single file or directory
.venv\Scripts\python.exe main.py hash ./watched

# Hash non-recursively with exclusions and JSON output
.venv\Scripts\python.exe main.py hash ./watched --no-recursive --exclude-ext .tmp --exclude-dir .git --json

# Hash using paths and exclusions from a configuration file
.venv\Scripts\python.exe main.py hash --config config/config.example.json
```

### Python API Examples
```python
from sentinel_fim.core.scanner import DirectoryScanner, ExclusionRules
from sentinel_fim.crypto.hasher import hash_file

# Single-file hashing
hash_result = hash_file("example.txt", chunk_size=65_536)
if hash_result.success:
    print(hash_result.sha256, hash_result.size_bytes)

# Multi-directory scan with exclusions
scanner = DirectoryScanner(
    recursive=True,
    follow_symlinks=False,
    exclusions=ExclusionRules(
        directories=(".git", "__pycache__"),
        extensions=(".tmp", ".log"),
        patterns=("~$*", "*.bak"),
    ),
)
scan_result = scanner.scan(["./dir_a", "./dir_b"])
print(scan_result.statistics.to_dict())
```
