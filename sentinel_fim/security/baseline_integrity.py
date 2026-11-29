"""HMAC-SHA-256 baseline integrity protection and secret key management."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import stat
import tempfile
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from sentinel_fim.logging_config import get_logger

HMAC_ALGORITHM = "hmac-sha256"
DEFAULT_ENV_VAR = "SENTINEL_FIM_HMAC_SECRET"
MIN_SECRET_LENGTH = 16
_SHA256_HEX_LENGTH = 64

_LOGGER = get_logger("security.baseline_integrity")


class BaselineIntegrityError(Exception):
    """Base exception for baseline integrity and secret key errors."""


class KeyUnavailableError(BaselineIntegrityError):
    """Raised when no valid HMAC secret key is available for signing/verification."""


class KeyExistsError(BaselineIntegrityError):
    """Raised when refusing to overwrite an existing HMAC key file."""


class SignatureVerificationStatus(StrEnum):
    """Outcome states for HMAC signature verification."""

    VALID = "valid"
    MISSING_BASELINE = "missing_baseline"
    MISSING_SIGNATURE = "missing_signature"
    MALFORMED_SIGNATURE = "malformed_signature"
    INVALID_SIGNATURE = "invalid_signature"
    KEY_UNAVAILABLE = "key_unavailable"


@dataclass(frozen=True, slots=True)
class SecretResolution:
    """Resolved HMAC secret bytes paired with a redacted source description."""

    secret: bytes = field(repr=False)
    source: str

    def __repr__(self) -> str:
        return f"SecretResolution(source={self.source!r}, secret='***REDACTED***')"


@dataclass(frozen=True, slots=True)
class SignatureCheckResult:
    """Structured outcome of checking a baseline file against its detached HMAC."""

    status: SignatureVerificationStatus
    valid: bool
    message: str
    baseline_bytes: bytes | None = field(default=None, repr=False)
    key_source: str | None = None


def signature_path_for(baseline_path: str | Path) -> Path:
    """Return the detached signature file path corresponding to a baseline file."""
    return Path(f"{baseline_path}.sig")


MAX_KEY_FILE_BYTES = 4096
MAX_SIGNATURE_FILE_BYTES = 65_536
MAX_BASELINE_FILE_BYTES = 100 * 1024 * 1024
MIN_UNIQUE_SECRET_BYTES = 4


def validate_secret_bytes(raw_secret: bytes, source: str) -> SecretResolution:
    """Trim outer line endings/whitespace and enforce length, size, and non-trivial entropy."""
    if len(raw_secret) > MAX_KEY_FILE_BYTES:
        raise KeyUnavailableError(
            f"HMAC secret from {source} exceeds maximum allowed size of {MAX_KEY_FILE_BYTES} bytes."
        )
    cleaned = raw_secret.strip()
    if len(cleaned) < MIN_SECRET_LENGTH:
        raise KeyUnavailableError(
            f"HMAC secret from {source} is empty or shorter than {MIN_SECRET_LENGTH} bytes."
        )
    if len(set(cleaned)) < MIN_UNIQUE_SECRET_BYTES:
        raise KeyUnavailableError(
            f"HMAC secret from {source} has insufficient character diversity (at least {MIN_UNIQUE_SECRET_BYTES} distinct byte values required)."
        )
    return SecretResolution(secret=cleaned, source=source)


def _validate_secret_bytes(raw_secret: bytes, source: str) -> SecretResolution:
    """Backward-compatible alias for :func:`validate_secret_bytes`."""
    return validate_secret_bytes(raw_secret, source)


def resolve_hmac_secret(
    *,
    env_var: str | None = DEFAULT_ENV_VAR,
    key_file: str | Path | None = None,
    prefer_key_file: bool = False,
) -> SecretResolution:
    """Load an HMAC secret from an external key file or environment variable.

    When ``prefer_key_file`` is True and ``key_file`` is provided, only that
    explicit key file is used (preventing silent fallback to an ambient
    environment variable). Otherwise, ``env_var`` is checked first, followed by
    ``key_file``.
    """
    if prefer_key_file and key_file is not None:
        return _load_secret_from_file(Path(key_file))

    if env_var:
        env_value = os.environ.get(env_var)
        if env_value is not None and env_value.strip():
            return _validate_secret_bytes(
                env_value.encode("utf-8"),
                f"environment variable '{env_var}'",
            )

    if key_file is not None:
        path = Path(key_file)
        if path.exists():
            return _load_secret_from_file(path)

    env_hint = f"environment variable '{env_var}'" if env_var else "configured env var"
    file_hint = f"key file '{key_file}'" if key_file is not None else "external key file"
    raise KeyUnavailableError(
        f"HMAC secret unavailable: neither {env_hint} nor {file_hint} provided a valid key."
    )


def _load_secret_from_file(path: Path) -> SecretResolution:
    """Read and validate an HMAC secret from a local non-symlink regular key file."""
    try:
        raw_text = str(path)
        if not raw_text.strip() or "\x00" in raw_text:
            raise KeyUnavailableError("HMAC key path must be non-empty and free of NUL bytes.")
        lstat_res = os.lstat(path)
        if stat.S_ISLNK(lstat_res.st_mode):
            raise KeyUnavailableError(f"Refusing to load HMAC key from symbolic link: {path}")
        if stat.S_ISDIR(lstat_res.st_mode) or not stat.S_ISREG(lstat_res.st_mode):
            raise KeyUnavailableError(f"HMAC key path is not a regular file: {path}")
        if lstat_res.st_size > MAX_KEY_FILE_BYTES:
            raise KeyUnavailableError(
                f"HMAC key file '{path}' exceeds maximum allowed size of {MAX_KEY_FILE_BYTES} bytes."
            )
        raw_bytes = path.read_bytes()
    except FileNotFoundError as exc:
        raise KeyUnavailableError(f"HMAC key file does not exist: {path}") from exc
    except OSError as exc:
        raise KeyUnavailableError(f"Unable to read HMAC key file '{path}': {exc}") from exc

    return validate_secret_bytes(raw_bytes, f"key file '{path}'")


def atomic_write_bytes(target_path: str | Path, payload: bytes) -> None:
    """Write ``payload`` to ``target_path`` atomically using a sibling temp file."""
    raw_text = str(target_path)
    if not raw_text.strip() or "\x00" in raw_text:
        raise ValueError("Target write path must be non-empty and free of NUL bytes.")
    target = Path(raw_text)
    if target.is_symlink():
        raise OSError(f"Refusing to overwrite symbolic link target atomically: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())

        os.replace(tmp_path, target)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                _LOGGER.warning("Failed to remove temporary file '%s'.", tmp_path)


def generate_hmac_secret_file(
    key_path: str | Path,
    *,
    num_bytes: int = 32,
    overwrite: bool = False,
) -> Path:
    """Generate a cryptographically random hex HMAC key file atomically."""
    if isinstance(num_bytes, bool) or not isinstance(num_bytes, int) or num_bytes < MIN_SECRET_LENGTH:
        raise ValueError(f"num_bytes must be an integer >= {MIN_SECRET_LENGTH}.")

    raw_text = str(key_path)
    if not raw_text.strip() or "\x00" in raw_text:
        raise ValueError("Key path must be non-empty and free of NUL bytes.")

    target = Path(raw_text)
    if target.is_symlink():
        raise KeyExistsError(f"Refusing to write HMAC key file to symbolic link: {target}")
    if target.exists() and not overwrite:
        raise KeyExistsError(
            f"Refusing to overwrite existing HMAC key file without explicit permission: {target}"
        )

    token_payload = (secrets.token_hex(num_bytes) + "\n").encode("utf-8")
    atomic_write_bytes(target, token_payload)
    try:
        os.chmod(target, 0o600)
    except OSError:
        _LOGGER.debug("Could not restrict file mode on '%s' on this platform.", target)

    return target


def compute_hmac_sha256(payload: bytes, secret: bytes) -> str:
    """Compute a lowercase hex HMAC-SHA-256 signature over ``payload``."""
    _validate_secret_bytes(secret, "provided secret")
    return hmac.new(secret.strip(), payload, hashlib.sha256).hexdigest()


def verify_hmac_bytes(payload: bytes, signature_hex: str, secret: bytes) -> bool:
    """Verify an HMAC-SHA-256 hex signature using constant-time comparison."""
    cleaned_sig = signature_hex.strip().lower()
    if len(cleaned_sig) != _SHA256_HEX_LENGTH:
        return False
    try:
        expected_digest = bytes.fromhex(cleaned_sig)
    except ValueError:
        return False

    _validate_secret_bytes(secret, "provided secret")
    actual_digest = hmac.new(secret.strip(), payload, hashlib.sha256).digest()
    return hmac.compare_digest(actual_digest, expected_digest)


def serialize_signature_document(signature_hex: str, baseline_filename: str) -> bytes:
    """Serialize a detached HMAC signature payload to canonical UTF-8 JSON."""
    payload = {
        "algorithm": HMAC_ALGORITHM,
        "baseline_file": baseline_filename,
        "signature": signature_hex,
    }
    return (json.dumps(payload, indent=2) + "\n").encode("utf-8")


def parse_signature_document(raw_bytes: bytes) -> str:
    """Parse and validate a detached signature file, returning its hex signature.

    Raises:
        ValueError: If signature JSON is malformed or missing required fields.
    """
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Malformed signature document: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError("Signature document root must be a JSON object.")

    algorithm = data.get("algorithm")
    if algorithm != HMAC_ALGORITHM:
        raise ValueError(f"Unsupported signature algorithm: {algorithm!r}")

    signature = data.get("signature")
    if not isinstance(signature, str) or not signature.strip():
        raise ValueError("Missing or empty 'signature' field in signature document.")

    cleaned = signature.strip().lower()
    if len(cleaned) != _SHA256_HEX_LENGTH:
        raise ValueError("HMAC signature has invalid length.")
    try:
        bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError("HMAC signature contains non-hexadecimal characters.") from exc

    return cleaned


def verify_baseline_signature(
    baseline_path: str | Path,
    *,
    signature_path: str | Path | None = None,
    env_var: str | None = DEFAULT_ENV_VAR,
    key_file: str | Path | None = None,
    prefer_key_file: bool = False,
    secret: bytes | None = None,
) -> SignatureCheckResult:
    """Verify the detached HMAC-SHA-256 signature of a baseline file before parsing it."""
    baseline = Path(baseline_path)
    sig_file = Path(signature_path) if signature_path is not None else signature_path_for(baseline)

    try:
        base_pre_lstat = os.lstat(baseline)
    except FileNotFoundError:
        return SignatureCheckResult(
            status=SignatureVerificationStatus.MISSING_BASELINE,
            valid=False,
            message=f"Baseline file does not exist: {baseline}",
        )
    except OSError as exc:
        return SignatureCheckResult(
            status=SignatureVerificationStatus.INVALID_SIGNATURE,
            valid=False,
            message=f"Unable to inspect baseline file '{baseline}': {exc}",
        )

    if stat.S_ISLNK(base_pre_lstat.st_mode):
        return SignatureCheckResult(
            status=SignatureVerificationStatus.INVALID_SIGNATURE,
            valid=False,
            message=f"Refusing symbolic link as baseline file: {baseline}",
        )
    if not stat.S_ISREG(base_pre_lstat.st_mode):
        return SignatureCheckResult(
            status=SignatureVerificationStatus.MISSING_BASELINE,
            valid=False,
            message=f"Baseline path is not a regular file: {baseline}",
        )
    if base_pre_lstat.st_size > MAX_BASELINE_FILE_BYTES:
        return SignatureCheckResult(
            status=SignatureVerificationStatus.INVALID_SIGNATURE,
            valid=False,
            message=f"Baseline file '{baseline}' exceeds maximum allowed size of {MAX_BASELINE_FILE_BYTES} bytes.",
        )

    try:
        if secret is not None:
            key_resolution = validate_secret_bytes(secret, "explicit secret")
        else:
            key_resolution = resolve_hmac_secret(
                env_var=env_var,
                key_file=key_file,
                prefer_key_file=prefer_key_file,
            )
    except KeyUnavailableError as exc:
        return SignatureCheckResult(
            status=SignatureVerificationStatus.KEY_UNAVAILABLE,
            valid=False,
            message=str(exc),
        )

    try:
        sig_lstat = os.lstat(sig_file)
    except FileNotFoundError:
        return SignatureCheckResult(
            status=SignatureVerificationStatus.MISSING_SIGNATURE,
            valid=False,
            message=f"Baseline signature file is missing: {sig_file}",
            key_source=key_resolution.source,
        )
    except OSError as exc:
        return SignatureCheckResult(
            status=SignatureVerificationStatus.MALFORMED_SIGNATURE,
            valid=False,
            message=f"Unable to inspect signature file '{sig_file}': {exc}",
            key_source=key_resolution.source,
        )

    if stat.S_ISLNK(sig_lstat.st_mode):
        return SignatureCheckResult(
            status=SignatureVerificationStatus.MALFORMED_SIGNATURE,
            valid=False,
            message=f"Refusing symbolic link as baseline signature file: {sig_file}",
            key_source=key_resolution.source,
        )
    if not stat.S_ISREG(sig_lstat.st_mode):
        return SignatureCheckResult(
            status=SignatureVerificationStatus.MISSING_SIGNATURE,
            valid=False,
            message=f"Baseline signature path is not a regular file: {sig_file}",
            key_source=key_resolution.source,
        )
    if sig_lstat.st_size > MAX_SIGNATURE_FILE_BYTES:
        return SignatureCheckResult(
            status=SignatureVerificationStatus.MALFORMED_SIGNATURE,
            valid=False,
            message=f"Signature file '{sig_file}' exceeds maximum allowed size of {MAX_SIGNATURE_FILE_BYTES} bytes.",
            key_source=key_resolution.source,
        )

    try:
        sig_bytes = sig_file.read_bytes()
    except OSError as exc:
        return SignatureCheckResult(
            status=SignatureVerificationStatus.MALFORMED_SIGNATURE,
            valid=False,
            message=f"Unable to read signature file '{sig_file}': {exc}",
            key_source=key_resolution.source,
        )

    try:
        signature_hex = parse_signature_document(sig_bytes)
    except ValueError as exc:
        return SignatureCheckResult(
            status=SignatureVerificationStatus.MALFORMED_SIGNATURE,
            valid=False,
            message=str(exc),
            key_source=key_resolution.source,
        )

    try:
        base_lstat = os.lstat(baseline)
        if stat.S_ISLNK(base_lstat.st_mode):
            return SignatureCheckResult(
                status=SignatureVerificationStatus.INVALID_SIGNATURE,
                valid=False,
                message=f"Refusing symbolic link as baseline file: {baseline}",
                key_source=key_resolution.source,
            )
        if not stat.S_ISREG(base_lstat.st_mode):
            return SignatureCheckResult(
                status=SignatureVerificationStatus.MISSING_BASELINE,
                valid=False,
                message=f"Baseline path is not a regular file: {baseline}",
                key_source=key_resolution.source,
            )
        if base_lstat.st_size > MAX_BASELINE_FILE_BYTES:
            return SignatureCheckResult(
                status=SignatureVerificationStatus.INVALID_SIGNATURE,
                valid=False,
                message=f"Baseline file '{baseline}' exceeds maximum allowed size of {MAX_BASELINE_FILE_BYTES} bytes.",
                key_source=key_resolution.source,
            )
        baseline_bytes = baseline.read_bytes()
    except FileNotFoundError:
        return SignatureCheckResult(
            status=SignatureVerificationStatus.MISSING_BASELINE,
            valid=False,
            message=f"Baseline file is missing: {baseline}",
            key_source=key_resolution.source,
        )
    except OSError as exc:
        return SignatureCheckResult(
            status=SignatureVerificationStatus.INVALID_SIGNATURE,
            valid=False,
            message=f"Unable to read baseline file '{baseline}': {exc}",
            key_source=key_resolution.source,
        )

    if not verify_hmac_bytes(baseline_bytes, signature_hex, key_resolution.secret):
        return SignatureCheckResult(
            status=SignatureVerificationStatus.INVALID_SIGNATURE,
            valid=False,
            message="HMAC-SHA-256 verification failed: baseline may have been modified or key is incorrect.",
            key_source=key_resolution.source,
        )

    return SignatureCheckResult(
        status=SignatureVerificationStatus.VALID,
        valid=True,
        message="HMAC-SHA-256 signature verified.",
        baseline_bytes=baseline_bytes,
        key_source=key_resolution.source,
    )
