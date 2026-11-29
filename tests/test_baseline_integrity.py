"""Comprehensive tests for HMAC-SHA-256 baseline integrity and key management."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

import pytest

from sentinel_fim.security.baseline_integrity import (
    DEFAULT_ENV_VAR,
    HMAC_ALGORITHM,
    KeyExistsError,
    KeyUnavailableError,
    SignatureVerificationStatus,
    compute_hmac_sha256,
    generate_hmac_secret_file,
    parse_signature_document,
    resolve_hmac_secret,
    serialize_signature_document,
    signature_path_for,
    verify_baseline_signature,
    verify_hmac_bytes,
)

TEST_SECRET = b"sentinel-fim-strong-test-secret-key-256bit"
ALT_SECRET = b"different-secret-key-that-must-fail-check"


def test_compute_and_verify_hmac_sha256_uses_constant_time_compare(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify HMAC-SHA-256 signing and constant-time hmac.compare_digest usage."""
    payload = b'{"baseline":"trusted"}'
    expected_hex = hmac.new(TEST_SECRET, payload, hashlib.sha256).hexdigest()

    sig = compute_hmac_sha256(payload, TEST_SECRET)
    assert sig == expected_hex

    compare_called = False
    real_compare = hmac.compare_digest

    def _spy_compare(a: bytes, b: bytes) -> bool:
        nonlocal compare_called
        compare_called = True
        return real_compare(a, b)

    monkeypatch.setattr(hmac, "compare_digest", _spy_compare)
    assert verify_hmac_bytes(payload, sig, TEST_SECRET) is True
    assert compare_called is True
    assert verify_hmac_bytes(payload + b" ", sig, TEST_SECRET) is False
    assert verify_hmac_bytes(payload, sig, ALT_SECRET) is False
    assert verify_hmac_bytes(payload, "not-valid-hex", TEST_SECRET) is False


def test_secret_resolution_env_var_and_key_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify secret loading from env var, key file, and explicit key preference."""
    monkeypatch.delenv(DEFAULT_ENV_VAR, raising=False)
    key_file = tmp_path / "hmac.key"

    with pytest.raises(KeyUnavailableError):
        resolve_hmac_secret(env_var=DEFAULT_ENV_VAR, key_file=key_file)

    generated = generate_hmac_secret_file(key_file)
    assert generated == key_file
    assert key_file.is_file()

    # Refuses silent overwrite of existing key file
    with pytest.raises(KeyExistsError):
        generate_hmac_secret_file(key_file, overwrite=False)

    res_from_file = resolve_hmac_secret(env_var=DEFAULT_ENV_VAR, key_file=key_file)
    assert len(res_from_file.secret) == 64
    assert res_from_file.secret.decode("ascii") not in repr(res_from_file)

    # Env var overrides default key file unless prefer_key_file=True
    monkeypatch.setenv(DEFAULT_ENV_VAR, TEST_SECRET.decode("ascii"))
    res_from_env = resolve_hmac_secret(env_var=DEFAULT_ENV_VAR, key_file=key_file)
    assert res_from_env.secret == TEST_SECRET
    assert TEST_SECRET.decode("ascii") not in repr(res_from_env)

    res_prefer_file = resolve_hmac_secret(
        env_var=DEFAULT_ENV_VAR,
        key_file=key_file,
        prefer_key_file=True,
    )
    assert res_prefer_file.secret != TEST_SECRET


def test_short_or_empty_secret_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify short or empty secrets are rejected safely."""
    monkeypatch.setenv(DEFAULT_ENV_VAR, "too-short")
    with pytest.raises(KeyUnavailableError):
        resolve_hmac_secret(env_var=DEFAULT_ENV_VAR)

    short_key_file = tmp_path / "short.key"
    short_key_file.write_text("abc\n", encoding="utf-8")
    with pytest.raises(KeyUnavailableError):
        resolve_hmac_secret(env_var=None, key_file=short_key_file, prefer_key_file=True)


def test_verify_baseline_signature_error_conditions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify detection of missing, malformed, tampered, and wrong-key signatures."""
    monkeypatch.delenv(DEFAULT_ENV_VAR, raising=False)
    baseline = tmp_path / "baseline.json"
    sig_path = signature_path_for(baseline)
    key_file = tmp_path / "hmac.key"

    # Missing baseline
    res_missing = verify_baseline_signature(baseline, secret=TEST_SECRET)
    assert res_missing.valid is False
    assert res_missing.status == SignatureVerificationStatus.MISSING_BASELINE

    payload = b'{"schema_version": "1.0"}\n'
    baseline.write_bytes(payload)

    # Key unavailable
    res_no_key = verify_baseline_signature(baseline, key_file=key_file)
    assert res_no_key.valid is False
    assert res_no_key.status == SignatureVerificationStatus.KEY_UNAVAILABLE

    # Missing signature
    res_no_sig = verify_baseline_signature(baseline, secret=TEST_SECRET)
    assert res_no_sig.valid is False
    assert res_no_sig.status == SignatureVerificationStatus.MISSING_SIGNATURE

    # Write valid signature
    sig_hex = compute_hmac_sha256(payload, TEST_SECRET)
    sig_path.write_bytes(serialize_signature_document(sig_hex, baseline.name))

    res_ok = verify_baseline_signature(baseline, secret=TEST_SECRET)
    assert res_ok.valid is True
    assert res_ok.status == SignatureVerificationStatus.VALID
    assert res_ok.baseline_bytes == payload

    # Incorrect key
    res_wrong_key = verify_baseline_signature(baseline, secret=ALT_SECRET)
    assert res_wrong_key.valid is False
    assert res_wrong_key.status == SignatureVerificationStatus.INVALID_SIGNATURE

    # Modified baseline
    baseline.write_bytes(b'{"schema_version": "1.0", "tampered": true}\n')
    res_tampered = verify_baseline_signature(baseline, secret=TEST_SECRET)
    assert res_tampered.valid is False
    assert res_tampered.status == SignatureVerificationStatus.INVALID_SIGNATURE

    # Restore baseline and corrupt signature format
    baseline.write_bytes(payload)
    sig_path.write_text("{not-json", encoding="utf-8")
    res_bad_sig = verify_baseline_signature(baseline, secret=TEST_SECRET)
    assert res_bad_sig.valid is False
    assert res_bad_sig.status == SignatureVerificationStatus.MALFORMED_SIGNATURE

    # Valid JSON but wrong algorithm / missing signature value
    sig_path.write_text(
        json.dumps({"algorithm": "md5", "signature": sig_hex}),
        encoding="utf-8",
    )
    assert (
        verify_baseline_signature(baseline, secret=TEST_SECRET).status
        == SignatureVerificationStatus.MALFORMED_SIGNATURE
    )

    sig_path.write_bytes(serialize_signature_document(sig_hex, baseline.name))
    assert parse_signature_document(sig_path.read_bytes()) == sig_hex
    assert json.loads(sig_path.read_text(encoding="utf-8"))["algorithm"] == HMAC_ALGORITHM
