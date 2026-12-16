from __future__ import annotations

import sys

import pytest

from tecxe_agent import secure_store


def test_roundtrip_secret():
    secret = "s3cr3t-credential-value_1234567890"
    blob = secure_store.protect_secret(secret)
    assert blob != secret
    assert secret not in blob
    assert secure_store.unprotect_secret(blob) == secret


def test_roundtrip_empty_secret():
    blob = secure_store.protect_secret("")
    assert secure_store.unprotect_secret(blob) == ""


def test_protection_kind_matches_platform():
    blob = secure_store.protect_secret("value")
    kind = secure_store.protection_kind(blob)
    if sys.platform == "win32" and secure_store._dpapi_available():
        assert blob.startswith(secure_store.DPAPI_PREFIX)
        assert kind == "dpapi"
    else:
        assert blob.startswith(secure_store.BASE64_PREFIX)
        assert kind == "base64"


def test_fallback_when_dpapi_unavailable(monkeypatch):
    monkeypatch.setattr(secure_store, "_dpapi_available", lambda: False)
    blob = secure_store.protect_secret("fallback-value")
    assert blob.startswith(secure_store.BASE64_PREFIX)
    assert secure_store.protection_kind(blob) == "base64"
    assert secure_store.unprotect_secret(blob) == "fallback-value"


def test_unprotect_unknown_format_raises():
    with pytest.raises(ValueError):
        secure_store.unprotect_secret("garbage-without-prefix")


def test_blob_contains_no_plaintext():
    secret = "very-secret-token"
    blob = secure_store.protect_secret(secret)
    assert secret.encode() not in blob.encode("utf-8", errors="ignore")
