"""Credential protection for the endpoint agent.

On Windows the per-device credential is protected with DPAPI
(``CryptProtectData`` / ``CryptUnprotectData`` in crypt32, user scope, no UI).
When DPAPI is unavailable (non-Windows or a failed call) the value falls back
to plain base64 with an explicit ``b64:`` flag so callers can tell the
difference. No custom cryptography is implemented here.
"""

from __future__ import annotations

import base64
import ctypes
import sys
from ctypes import wintypes

DPAPI_PREFIX = "dpapi:"
BASE64_PREFIX = "b64:"

_CRYPTPROTECT_UI_FORBIDDEN = 0x1


class _DataBlob(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def _dpapi_available() -> bool:
    return sys.platform == "win32"


def _blob_from_bytes(data: bytes) -> _DataBlob:
    buffer = ctypes.create_string_buffer(data, len(data))
    blob = _DataBlob()
    blob.cbData = len(data)
    blob.pbData = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char))
    # Keep the owning buffer alive alongside the blob for the caller's scope.
    blob._buffer = buffer  # type: ignore[attr-defined]
    return blob


def _take_blob_bytes(blob: _DataBlob) -> bytes:
    if not blob.cbData or not blob.pbData:
        return b""
    return ctypes.string_at(blob.pbData, blob.cbData)


def _dpapi_protect(data: bytes) -> bytes:
    crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        wintypes.LPCWSTR,
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DataBlob),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    input_blob = _blob_from_bytes(data)
    output_blob = _DataBlob()
    ok = crypt32.CryptProtectData(
        ctypes.byref(input_blob),
        None,
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(output_blob),
    )
    if not ok:
        raise OSError("CryptProtectData failed")
    try:
        return _take_blob_bytes(output_blob)
    finally:
        if output_blob.pbData:
            kernel32.LocalFree(output_blob.pbData)


def _dpapi_unprotect(data: bytes) -> bytes:
    crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.POINTER(_DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(_DataBlob),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    input_blob = _blob_from_bytes(data)
    output_blob = _DataBlob()
    ok = crypt32.CryptUnprotectData(
        ctypes.byref(input_blob),
        None,
        None,
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(output_blob),
    )
    if not ok:
        raise OSError("CryptUnprotectData failed")
    try:
        return _take_blob_bytes(output_blob)
    finally:
        if output_blob.pbData:
            kernel32.LocalFree(output_blob.pbData)


def protect_secret(secret: str) -> str:
    """Protect a secret for storage. Returns a prefixed base64 blob."""
    raw = secret.encode("utf-8")
    if _dpapi_available():
        try:
            return DPAPI_PREFIX + base64.b64encode(_dpapi_protect(raw)).decode("ascii")
        except Exception:
            pass
    return BASE64_PREFIX + base64.b64encode(raw).decode("ascii")


def unprotect_secret(blob: str) -> str:
    """Recover a secret produced by :func:`protect_secret`."""
    if not blob:
        return ""
    if blob.startswith(DPAPI_PREFIX):
        payload = base64.b64decode(blob[len(DPAPI_PREFIX):])
        return _dpapi_unprotect(payload).decode("utf-8")
    if blob.startswith(BASE64_PREFIX):
        payload = base64.b64decode(blob[len(BASE64_PREFIX):])
        return payload.decode("utf-8")
    raise ValueError("unrecognized credential blob format")


def protection_kind(blob: str) -> str:
    if blob.startswith(DPAPI_PREFIX):
        return "dpapi"
    if blob.startswith(BASE64_PREFIX):
        return "base64"
    return "unknown"
