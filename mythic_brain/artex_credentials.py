"""Windows Credential Manager storage for local ARTEX credentials.

Secrets are stored in the current Windows user's generic credential vault. They
are never written to the MYTHIC repository, command-line arguments, or .env.
"""

from __future__ import annotations

import ctypes
import os
import re
from ctypes import wintypes

from .artex_adapter import ArtexClient, ArtexError, DEFAULT_ARTEX_URL, validate_loopback_base_url

_CRED_TYPE_GENERIC = 1
_CRED_PERSIST_LOCAL_MACHINE = 2


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]


class _CREDENTIAL_ATTRIBUTEW(ctypes.Structure):
    _fields_ = [
        ("Keyword", wintypes.LPWSTR),
        ("Flags", wintypes.DWORD),
        ("ValueSize", wintypes.DWORD),
        ("Value", ctypes.POINTER(ctypes.c_ubyte)),
    ]


class _CREDENTIALW(ctypes.Structure):
    _fields_ = [
        ("Flags", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("TargetName", wintypes.LPWSTR),
        ("Comment", wintypes.LPWSTR),
        ("LastWritten", _FILETIME),
        ("CredentialBlobSize", wintypes.DWORD),
        ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
        ("Persist", wintypes.DWORD),
        ("AttributeCount", wintypes.DWORD),
        ("Attributes", ctypes.POINTER(_CREDENTIAL_ATTRIBUTEW)),
        ("TargetAlias", wintypes.LPWSTR),
        ("UserName", wintypes.LPWSTR),
    ]


def credential_target(base_url: str = DEFAULT_ARTEX_URL, *, profile: str = "operator") -> str:
    """Return a profile-isolated vault target for one loopback ARTEX origin.

    The legacy operator target is intentionally unchanged. The independent
    MYTHIC service principal uses a separate vault entry.
    """
    if profile not in {"operator", "service"}:
        raise ValueError("ARTEX credential profile must be operator or service")
    normalized = validate_loopback_base_url(base_url).removeprefix("http://")
    if profile == "service":
        return f"MYTHIC/ARTEX/service/{normalized}"
    return f"MYTHIC/ARTEX/{normalized}"


def _advapi32():
    if os.name != "nt":
        raise RuntimeError("ARTEX Credential Manager storage is available only on Windows")
    return ctypes.WinDLL("Advapi32", use_last_error=True)


def save_credentials(
    username: str,
    password: str,
    base_url: str = DEFAULT_ARTEX_URL,
    *,
    profile: str = "operator",
) -> None:
    """Store one profile's secret in the current Windows user's vault.

    For the service profile, username is descriptive metadata and password
    holds the raw service bearer token.
    """
    if not isinstance(username, str) or not username.strip() or len(username) > 256:
        raise ValueError("ARTEX username must contain 1-256 characters")
    if not isinstance(password, str) or not password or len(password) > 4096:
        raise ValueError("ARTEX password must contain 1-4096 characters")

    target = credential_target(base_url, profile=profile)
    secret = password.encode("utf-16-le")
    blob = ctypes.create_string_buffer(secret)
    credential = _CREDENTIALW()
    credential.Flags = 0
    credential.Type = _CRED_TYPE_GENERIC
    credential.TargetName = target
    credential.Comment = f"MYTHIC ARTEX {profile} credential"
    credential.CredentialBlobSize = len(secret)
    credential.CredentialBlob = ctypes.cast(blob, ctypes.POINTER(ctypes.c_ubyte))
    credential.Persist = _CRED_PERSIST_LOCAL_MACHINE
    credential.AttributeCount = 0
    credential.Attributes = None
    credential.TargetAlias = None
    credential.UserName = username.strip()

    api = _advapi32()
    api.CredWriteW.argtypes = [ctypes.POINTER(_CREDENTIALW), wintypes.DWORD]
    api.CredWriteW.restype = wintypes.BOOL
    if not api.CredWriteW(ctypes.byref(credential), 0):
        code = ctypes.get_last_error()
        raise OSError(code, "Windows Credential Manager could not store ARTEX credentials")


def load_credentials(
    base_url: str = DEFAULT_ARTEX_URL,
    *,
    profile: str = "operator",
) -> tuple[str, str] | None:
    """Read the current Windows user's selected ARTEX credential profile."""
    api = _advapi32()
    api.CredReadW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.POINTER(_CREDENTIALW)),
    ]
    api.CredReadW.restype = wintypes.BOOL
    api.CredFree.argtypes = [ctypes.c_void_p]
    api.CredFree.restype = None

    pointer = ctypes.POINTER(_CREDENTIALW)()
    if not api.CredReadW(credential_target(base_url, profile=profile), _CRED_TYPE_GENERIC, 0, ctypes.byref(pointer)):
        code = ctypes.get_last_error()
        if code == 1168:  # ERROR_NOT_FOUND
            return None
        raise OSError(code, "Windows Credential Manager could not read ARTEX credentials")
    try:
        record = pointer.contents
        if not record.UserName or not record.CredentialBlob or record.CredentialBlobSize == 0:
            raise RuntimeError("stored ARTEX credential record is incomplete")
        raw = ctypes.string_at(record.CredentialBlob, record.CredentialBlobSize)
        try:
            password = raw.decode("utf-16-le")
        except UnicodeDecodeError as exc:
            raise RuntimeError("stored ARTEX credential record is malformed") from exc
        return record.UserName, password
    finally:
        api.CredFree(pointer)


def delete_credentials(base_url: str = DEFAULT_ARTEX_URL, *, profile: str = "operator") -> bool:
    """Delete one ARTEX credential profile; return False when it is absent."""
    api = _advapi32()
    api.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
    api.CredDeleteW.restype = wintypes.BOOL
    if api.CredDeleteW(credential_target(base_url, profile=profile), _CRED_TYPE_GENERIC, 0):
        return True
    code = ctypes.get_last_error()
    if code == 1168:  # ERROR_NOT_FOUND
        return False
    raise OSError(code, "Windows Credential Manager could not delete ARTEX credentials")


def configure_service_credentials(
    token: str,
    base_url: str = DEFAULT_ARTEX_URL,
) -> dict[str, object]:
    """Verify and store a pre-provisioned mythic-service token with rollback.

    This does not create a service principal in ARTEX. It only installs a token
    after the live API confirms the expected identity and task-read permission.
    """
    if not isinstance(token, str) or not re.fullmatch(r"artex_srv_[A-Za-z0-9_-]{43}", token):
        raise ValueError("ARTEX service token format is invalid")
    normalized_url = validate_loopback_base_url(base_url)
    candidate = ArtexClient(normalized_url, token=token, credential_profile="service")
    identity = candidate.verify_service_identity()

    previous = load_credentials(normalized_url, profile="service")
    try:
        save_credentials(
            str(identity["service_principal_name"]), token, normalized_url, profile="service"
        )
        stored = load_credentials(normalized_url, profile="service")
        if stored != (str(identity["service_principal_name"]), token):
            raise RuntimeError("Windows Credential Manager service-profile read-back did not match")
        persisted = ArtexClient(normalized_url, credential_profile="service")
        persisted_identity = persisted.verify_service_identity()
        if any(
            persisted_identity.get(key) != identity.get(key)
            for key in (
                "service_principal_id", "service_principal_name", "service_scopes",
                "task_read_verified", "findings_read_verified",
            )
        ):
            raise ArtexError("persisted MYTHIC service identity differs from the verified candidate")
    except Exception:
        try:
            if previous is None:
                delete_credentials(normalized_url, profile="service")
            else:
                save_credentials(previous[0], previous[1], normalized_url, profile="service")
        except Exception as rollback_error:
            raise RuntimeError(
                "service credential verification failed and the previous Credential Manager entry could not be restored"
            ) from rollback_error
        raise
    return identity
