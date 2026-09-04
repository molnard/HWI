"""Persistence for Trezor Host Protocol pairing credentials.

THP credentials authenticate this HWI installation to a Trezor. They are not
wallet seed material, but they are secrets and must not be stored in an
ordinary configuration file unless the host can enforce private POSIX file
permissions.
"""

from __future__ import annotations

import base64
import json
import logging
import os
import stat
import sys
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Collection, Dict, Iterator, List, Optional, Protocol

from platformdirs import user_config_dir
from trezorlib.thp.credentials import (
    Credential,
    StaticCredential,
    TrezorPublicKeys,
    matches,
)


APP_NAME = "HWI"
KEYRING_SERVICE = "org.bitcoin.hwi.trezor.thp"
KEYRING_USERNAME = "credentials-v1"
FILE_NAME = "trezor-thp-credentials.json"
FILE_WARNING = (
    "HWI could not access a native secret store. Trezor pairing credentials "
    "will be stored in a local file protected by 0700/0600 permissions."
)


class CredentialStore(Protocol):
    """Storage interface used by the Safe 7 adapter."""

    backend_name: str
    persistent: bool

    def list(self, *, allow_prompt: bool = True) -> Collection[Credential]:
        pass

    def save(self, credential: Credential) -> None:
        pass

    def delete(self, trezor_public_keys: TrezorPublicKeys) -> int:
        pass

    def clear(self) -> int:
        pass


def _b64encode(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _b64decode(value: object) -> bytes:
    if not isinstance(value, str):
        raise ValueError("Invalid THP credential encoding")
    return base64.b64decode(value, validate=True)


def _serialize_credentials(credentials: Collection[Credential]) -> List[Dict[str, str]]:
    return [
        {
            "trezor_pubkey": _b64encode(credential.trezor_pubkey),
            "host_privkey": _b64encode(credential.host_privkey),
            "credential": _b64encode(credential.credential),
        }
        for credential in credentials
    ]


def _deserialize_credentials(value: object) -> List[StaticCredential]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError("Invalid THP credential list")

    result = []
    for item in value:
        if not isinstance(item, dict):
            raise ValueError("Invalid THP credential record")
        credential = StaticCredential(
            trezor_pubkey=_b64decode(item.get("trezor_pubkey")),
            host_privkey=_b64decode(item.get("host_privkey")),
            credential=_b64decode(item.get("credential")),
        )
        if len(credential.trezor_pubkey) != 32 or len(credential.host_privkey) != 32:
            raise ValueError("Invalid THP credential key length")
        if not credential.credential:
            raise ValueError("Empty THP pairing credential")
        result.append(credential)
    return result


def _without_matching(
    credentials: Collection[Credential],
    trezor_public_keys: TrezorPublicKeys,
) -> tuple[List[Credential], int]:
    kept = []
    deleted = 0
    for credential in credentials:
        if matches(credential, trezor_public_keys):
            deleted += 1
        else:
            kept.append(credential)
    return kept, deleted


class MemoryCredentialStore:
    backend_name = "ephemeral"
    persistent = False

    def __init__(self) -> None:
        self._credentials: List[Credential] = []

    def list(self, *, allow_prompt: bool = True) -> Collection[Credential]:
        return list(reversed(self._credentials))

    def save(self, credential: Credential) -> None:
        self._credentials = [
            item for item in self._credentials
            if item.trezor_pubkey != credential.trezor_pubkey
        ]
        self._credentials.append(credential)

    def delete(self, trezor_public_keys: TrezorPublicKeys) -> int:
        self._credentials, deleted = _without_matching(
            self._credentials, trezor_public_keys
        )
        return deleted

    def clear(self) -> int:
        count = len(self._credentials)
        self._credentials.clear()
        return count


class NativeKeyringCredentialStore:
    """Keep the complete credential index inside the native secret store."""

    backend_name = "keyring"
    persistent = True

    def __init__(self, backend: Any) -> None:
        self._backend = backend
        self._lock = threading.RLock()

    def _load(self) -> List[StaticCredential]:
        payload = self._backend.get_password(KEYRING_SERVICE, KEYRING_USERNAME)
        if payload is None:
            return []
        data = json.loads(payload)
        if not isinstance(data, dict) or data.get("version") != 1:
            raise ValueError("Unsupported THP credential store format")
        return _deserialize_credentials(data.get("credentials"))

    def _save(self, credentials: Collection[Credential]) -> None:
        payload = json.dumps({
            "version": 1,
            "credentials": _serialize_credentials(credentials),
        })
        self._backend.set_password(KEYRING_SERVICE, KEYRING_USERNAME, payload)

    def list(self, *, allow_prompt: bool = True) -> Collection[Credential]:
        # CredRead does not display UI. Other keyring backends may unlock a
        # collection or ask for access even on reads, with no portable opt-out.
        if not allow_prompt and type(self._backend).__module__ != "keyring.backends.Windows":
            raise OSError("The native keyring cannot be read without possibly prompting")
        with self._lock:
            return list(reversed(self._load()))

    def save(self, credential: Credential) -> None:
        with self._lock:
            credentials: List[Credential] = [
                item for item in self._load()
                if item.trezor_pubkey != credential.trezor_pubkey
            ]
            credentials.append(credential)
            self._save(credentials)

    def delete(self, trezor_public_keys: TrezorPublicKeys) -> int:
        with self._lock:
            credentials, deleted = _without_matching(
                self._load(), trezor_public_keys
            )
            if deleted:
                self._save(credentials)
            return deleted

    def clear(self) -> int:
        with self._lock:
            credentials = self._load()
            if credentials:
                try:
                    self._backend.delete_password(
                        KEYRING_SERVICE, KEYRING_USERNAME
                    )
                except Exception:
                    self._save([])
            return len(credentials)


class FileCredentialStore:
    """POSIX-only credential file with strict ownership and permissions."""

    backend_name = "file"
    persistent = True

    def __init__(
        self,
        path: Path,
        warning_callback: Optional[Callable[[str], None]] = None,
    ) -> None:
        if not self.is_supported():
            raise OSError("Secure file credential storage is not supported")
        self.path = path
        self.lock_path = path.with_suffix(path.suffix + ".lock")
        self.warning_callback = warning_callback

    @staticmethod
    def is_supported() -> bool:
        if os.name != "posix" or not hasattr(os, "geteuid"):
            return False
        try:
            import fcntl  # noqa: F401
        except ImportError:
            return False
        return True

    def _ensure_directory(self) -> None:
        directory = self.path.parent
        if directory.exists():
            if directory.is_symlink() or not directory.is_dir():
                raise OSError("THP credential directory is not a real directory")
            info = directory.stat()
            get_euid = getattr(os, "geteuid", None)
            if get_euid is None:
                raise OSError("POSIX ownership checks are unavailable")
            if info.st_uid != get_euid():
                raise OSError("THP credential directory is owned by another user")
            os.chmod(directory, 0o700)
        else:
            directory.mkdir(mode=0o700, parents=True)

        info = directory.stat()
        if stat.S_IMODE(info.st_mode) != 0o700:
            raise OSError("Could not enforce mode 0700 on THP credential directory")

    def _validate_file(self, path: Path, expected_mode: int) -> None:
        if path.is_symlink():
            raise OSError("Refusing to use a symlink for THP credentials")
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            raise OSError("THP credential path is not a regular file")
        get_euid = getattr(os, "geteuid", None)
        if get_euid is None:
            raise OSError("POSIX ownership checks are unavailable")
        if info.st_uid != get_euid():
            raise OSError("THP credential file is owned by another user")
        os.chmod(path, expected_mode)
        if stat.S_IMODE(path.stat().st_mode) != expected_mode:
            raise OSError(
                f"Could not enforce mode {expected_mode:04o} on THP credential file"
            )

    @contextmanager
    def _locked(self) -> Iterator[None]:
        import fcntl

        self._ensure_directory()
        flags = os.O_CREAT | os.O_RDWR
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(self.lock_path, flags, 0o600)
        flock = getattr(fcntl, "flock")
        lock_held = False
        try:
            self._validate_file(self.lock_path, 0o600)
            flock(descriptor, getattr(fcntl, "LOCK_EX"))
            lock_held = True
            yield
        finally:
            try:
                if lock_held:
                    flock(descriptor, getattr(fcntl, "LOCK_UN"))
            finally:
                os.close(descriptor)

    def _load_unlocked(self) -> Dict[str, object]:
        if not self.path.exists():
            return {"version": 1, "warning_acknowledged": False, "credentials": []}
        self._validate_file(self.path, 0o600)
        flags = os.O_RDONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(self.path, flags)
        with os.fdopen(descriptor, "r", encoding="utf8") as credential_file:
            data = json.load(credential_file)
        if not isinstance(data, dict) or data.get("version") != 1:
            raise ValueError("Unsupported THP credential store format")
        return data

    def _save_unlocked(self, data: Dict[str, object]) -> None:
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=self.path.name + ".", dir=self.path.parent
        )
        temporary_path = Path(temporary_name)
        try:
            with os.fdopen(descriptor, "w", encoding="utf8") as credential_file:
                self._validate_file(temporary_path, 0o600)
                json.dump(data, credential_file, indent=2)
                credential_file.write("\n")
                credential_file.flush()
                os.fsync(credential_file.fileno())
            os.replace(temporary_path, self.path)
            self._validate_file(self.path, 0o600)
        except Exception:
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass
            raise

    def list(self, *, allow_prompt: bool = True) -> Collection[Credential]:
        if not self.path.exists():
            return []
        with self._locked():
            credentials = _deserialize_credentials(
                self._load_unlocked().get("credentials")
            )
            return list(reversed(credentials))

    def save(self, credential: Credential) -> None:
        with self._locked():
            data = self._load_unlocked()
            credentials: List[Credential] = [
                item for item in _deserialize_credentials(data.get("credentials"))
                if item.trezor_pubkey != credential.trezor_pubkey
            ]
            credentials.append(credential)
            data["credentials"] = _serialize_credentials(credentials)
            if not data.get("warning_acknowledged"):
                if self.warning_callback is not None:
                    self.warning_callback(FILE_WARNING)
                else:
                    logging.warning(FILE_WARNING)
                data["warning_acknowledged"] = True
            self._save_unlocked(data)

    def delete(self, trezor_public_keys: TrezorPublicKeys) -> int:
        if not self.path.exists():
            return 0
        with self._locked():
            data = self._load_unlocked()
            credentials, deleted = _without_matching(
                _deserialize_credentials(data.get("credentials")),
                trezor_public_keys,
            )
            if deleted:
                data["credentials"] = _serialize_credentials(credentials)
                self._save_unlocked(data)
            return deleted

    def clear(self) -> int:
        if not self.path.exists():
            return 0
        with self._locked():
            data = self._load_unlocked()
            credentials = _deserialize_credentials(data.get("credentials"))
            data["credentials"] = []
            self._save_unlocked(data)
            return len(credentials)


_SECURE_KEYRING_MODULES = (
    "keyring.backends.Windows",
    "keyring.backends.macOS",
    "keyring.backends.SecretService",
    "keyring.backends.libsecret",
    "keyring.backends.kwallet",
)


def _native_keyring_backend() -> Optional[Any]:
    """Return a recognized OS-backed keyring, rejecting plaintext backends."""
    try:
        from keyring.backend import get_all_keyring
        backends = get_all_keyring()
    except Exception:
        logging.debug("Could not discover native keyrings", exc_info=True)
        return None

    candidates = []
    for backend in backends:
        module_name = type(backend).__module__
        if module_name not in _SECURE_KEYRING_MODULES:
            continue
        try:
            priority = float(backend.priority)
        except Exception:
            continue
        if priority > 0:
            candidates.append((priority, backend))
    if not candidates:
        return None
    return max(candidates, key=lambda item: item[0])[1]


def _is_headless_unix() -> bool:
    return (
        os.name == "posix"
        and sys.platform != "darwin"
        and not os.environ.get("DISPLAY")
        and not os.environ.get("WAYLAND_DISPLAY")
    )


def get_credential_store(
    warning_callback: Optional[Callable[[str], None]] = None,
    *,
    config_dir: Optional[Path] = None,
    keyring_backend: Optional[Any] = None,
    discover_keyring: bool = True,
    headless_unix: Optional[bool] = None,
) -> CredentialStore:
    """Select the strongest credential backend available on this host."""
    backend = keyring_backend
    if backend is None and discover_keyring:
        backend = _native_keyring_backend()
    if backend is not None:
        return NativeKeyringCredentialStore(backend)

    if headless_unix is None:
        headless_unix = _is_headless_unix()
    if headless_unix and FileCredentialStore.is_supported():
        directory = config_dir or Path(user_config_dir("hwi"))
        return FileCredentialStore(directory / FILE_NAME, warning_callback)

    return MemoryCredentialStore()
