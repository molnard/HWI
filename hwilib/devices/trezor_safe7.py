"""USB-only Trezor Safe 7 support using the official ``trezorlib`` stack."""

from __future__ import annotations

import logging
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from trezorlib.client import AppManifest, TrezorClient as OfficialClient
from trezorlib.client import get_client as get_official_client
from trezorlib.exceptions import (
    Cancelled,
    DeviceLockedError,
    NotPairedError,
    TrezorException,
)
from trezorlib.models import T3W1
from trezorlib.thp.credentials import Credential
from trezorlib.thp.pairing import default_pairing_flow
from trezorlib.transport import Transport
from trezorlib.transport.bridge import BridgeTransport
from trezorlib.transport.webusb import WebUsbTransport

from ..common import Chain
from ..errors import (
    ActionCanceledError,
    DeviceConnectionError,
    DeviceNotPairedError,
    DeviceNotReadyError,
    HWWError,
    UnavailableActionError,
)
from ..hwwclient import HardwareWalletClient
from .trezor_safe7_storage import (
    CredentialStore,
    MemoryCredentialStore,
    get_credential_store,
)


APP_NAME = "HWI"
MODEL_NAME = "trezor_safe7"
INTERNAL_MODEL = "T3W1"
SUPPORTED_PATH_PREFIXES = ("webusb:", "bridge:")
EPHEMERAL_WARNING = (
    "No secure persistent credential store is available. This Trezor pairing "
    "will last only for the current command."
)
LOCKED_MESSAGE = "Trezor Safe 7 is locked. Unlock it on the device and try again."


def _warning_callback(message: str) -> None:
    logging.warning(message)


def _usb_transports() -> Iterable[Transport]:
    """Enumerate WebUSB and Bridge only; BLE is intentionally excluded."""
    seen: Set[str] = set()
    for transport_type in (WebUsbTransport, BridgeTransport):
        if not transport_type.ENABLED:
            continue
        try:
            transports = transport_type.enumerate((T3W1,))
        except Exception as error:
            logging.debug(
                "Safe 7 %s enumeration failed: %s",
                transport_type.__name__,
                error,
            )
            continue
        for transport in transports:
            path = transport.get_path()
            if path not in seen:
                seen.add(path)
                yield transport


def _transport_for_path(path: Optional[str]) -> Transport:
    if path is not None:
        if not path.startswith(SUPPORTED_PATH_PREFIXES):
            raise DeviceConnectionError(
                "Trezor Safe 7 support is currently limited to USB "
                "(WebUSB or Trezor Bridge)"
            )
        try:
            if path.startswith("webusb:"):
                return WebUsbTransport.find_by_path(path, prefix_search=False)
            return BridgeTransport.find_by_path(path, prefix_search=False)
        except Exception as error:
            raise DeviceConnectionError(
                f"Could not find Trezor Safe 7 at path: {path}"
            ) from error

    for transport in _usb_transports():
        try:
            client = _make_client(transport, MemoryCredentialStore())
            if _is_safe7(client):
                return transport
        except Exception:
            continue
        finally:
            _close_transport(transport)
    raise DeviceConnectionError("No USB-connected Trezor Safe 7 found")


def _make_client(
    transport: Transport, store: CredentialStore
) -> OfficialClient[Any]:
    app = AppManifest(app_name=APP_NAME, credentials=store.list)
    return get_official_client(app, transport)


def _close_official_client(client: OfficialClient[Any]) -> None:
    _close_transport(client.transport)


def _close_transport(transport: Transport) -> None:
    try:
        transport.close()
    except Exception as error:
        logging.debug("Failed to close Safe 7 transport: %s", error)


def _is_safe7(client: OfficialClient[Any]) -> bool:
    return client.model.internal_name == INTERNAL_MODEL


def _load_store(
    warning_callback: Optional[Callable[[str], None]],
) -> Tuple[CredentialStore, List[Credential]]:
    store = get_credential_store(warning_callback)
    try:
        return store, list(store.list())
    except Exception as error:
        logging.warning("Could not read the THP credential store: %s", error)
        fallback = get_credential_store(
            warning_callback,
            discover_keyring=False,
        )
        if fallback.backend_name == store.backend_name:
            fallback = MemoryCredentialStore()
        try:
            return fallback, list(fallback.list())
        except Exception:
            memory = MemoryCredentialStore()
            return memory, []


def _open_safe7(
    path: Optional[str],
    warning_callback: Optional[Callable[[str], None]] = None,
) -> Tuple[OfficialClient[Any], CredentialStore]:
    transport = _transport_for_path(path)
    store, credentials = _load_store(warning_callback)
    app = AppManifest(app_name=APP_NAME, credentials=credentials)
    try:
        client = get_official_client(app, transport)
    except DeviceLockedError as error:
        _close_transport(transport)
        raise DeviceNotReadyError(LOCKED_MESSAGE) from error
    except Exception as error:
        _close_transport(transport)
        raise DeviceConnectionError(
            f"Could not open Trezor Safe 7: {error}"
        ) from error
    except BaseException:
        _close_transport(transport)
        raise

    if not _is_safe7(client):
        _close_official_client(client)
        raise UnavailableActionError(
            "The official THP stack is only used for Trezor Safe 7"
        )
    return client, store


def _discard_rejected_credential(
    client: OfficialClient[Any],
    store: CredentialStore,
) -> None:
    channel = getattr(client, "channel", None)
    public_keys = getattr(channel, "trezor_public_keys", None)
    if public_keys is None:
        return
    try:
        store.delete(public_keys)
    except Exception as error:
        logging.warning("Could not delete a rejected THP credential: %s", error)


def _save_credential(
    store: CredentialStore,
    credential: Credential,
    warning_callback: Optional[Callable[[str], None]],
) -> CredentialStore:
    try:
        store.save(credential)
        if not store.persistent and warning_callback is not None:
            warning_callback(EPHEMERAL_WARNING)
        return store
    except Exception as error:
        logging.warning(
            "Could not save the THP credential using %s: %s",
            store.backend_name,
            error,
        )

    fallback = get_credential_store(
        warning_callback,
        discover_keyring=False,
    )
    if fallback.backend_name == store.backend_name:
        fallback = MemoryCredentialStore()
    try:
        fallback.save(credential)
    except Exception as error:
        logging.warning("Could not save the fallback THP credential: %s", error)
        fallback = MemoryCredentialStore()
        fallback.save(credential)
    if not fallback.persistent and warning_callback is not None:
        warning_callback(EPHEMERAL_WARNING)
    return fallback


def _pair_if_needed(
    client: OfficialClient[Any],
    store: CredentialStore,
    code_entry_callback: Optional[Callable[[], str]],
    warning_callback: Optional[Callable[[str], None]],
) -> CredentialStore:
    # THP construction returns a disconnected client when the device is locked.
    # Its UNPAIRED state says nothing about whether a saved credential is valid.
    if not client.is_connected() and code_entry_callback is None:
        raise DeviceNotReadyError(LOCKED_MESSAGE)
    if client.pairing.is_paired():
        client.pairing.finish()
        return store

    _discard_rejected_credential(client, store)
    if code_entry_callback is None:
        raise DeviceNotPairedError(
            "Trezor Safe 7 is not paired with HWI. Retry with -i or run "
            "the pair command."
        )

    try:
        credential = default_pairing_flow(
            client.pairing,
            code_entry_callback=code_entry_callback,
            request_credential=True,
        )
    except (Cancelled, EOFError, KeyboardInterrupt) as error:
        raise ActionCanceledError("Trezor Safe 7 pairing canceled") from error
    except TrezorException as error:
        raise DeviceConnectionError(f"Trezor Safe 7 pairing failed: {error}") from error

    if credential is not None:
        store = _save_credential(store, credential, warning_callback)
    client.pairing.finish()
    return store


def _feature_data(client: OfficialClient[Any]) -> Dict[str, Any]:
    try:
        features = client.features
    except DeviceLockedError as error:
        raise DeviceNotReadyError(LOCKED_MESSAGE) from error
    except NotPairedError as error:
        raise DeviceNotPairedError("Trezor Safe 7 is not paired with HWI") from error

    result: Dict[str, Any] = {
        "type": "trezor",
        "model": MODEL_NAME,
        "internal_model": features.internal_model,
        "firmware_version": ".".join(str(part) for part in (
            features.major_version,
            features.minor_version,
            features.patch_version,
        )),
    }
    if features.build_version is not None:
        result["firmware_build"] = features.build_version
    return result


def enumerate() -> Tuple[List[Dict[str, Any]], Set[str]]:
    """Silently enumerate Safe 7 devices and return their claimed USB paths."""
    results: List[Dict[str, Any]] = []
    safe7_paths: Set[str] = set()
    transports = list(_usb_transports())
    if not transports:
        return results, safe7_paths

    credentials: List[Credential] = []
    store_error: Optional[DeviceNotReadyError] = None
    try:
        store = get_credential_store()
        credentials = list(store.list(allow_prompt=False))
    except Exception:
        logging.debug("Could not silently read THP credentials", exc_info=True)
        store_error = DeviceNotReadyError(
            "Pairing status is unavailable because the credential store could not "
            "be read silently. Run getversion to access it."
        )

    for transport in transports:
        path = transport.get_path()
        client: Optional[OfficialClient[Any]] = None
        data: Optional[Dict[str, Any]] = None
        try:
            app = AppManifest(app_name=APP_NAME, credentials=credentials)
            client = get_official_client(app, transport)
            if not _is_safe7(client):
                continue

            safe7_paths.add(path)
            data = {
                "type": "trezor",
                "model": MODEL_NAME,
                "path": path,
                "internal_model": INTERNAL_MODEL,
            }
            if not client.is_connected():
                raise DeviceNotReadyError(LOCKED_MESSAGE)
            if store_error is not None:
                raise store_error

            paired = client.pairing.is_paired()
            data["needs_pairing"] = not paired
            if paired:
                client.pairing.finish()
                data.update(_feature_data(client))
                data["path"] = path
        except Exception as error:
            logging.debug("Could not inspect Trezor transport %s: %s", path, error)
            if data is not None:
                hwi_error = error if isinstance(error, HWWError) else DeviceConnectionError(str(error))
                data["error"] = str(hwi_error)
                data["code"] = hwi_error.get_code()
        finally:
            _close_transport(transport)
        if data is not None:
            results.append(data)
    return results, safe7_paths


def is_safe7_path(path: str) -> bool:
    if not path.startswith(SUPPORTED_PATH_PREFIXES):
        return False
    transport: Optional[Transport] = None
    try:
        transport = _transport_for_path(path)
        client = _make_client(transport, MemoryCredentialStore())
        return _is_safe7(client)
    except Exception:
        return False
    finally:
        if transport is not None:
            _close_transport(transport)


def get_device_version(
    path: Optional[str] = None,
    code_entry_callback: Optional[Callable[[], str]] = None,
    warning_callback: Optional[Callable[[str], None]] = _warning_callback,
) -> Dict[str, Any]:
    client, store = _open_safe7(path, warning_callback)
    try:
        _pair_if_needed(
            client, store, code_entry_callback, warning_callback
        )
        result = _feature_data(client)
        result["needs_pairing"] = False
        return result
    finally:
        _close_official_client(client)


def pair_device(
    path: Optional[str],
    code_entry_callback: Callable[[], str],
    warning_callback: Optional[Callable[[str], None]] = _warning_callback,
) -> Dict[str, Any]:
    client, store = _open_safe7(path, warning_callback)
    try:
        store = _pair_if_needed(
            client, store, code_entry_callback, warning_callback
        )
        result = _feature_data(client)
        result.update({
            "paired": True,
            "credential_persistence": store.backend_name,
        })
        return result
    finally:
        _close_official_client(client)


def forget_pairing(path: Optional[str]) -> Dict[str, Any]:
    client, store = _open_safe7(path)
    try:
        if not client.is_connected():
            raise DeviceNotReadyError(LOCKED_MESSAGE)
        channel = getattr(client, "channel", None)
        public_keys = getattr(channel, "trezor_public_keys", None)
        if public_keys is None:
            raise DeviceConnectionError(
                "Could not identify the Safe 7 pairing credential"
            )
        deleted = store.delete(public_keys)
        return {
            "type": "trezor",
            "model": MODEL_NAME,
            "forgotten": deleted > 0,
        }
    finally:
        _close_official_client(client)


class TrezorSafe7Client(HardwareWalletClient):
    """Milestone-1 HWI client used to route Safe 7 away from the legacy stack."""

    def __init__(
        self,
        path: str,
        password: Optional[str] = None,
        expert: bool = False,
        chain: Chain = Chain.MAIN,
    ) -> None:
        super().__init__(path, password, expert, chain)
        self.client, self.credential_store = _open_safe7(path)
        try:
            _pair_if_needed(self.client, self.credential_store, None, None)
        except Exception:
            self.close()
            raise
        self.type = "Trezor Safe 7"

    def get_pubkey_at_path(self, bip32_path: str) -> Any:
        raise UnavailableActionError(
            "Wallet operations for Trezor Safe 7 are planned for Milestone 2"
        )

    def close(self) -> None:
        _close_official_client(self.client)
