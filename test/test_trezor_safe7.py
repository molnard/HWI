#!/usr/bin/env python3

import os
import json
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, PropertyMock, patch

from trezorlib.thp.credentials import StaticCredential, TrezorPublicKeys

from hwilib.devices import trezor_safe7
from hwilib import commands
from hwilib.devices.trezor_safe7_storage import (
    FILE_WARNING,
    KEYRING_SERVICE,
    KEYRING_USERNAME,
    FileCredentialStore,
    MemoryCredentialStore,
    NativeKeyringCredentialStore,
    get_credential_store,
)
from hwilib.errors import (
    DEVICE_CONN_ERROR,
    DEVICE_NOT_PAIRED,
    DEVICE_NOT_READY,
    ActionCanceledError,
    DeviceConnectionError,
    DeviceNotPairedError,
    DeviceNotReadyError,
)


def make_credential(marker: int = 1) -> StaticCredential:
    return StaticCredential(
        trezor_pubkey=bytes([marker]) * 32,
        host_privkey=bytes([marker + 1]) * 32,
        credential=bytes([marker + 2]) * 32,
    )


class FakeKeyring:
    def __init__(self) -> None:
        self.values = {}

    def get_password(self, service: str, username: str):
        return self.values.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        self.values[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        del self.values[(service, username)]


class TestSafe7CredentialStorage(unittest.TestCase):
    def test_discovery_failure_falls_back_to_memory(self) -> None:
        with patch("keyring.backend.get_all_keyring", side_effect=RuntimeError):
            store = get_credential_store(headless_unix=False)
        self.assertIsInstance(store, MemoryCredentialStore)

    def test_silent_read_rejects_prompting_keyring(self) -> None:
        backend = FakeKeyring()
        store = NativeKeyringCredentialStore(backend)
        with patch.object(backend, "get_password") as read:
            with self.assertRaises(OSError):
                store.list(allow_prompt=False)
        read.assert_not_called()

    def test_silent_windows_keyring_read(self) -> None:
        with patch.object(FakeKeyring, "__module__", "keyring.backends.Windows"):
            store = NativeKeyringCredentialStore(FakeKeyring())
            credential = make_credential()
            store.save(credential)
            self.assertEqual(list(store.list(allow_prompt=False)), [credential])

    def test_invalid_credential_keys_are_rejected_on_load(self) -> None:
        backend = FakeKeyring()
        store = NativeKeyringCredentialStore(backend)
        store.save(make_credential())
        data = json.loads(backend.values[(KEYRING_SERVICE, KEYRING_USERNAME)])
        data["credentials"][0]["host_privkey"] = "AA=="
        backend.values[(KEYRING_SERVICE, KEYRING_USERNAME)] = json.dumps(data)
        with self.assertRaisesRegex(ValueError, "key length"):
            store.list()

    def test_native_keyring_round_trip(self) -> None:
        store = NativeKeyringCredentialStore(FakeKeyring())
        credential = make_credential()
        store.save(credential)
        self.assertEqual(list(store.list()), [credential])
        self.assertEqual(store.clear(), 1)
        self.assertEqual(list(store.list()), [])

    def test_memory_store_is_ephemeral(self) -> None:
        store = MemoryCredentialStore()
        store.save(make_credential())
        self.assertFalse(store.persistent)
        self.assertEqual(store.backend_name, "ephemeral")
        self.assertEqual(len(store.list()), 1)

    def test_selection_prefers_supplied_native_keyring(self) -> None:
        store = get_credential_store(keyring_backend=FakeKeyring())
        self.assertIsInstance(store, NativeKeyringCredentialStore)

    def test_selection_is_ephemeral_without_secure_backend(self) -> None:
        store = get_credential_store(
            discover_keyring=False,
            headless_unix=False,
        )
        self.assertIsInstance(store, MemoryCredentialStore)

    @unittest.skipUnless(os.name == "posix", "POSIX permissions required")
    def test_file_store_permissions_and_one_time_warning(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_dir:
            directory = Path(temporary_dir) / "hwi"
            warnings = []
            store = FileCredentialStore(
                directory / "credentials.json", warnings.append
            )
            store.save(make_credential())
            store.save(make_credential(4))
            self.assertEqual(warnings, [FILE_WARNING])
            self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(store.path.stat().st_mode), 0o600)
            self.assertEqual(len(store.list()), 2)

    @unittest.skipUnless(os.name == "posix", "POSIX permissions required")
    def test_file_warning_without_callback(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_dir:
            store = FileCredentialStore(Path(temporary_dir) / "hwi" / "credentials.json")
            with self.assertLogs(level="WARNING") as captured:
                store.save(make_credential())
                store.save(make_credential(4))
            self.assertEqual(captured.output, ["WARNING:root:" + FILE_WARNING])

    @unittest.skipUnless(os.name == "posix", "POSIX permissions required")
    def test_file_permissions_checked_before_writing_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_dir:
            store = FileCredentialStore(Path(temporary_dir) / "hwi" / "credentials.json")
            store._ensure_directory()
            with patch.object(store, "_validate_file", side_effect=OSError), patch(
                "hwilib.devices.trezor_safe7_storage.json.dump"
            ) as write:
                with self.assertRaises(OSError):
                    store._save_unlocked({"credentials": []})
            write.assert_not_called()
            self.assertFalse(store.path.exists())


class FakePairing:
    def __init__(self, paired: bool) -> None:
        self.paired = paired
        self.finish = MagicMock()

    def is_paired(self) -> bool:
        return self.paired


def make_client(paired: bool = True, connected: bool = True) -> MagicMock:
    client = MagicMock()
    client.model.internal_name = "T3W1"
    client.pairing = FakePairing(paired)
    client.is_connected.return_value = connected
    client.channel.trezor_public_keys = None
    client.features.internal_model = "T3W1"
    client.features.major_version = 2
    client.features.minor_version = 12
    client.features.patch_version = 4
    client.features.build_version = 0
    client.transport.close = MagicMock()
    return client


class TestSafe7Adapter(unittest.TestCase):
    def test_locked_device_is_not_reported_as_unpaired(self) -> None:
        client = make_client(paired=False, connected=False)
        store = MemoryCredentialStore()
        store.save(make_credential())
        with patch.object(trezor_safe7, "_open_safe7", return_value=(client, store)):
            for operation in (trezor_safe7.get_device_version, trezor_safe7.forget_pairing):
                with self.subTest(operation=operation.__name__):
                    with self.assertRaises(DeviceNotReadyError):
                        operation("webusb:1")
        self.assertEqual(len(store.list()), 1)
        client.connect.assert_not_called()

    def test_pairing_input_cancellation_is_an_hwi_error(self) -> None:
        for cancellation in (KeyboardInterrupt, EOFError):
            with self.subTest(cancellation=cancellation):
                client = make_client(paired=False)
                store = MemoryCredentialStore()
                with patch.object(
                    trezor_safe7, "_open_safe7", return_value=(client, store)
                ), patch.object(
                    trezor_safe7, "default_pairing_flow", side_effect=cancellation
                ):
                    with self.assertRaises(ActionCanceledError):
                        trezor_safe7.pair_device("webusb:1", MagicMock())
                client.transport.close.assert_called_once()
                self.assertEqual(list(store.list()), [])

    def test_failed_client_construction_closes_transport(self) -> None:
        transport = MagicMock()
        with patch.object(trezor_safe7, "_transport_for_path", return_value=transport), patch.object(
            trezor_safe7, "_load_store", return_value=(MemoryCredentialStore(), [])
        ), patch.object(trezor_safe7, "get_official_client", side_effect=OSError):
            with self.assertRaises(DeviceConnectionError):
                trezor_safe7.get_device_version("webusb:1")
        transport.close.assert_called_once()

    @patch("hwilib.devices.trezor.trezor_safe7.TrezorSafe7Client")
    @patch("hwilib.devices.trezor.trezor_safe7.is_safe7_path", return_value=True)
    def test_hwi_client_factory_routes_safe7_to_official_stack(
        self,
        is_safe7: MagicMock,
        safe7_constructor: MagicMock,
    ) -> None:
        expected = MagicMock()
        safe7_constructor.return_value = expected
        client = commands.get_client("trezor", "webusb:001:1:4")
        self.assertIs(client, expected)
        safe7_constructor.assert_called_once()

    @patch("hwilib.devices.trezor.TrezorClient")
    @patch("hwilib.devices.trezor.trezor_safe7.is_safe7_path", return_value=False)
    def test_hwi_client_factory_keeps_legacy_stack_for_older_models(
        self,
        is_safe7: MagicMock,
        legacy_constructor: MagicMock,
    ) -> None:
        expected = MagicMock()
        legacy_constructor.return_value = expected
        client = commands.get_client("trezor", "webusb:001:2:1")
        self.assertIs(client, expected)
        legacy_constructor.assert_called_once()

    def test_unpaired_version_requires_callback(self) -> None:
        client = make_client(paired=False)
        store = MemoryCredentialStore()
        with patch.object(
            trezor_safe7, "_open_safe7", return_value=(client, store)
        ):
            with self.assertRaises(DeviceNotPairedError) as raised:
                trezor_safe7.get_device_version("webusb:1")
        self.assertEqual(raised.exception.get_code(), DEVICE_NOT_PAIRED)

    def test_pair_saves_credential_and_returns_version(self) -> None:
        client = make_client(paired=False)
        store = MemoryCredentialStore()
        credential = make_credential()
        callback = MagicMock(return_value="123456")
        with patch.object(
            trezor_safe7, "_open_safe7", return_value=(client, store)
        ), patch.object(
            trezor_safe7, "default_pairing_flow", return_value=credential
        ) as pairing_flow:
            result = trezor_safe7.pair_device(
                "webusb:1", callback, warning_callback=MagicMock()
            )
        self.assertTrue(result["paired"])
        self.assertEqual(result["firmware_version"], "2.12.4")
        self.assertEqual(result["credential_persistence"], "ephemeral")
        self.assertEqual(list(store.list()), [credential])
        pairing_flow.assert_called_once()

    def test_enumeration_does_not_pair(self) -> None:
        transport = MagicMock()
        transport.get_path.return_value = "webusb:001:1:4"
        client = make_client(paired=False)
        store = MemoryCredentialStore()
        store.save(make_credential())
        with patch.object(
            trezor_safe7, "_usb_transports", return_value=[transport]
        ), patch.object(
            trezor_safe7, "get_credential_store", return_value=store
        ), patch.object(
            trezor_safe7, "get_official_client", return_value=client
        ), patch.object(
            trezor_safe7, "default_pairing_flow"
        ) as pairing_flow, patch.object(store, "delete") as delete:
            devices, claimed_paths = trezor_safe7.enumerate()
        pairing_flow.assert_not_called()
        delete.assert_not_called()
        self.assertEqual(claimed_paths, {"webusb:001:1:4"})
        self.assertTrue(devices[0]["needs_pairing"])
        self.assertNotIn("firmware_version", devices[0])
        self.assertEqual(list(store.list()), [make_credential()])

    def test_enumeration_retains_locked_and_failing_devices(self) -> None:
        for failure in ("locked", "features", "finish"):
            with self.subTest(failure=failure):
                transport = MagicMock()
                transport.get_path.return_value = "webusb:1"
                client = make_client(paired=failure != "locked", connected=failure != "locked")
                if failure == "features":
                    type(client).features = PropertyMock(side_effect=OSError("disconnected"))
                elif failure == "finish":
                    client.pairing.finish.side_effect = OSError("disconnected")
                with patch.object(trezor_safe7, "_usb_transports", return_value=[transport]), patch.object(
                    trezor_safe7, "get_credential_store", return_value=MemoryCredentialStore()
                ), patch.object(trezor_safe7, "get_official_client", return_value=client):
                    devices, paths = trezor_safe7.enumerate()
                self.assertEqual(paths, {"webusb:1"})
                self.assertEqual(len(devices), 1)
                self.assertEqual(devices[0]["code"], DEVICE_NOT_READY if failure == "locked" else DEVICE_CONN_ERROR)
                self.assertNotIn("firmware_version", devices[0])
                if failure == "locked":
                    self.assertNotIn("needs_pairing", devices[0])
                client.connect.assert_not_called()
                transport.close.assert_called_once()

    def test_enumeration_does_not_open_keyring_without_devices(self) -> None:
        with patch.object(trezor_safe7, "_usb_transports", return_value=[]), patch.object(
            trezor_safe7, "get_credential_store"
        ) as get_store:
            self.assertEqual(trezor_safe7.enumerate(), ([], set()))
        get_store.assert_not_called()

    def test_enumeration_reports_unknown_pairing_if_keyring_could_prompt(self) -> None:
        transport = MagicMock()
        transport.get_path.return_value = "webusb:1"
        store = NativeKeyringCredentialStore(FakeKeyring())
        client = make_client(paired=False)
        with patch.object(trezor_safe7, "_usb_transports", return_value=[transport]), patch.object(
            trezor_safe7, "get_credential_store", return_value=store
        ), patch.object(trezor_safe7, "get_official_client", return_value=client):
            devices, paths = trezor_safe7.enumerate()
        self.assertEqual(paths, {"webusb:1"})
        self.assertEqual(devices[0]["code"], DEVICE_NOT_READY)
        self.assertNotIn("needs_pairing", devices[0])
        client.pairing.finish.assert_not_called()

    @patch("hwilib.devices.trezor_safe7_storage.matches", return_value=True)
    def test_forget_pairing_deletes_matching_credential(
        self, matches: MagicMock
    ) -> None:
        store = MemoryCredentialStore()
        store.save(make_credential())
        client = make_client(paired=True)
        client.channel.trezor_public_keys = TrezorPublicKeys(
            b"a" * 32, b"b" * 32
        )
        with patch.object(
            trezor_safe7, "_open_safe7", return_value=(client, store)
        ):
            result = trezor_safe7.forget_pairing("webusb:1")
        self.assertTrue(result["forgotten"])
        self.assertEqual(list(store.list()), [])


if __name__ == '__main__':
    unittest.main()
