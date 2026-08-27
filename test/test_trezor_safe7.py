#!/usr/bin/env python3

import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from trezorlib.thp.credentials import StaticCredential, TrezorPublicKeys

from hwilib.devices import trezor_safe7
from hwilib import commands
from hwilib.devices.trezor_safe7_storage import (
    FILE_WARNING,
    FileCredentialStore,
    MemoryCredentialStore,
    NativeKeyringCredentialStore,
    get_credential_store,
)
from hwilib.errors import DEVICE_NOT_PAIRED, DeviceNotPairedError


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


class FakePairing:
    def __init__(self, paired: bool) -> None:
        self.paired = paired
        self.finish = MagicMock()

    def is_paired(self) -> bool:
        return self.paired


def make_client(paired: bool = True) -> MagicMock:
    client = MagicMock()
    client.model.internal_name = "T3W1"
    client.pairing = FakePairing(paired)
    client.features.internal_model = "T3W1"
    client.features.major_version = 2
    client.features.minor_version = 12
    client.features.patch_version = 4
    client.features.build_version = 0
    client.transport.close = MagicMock()
    return client


class TestSafe7Adapter(unittest.TestCase):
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
        with patch.object(
            trezor_safe7, "_usb_transports", return_value=[transport]
        ), patch.object(
            trezor_safe7, "_load_store", return_value=(store, [])
        ), patch.object(
            trezor_safe7, "get_official_client", return_value=client
        ), patch.object(
            trezor_safe7, "default_pairing_flow"
        ) as pairing_flow:
            devices, claimed_paths = trezor_safe7.enumerate()
        pairing_flow.assert_not_called()
        self.assertEqual(claimed_paths, {"webusb:001:1:4"})
        self.assertTrue(devices[0]["needs_pairing"])
        self.assertNotIn("firmware_version", devices[0])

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
