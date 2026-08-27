#!/usr/bin/env python3

import sys
import unittest
from types import ModuleType
from unittest.mock import MagicMock, patch

from hwilib._cli import process_commands
from hwilib.errors import UNAVAILABLE_ACTION
from hwilib.devices.trezor import get_device_version


class TestDeviceVersion(unittest.TestCase):
    def test_trezor_safe_7_version(self) -> None:
        features = MagicMock(
            model="Safe 7",
            internal_model="T3W1",
            major_version=2,
            minor_version=12,
            patch_version=4,
            build_version=0,
        )
        client = MagicMock()
        client.features = features
        get_default_client = MagicMock(return_value=client)
        fake_package = ModuleType("trezorlib")
        fake_client_module = ModuleType("trezorlib.client")
        fake_client_module.get_default_client = get_default_client  # type: ignore[attr-defined]
        code_entry_callback = MagicMock(return_value="123456")

        with patch.dict(sys.modules, {
            "trezorlib": fake_package,
            "trezorlib.client": fake_client_module,
        }):
            result = get_device_version(
                "webusb:001:1:4",
                code_entry_callback=code_entry_callback,
            )

        self.assertEqual(result, {
            "type": "trezor",
            "model": "Safe 7",
            "internal_model": "T3W1",
            "firmware_version": "2.12.4",
            "firmware_build": 0,
        })
        get_default_client.assert_called_once_with(
            "HWI",
            "webusb:001:1:4",
            code_entry_callback=code_entry_callback,
        )

    def test_getversion_requires_interactive_mode(self) -> None:
        result = process_commands(["-t", "trezor", "getversion"])

        self.assertEqual(result["code"], UNAVAILABLE_ACTION)
        self.assertEqual(result["error"], "getversion requires interactive mode")

    @patch("hwilib._cli.get_device_version")
    def test_getversion_cli(self, get_version: MagicMock) -> None:
        expected = {
            "type": "trezor",
            "model": "Safe 7",
            "internal_model": "T3W1",
            "firmware_version": "2.12.4",
            "firmware_build": 0,
        }
        get_version.return_value = expected

        result = process_commands([
            "-t", "trezor",
            "-d", "webusb:001:1:4",
            "-i",
            "getversion",
        ])

        self.assertEqual(result, expected)
        get_version.assert_called_once()
        self.assertEqual(get_version.call_args.kwargs["device_path"], "webusb:001:1:4")


if __name__ == '__main__':
    unittest.main()
