#!/usr/bin/env python3

import unittest
from unittest.mock import MagicMock, patch

from hwilib._cli import process_commands
from hwilib.errors import DEVICE_NOT_PAIRED, UNAVAILABLE_ACTION


class TestSafe7CLI(unittest.TestCase):
    @patch("hwilib._cli.get_device_version")
    def test_getversion_uses_persisted_pairing_noninteractively(
        self, get_version: MagicMock
    ) -> None:
        expected = {
            "type": "trezor",
            "model": "trezor_safe7",
            "firmware_version": "2.12.4",
        }
        get_version.return_value = expected
        result = process_commands([
            "-t", "trezor", "-d", "webusb:001:1:4", "getversion",
        ])
        self.assertEqual(result, expected)
        self.assertIsNone(get_version.call_args.kwargs["code_entry_callback"])

    @patch("hwilib._cli.get_device_version")
    def test_getversion_supplies_callback_in_interactive_mode(
        self, get_version: MagicMock
    ) -> None:
        get_version.return_value = {"firmware_version": "2.12.4"}
        process_commands([
            "-t", "trezor", "-d", "webusb:001:1:4", "-i", "getversion",
        ])
        self.assertTrue(callable(
            get_version.call_args.kwargs["code_entry_callback"]
        ))

    def test_pair_requires_interactive_mode(self) -> None:
        result = process_commands(["-t", "trezor", "pair"])
        self.assertEqual(result["code"], UNAVAILABLE_ACTION)
        self.assertEqual(result["error"], "pair requires interactive mode")

    @patch("hwilib._cli.pair_device")
    def test_pair_cli(self, pair_device: MagicMock) -> None:
        pair_device.return_value = {
            "paired": True,
            "credential_persistence": "keyring",
        }
        result = process_commands([
            "-t", "trezor", "-d", "webusb:001:1:4", "-i", "pair",
        ])
        self.assertTrue(result["paired"])
        self.assertTrue(callable(pair_device.call_args.args[2]))

    @patch("hwilib._cli.forget_device_pairing")
    def test_forget_pairing_cli(self, forget_pairing: MagicMock) -> None:
        forget_pairing.return_value = {"forgotten": True}
        result = process_commands([
            "-t", "trezor", "-d", "webusb:001:1:4", "forgetpairing",
        ])
        self.assertEqual(result, {"forgotten": True})

    @patch("hwilib._cli.get_device_version")
    def test_not_paired_error_is_preserved(
        self, get_version: MagicMock
    ) -> None:
        from hwilib.errors import DeviceNotPairedError

        get_version.side_effect = DeviceNotPairedError("pair first")
        result = process_commands(["-t", "trezor", "getversion"])
        self.assertEqual(
            result, {"error": "pair first", "code": DEVICE_NOT_PAIRED}
        )


if __name__ == '__main__':
    unittest.main()
