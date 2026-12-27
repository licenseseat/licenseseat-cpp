"""Protocol tests. Run with python3 -m unittest from this directory."""

import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from verify_license import verify_machine_file


class OfflineBridgeTests(unittest.TestCase):
    def setUp(self):
        self.payload = {
            "certificate": "fixture",
            "license_key": "test-license",
            "product_slug": "test-product",
            "fingerprint": "stable-device",
            "signing_public_key": "trusted-pin",
            "max_offline_days": 7,
        }

    @patch("verify_license.subprocess.run")
    def test_passes_data_only_on_stdin(self, run):
        run.return_value.returncode = 0
        self.assertTrue(verify_machine_file(**self.payload))
        args, kwargs = run.call_args
        self.assertEqual(len(args[0]), 1)
        self.assertEqual(Path(args[0][0]).parent, Path(__file__).resolve().parent)
        self.assertEqual(json.loads(kwargs["input"]), self.payload)
        self.assertEqual(kwargs["stdout"], subprocess.DEVNULL)
        self.assertEqual(kwargs["stderr"], subprocess.DEVNULL)

    @patch("verify_license.subprocess.run")
    def test_nonzero_exit_timeout_and_missing_helper_deny(self, run):
        run.return_value.returncode = 1
        self.assertFalse(verify_machine_file(**self.payload))
        for error in (FileNotFoundError(), subprocess.TimeoutExpired("verifier", 10)):
            run.side_effect = error
            self.assertFalse(verify_machine_file(**self.payload))

    @patch("verify_license.subprocess.run")
    def test_bad_input_never_starts_a_process(self, run):
        for key, value in (
            ("max_offline_days", True), ("max_offline_days", 0), ("max_offline_days", 36501),
            ("certificate", "a" * 262145), ("license_key", ""), ("signing_public_key", None),
        ):
            self.assertFalse(verify_machine_file(**{**self.payload, key: value}))
        run.assert_not_called()
