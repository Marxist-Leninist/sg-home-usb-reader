"""Verify shipped reference entry points refuse before network/device access."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(relative, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class UnconfiguredTests(unittest.TestCase):
    def setUp(self):
        self.backend = load("backend/sg_home_usb_backend.py", "refusal_backend")

    def test_backend_main_refuses_before_storage_registry_or_listener(self):
        with patch.object(self.backend, "Store") as store, \
             patch.object(self.backend, "Registry") as registry, \
             patch.object(self.backend, "ThreadingHTTPServer") as server:
            with self.assertRaises(self.backend.BridgeError) as caught:
                self.backend.main()
            self.assertEqual(caught.exception.code, "unconfigured_template")
            store.assert_not_called()
            registry.assert_not_called()
            server.assert_not_called()

    def test_registry_refuses_before_loading_credentials_or_transport(self):
        with patch("builtins.open") as opened, \
             patch.object(self.backend.urllib.request, "build_opener") as opener:
            with self.assertRaises(self.backend.BridgeError) as caught:
                self.backend.Registry()
            self.assertEqual(caught.exception.code, "unconfigured_template")
            opened.assert_not_called()
            opener.assert_not_called()

    def test_flag_alone_does_not_enable_missing_identity_pins(self):
        with patch.object(self.backend, "TEMPLATE_CONFIGURED", True):
            with self.assertRaises(self.backend.BridgeError) as caught:
                self.backend.require_template_configuration()
            self.assertEqual(caught.exception.code, "unconfigured_template")
        for name in ("DEVICE", "HOST", "SID", "SERIAL", "BRIDGE", "WORKER", "WORKDIR", "INVOCATIONS"):
            self.assertEqual(getattr(self.backend, name), "")
        for value in ("", "http://example.invalid/mcp", "https://example.invalid/mcp"):
            self.assertIsNone(self.backend.REGISTRY_URL_RE.fullmatch(value))

    def test_guest_refuses_before_device_probe_or_mount(self):
        guest = load("guest/guest_helper.py", "refusal_guest")
        with patch.object(guest.os.path, "exists") as probe, \
             patch.object(guest, "MountController") as mount:
            with self.assertRaises(guest.Refused):
                guest.main()
            probe.assert_not_called()
            mount.assert_not_called()

    def test_build_refuses_before_argument_processing_or_subprocess(self):
        build = load("guest/build_guest.py", "refusal_build")
        with patch.object(build.argparse, "ArgumentParser") as parser, \
             patch.object(build.subprocess, "run") as run:
            with self.assertRaisesRegex(RuntimeError, "Unconfigured"):
                build.main()
            parser.assert_not_called()
            run.assert_not_called()

    def test_fixture_refuses_before_formatting_or_qemu(self):
        fixture = load("guest/integration_fixture.py", "refusal_fixture")
        with patch.object(fixture.subprocess, "run") as run, \
             patch.object(fixture.subprocess, "Popen") as process:
            with self.assertRaisesRegex(RuntimeError, "Unconfigured"):
                fixture.main()
            run.assert_not_called()
            process.assert_not_called()

    def test_windows_templates_have_early_disabled_gate(self):
        # Static ordering check only. Windows PowerShell parsing/execution is a
        # separate deployment check; this test does not pretend to run it.
        for name in ("Invoke-SgUsbTool.ps1", "Write-SgUsbWorker.ps1"):
            text = (ROOT / "windows" / name).read_text()
            compact = text.replace(" ", "")
            self.assertIn("$TemplateConfigured=$false", compact)
            self.assertIn("$app=''", compact)
            self.assertLess(text.index("throw 'Unconfigured reference template"),
                            text.index("Join-Path"))
        worker = (ROOT / "windows/Write-SgUsbWorker.ps1").read_text().replace(" ", "")
        self.assertIn("$ExpectedSerial=''", worker)
        self.assertIn("$ExpectedFilesystemUuid=''", worker)


if __name__ == "__main__":
    unittest.main(verbosity=2)
