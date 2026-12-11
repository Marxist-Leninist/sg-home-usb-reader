#!/usr/bin/env python3
"""No-network fixtures for wrong-target, deduplication and uncertainty gates."""
import base64
import hashlib
import json
import os
import re
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
import sg_home_usb_backend as module


RID = "fixture_request_00000001"
JOB = "0123456789abcdef0123456789abcdef"
BRIDGE_HASH = "1" * 64
WORKER_HASH = "2" * 64


class FakeRegistry:
    def __init__(self):
        self.calls = []
        self.state = "prepared"
        self.terminal = False
        self.process_alive = True
        self.exit_code = None
        self.launch_timeout = False
        self.wrong_launch = False
        self.lease_conflict = False
        self.prepare_mode = "prepared"
        self.receipts = {}
        self.inputs = {}
        self.invocations = {}
        self.bridge_alive_polls = 0
        self.bridge_exit_code = 0
        self.wrong_envelope = None

    def call(self, tool, arguments, request_id):
        self.calls.append((tool, arguments, request_id))
        # Mirror the registry's request-ID receipt cache, including observations.
        if request_id in self.receipts:
            return self.receipts[request_id]
        result = self.uncached_call(tool, arguments, request_id)
        self.receipts[request_id] = result
        return result

    def uncached_call(self, tool, arguments, request_id):
        if tool == "agent_coordination":
            if arguments["action"] == "acquire":
                if self.lease_conflict:
                    return {"ok": False, "conflict": True}
                return {"ok": True, "conflict": False, "lease": {
                    "owner": arguments["owner"], "resource": arguments["resource"].lower(), "token": "synthetic-test-lease"}}
            return {"ok": True}
        if tool == "admin_run":
            command = arguments["command"]
            assert "& '" not in command and "-RequestBase64" not in command
            if "[IO.File]::WriteAllBytes(" in command:
                invocation_id = re.search(r"McpInvocations\\([a-f0-9]{32})\\input\.json", command).group(1)
                encoded = re.search(r"FromBase64String\('([A-Za-z0-9+/=]+)'\)", command).group(1)
                raw = base64.b64decode(encoded)
                digest = hashlib.sha256(raw).hexdigest()
                self.inputs[invocation_id] = {"payload": json.loads(raw), "sha256": digest}
                result = {"ok": True, "result": {"schema": 1, "staged": True,
                          "invocation_id": invocation_id, "request_sha256": digest, "bytes": len(raw)}}
            elif "[IO.File]::ReadAllText(" in command:
                assert "[Console]::Out.Write" not in command, "broker captures the PowerShell pipeline, not Console.Out"
                invocation_id = re.search(r"McpInvocations\\([a-f0-9]{32})\\output\.json", command).group(1)
                invocation = self.invocations[invocation_id]
                assert invocation["completion_observed"], "cannot accept output before process completion"
                result = {"schema": 1, "invocation_id": invocation_id,
                          "request_sha256": self.inputs[invocation_id]["sha256"],
                          "operation": invocation["payload"]["action"], "response": invocation["response"]}
                if self.wrong_envelope:
                    result[self.wrong_envelope] = "mismatched"
            else:
                raise AssertionError("admin_run must contain only inspectable file transfer/read")
            return {"exit_code": 0, "stdout": json.dumps(result), "stderr": ""}
        if tool == "admin_launch_durable":
            if arguments["path"] == module.BRIDGE:
                invocation_id = arguments["arguments"][1]
                payload = self.inputs[invocation_id]["payload"]
                self.invocations[invocation_id] = {"payload": payload,
                    "response": self.bridge_response(payload), "polls": self.bridge_alive_polls,
                    "completion_observed": False}
                if payload["action"] == "write_text" and self.prepare_mode == "transport_timeout":
                    raise TimeoutError("fixture lost bridge preparation launch response")
                return {"ok": True, "phase": "prepared"}
            assert arguments["path"] == module.WORKER
            if self.launch_timeout:
                raise TimeoutError("fixture lost response after remote launch")
            return {"ok": True, "phase": "prepared"}
        if tool == "admin_durable_status":
            if arguments["request_id"].startswith("sgusb_read_"):
                invocation = self.invocations[arguments["request_id"][11:]]
                if invocation["polls"] > 0:
                    invocation["polls"] -= 1
                    return {"ok": True, "process_alive": True, "process_receipt": {"exit_code": None}}
                invocation["completion_observed"] = True
                return {"ok": True, "process_alive": False,
                        "process_receipt": {"phase": "exited", "exit_code": self.bridge_exit_code}}
            return {"ok": True, "process_alive": self.process_alive,
                    "process_receipt": {"phase": "exited" if not self.process_alive else "running", "exit_code": self.exit_code}}
        raise AssertionError("unexpected tool " + tool)

    def bridge_response(self, payload):
        if payload["action"] == "write_text":
            if self.prepare_mode == "refused":
                return {"ok": False, "schema": 1, "error": {
                    "code": "USB_OPERATION_FAILED", "message": "File changed: expected SHA-256 mismatch"}}
            if self.prepare_mode in ("noop", "invalid_noop"):
                digest = payload["expected_sha256"] if self.prepare_mode == "noop" else "f" * 64
                return {"ok": True, "result": {"state": "verified", "terminal": True,
                    "phase": "unchanged", "request_id": payload["request_id"], "job_id": JOB,
                    "old_sha256": digest, "new_sha256": digest, "changed": False}}
            launch = {"request_id": "sgusb_" + JOB, "kind": "powershell_script",
                      "path": module.WORKER, "sha256": WORKER_HASH, "working_directory": module.WORKDIR,
                      "arguments": ["-JobId", JOB], "expected_hostname": module.HOST,
                      "expected_user_sid": module.SID}
            if self.wrong_launch:
                launch["path"] = r"C:\Windows\System32\cmd.exe"
            return {"ok": True, "result": {"state": "prepared", "job_id": JOB,
                                             "request_id": payload["request_id"], "launch": launch}}
        if payload["action"] == "status" and payload.get("request_id"):
            return {"ok": True, "result": {"state": self.state, "terminal": self.terminal,
                                             "request_id": payload["request_id"], "job_id": JOB}}
        return {"ok": True, "result": {"state": "ready", "serial": module.SERIAL}}

    def count(self, tool):
        return sum(c[0] == tool for c in self.calls)

    def prepare_count(self):
        return sum(i["payload"]["action"] == "write_text" for i in self.invocations.values())

    def worker_launch_count(self):
        return sum(tool == "admin_launch_durable" and args["path"] == module.WORKER
                   for tool, args, rid in self.calls)


class BackendTests(unittest.TestCase):
    def setUp(self):
        # Synthetic fixtures only: TEST-NET address, fake target, no network calls.
        self.pins = patch.multiple(module,
            TEMPLATE_CONFIGURED=True, DEVICE="synthetic-device", HOST="synthetic-host",
            SID="S-1-5-21-1-2-3-1001", SERIAL="SYNTHETIC-NOT-A-DEVICE",
            USB_RESOURCE="usb:synthetic-not-a-device",
            BRIDGE=r"C:\TestFixture\Mcp\Invoke-SgUsbTool.ps1",
            WORKER=r"C:\TestFixture\Mcp\Write-SgUsbWorker.ps1",
            WORKDIR=r"C:\TestFixture\Mcp", INVOCATIONS=r"C:\TestFixture\McpInvocations",
            REGISTRY_URL_RE=re.compile(r"\Ahttp://192\.0\.2\.10:3346/[A-Za-z0-9_-]{64}/mcp\Z"))
        self.pins.start()
        self.addCleanup(self.pins.stop)
        self.temp = tempfile.TemporaryDirectory()
        self.store = module.Store(self.temp.name)
        self.registry = FakeRegistry()
        self.backend = module.Backend(self.store, self.registry, BRIDGE_HASH, WORKER_HASH)
        self.args = {"path": "/etc/sg-home/test.conf", "content": "private-fixture-content\n",
                     "expected_sha256": "3" * 64, "request_id": RID}

    def tearDown(self):
        self.temp.cleanup()

    def write(self, **changes):
        args = dict(self.args)
        args.update(changes)
        return self.backend.call("sg_home_usb_write_text", args)

    def test_only_existing_file_compare_and_swap_and_bounded_linux_paths(self):
        invalid = ["C:/Windows/a", "/../etc/a", "/a/../b", "/a//b", "/a\\b", "/a\x00b", "/a/."]
        for path in invalid:
            with self.subTest(path=path), self.assertRaises(module.BridgeError):
                self.write(path=path)
        with self.assertRaises(module.BridgeError):
            self.write(content="é" * 32769)
        with self.assertRaises(module.BridgeError):
            self.write(expected_sha256="")
        with self.assertRaises(module.BridgeError):
            self.backend.call("sg_home_usb_write_text", dict(self.args, device_id="other"))
        self.assertEqual(self.registry.calls, [])

    def test_exact_durable_launch_and_no_content_or_tokens_in_public_receipt(self):
        result = self.write()
        self.assertEqual(result["result"]["state"], "pending")
        launch = [x[1] for x in self.registry.calls if x[0] == "admin_launch_durable" and x[1]["path"] == module.WORKER][0]
        self.assertEqual(launch["path"], module.WORKER)
        self.assertEqual(launch["arguments"], ["-JobId", JOB])
        self.assertEqual(launch["expected_hostname"], module.HOST)
        self.assertEqual(launch["expected_user_sid"], module.SID)
        self.assertEqual(launch["coord_resource"], "scheduled-task:sg-durable-sgusb_" + JOB)
        self.assertFalse(launch["show_window"])
        self.assertNotIn("coord_force", launch)
        launch_call = [x for x in self.registry.calls if x[0] == "admin_launch_durable" and x[1]["path"] == module.WORKER][0]
        self.assertEqual(launch_call[2], module.operation_id(RID, "durable-launch"))
        prepare_call = [x for x in self.registry.calls if x[0] == "admin_run"][0]
        invocation_id = hashlib.sha256((RID + ":bridge-prepare").encode()).hexdigest()[:32]
        self.assertEqual(prepare_call[2], module.operation_id("invocation_" + invocation_id, "stage-input"))
        self.assertNotIn("synthetic-test-lease", json.dumps(result))
        self.assertNotIn(self.args["content"], json.dumps(self.store.get(RID)))
        self.assertEqual(Path(self.temp.name).stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.store.path.stat().st_mode & 0o777, 0o600)

    def test_duplicate_and_restart_poll_without_second_prepare_or_launch(self):
        self.write()
        self.write()
        self.backend = module.Backend(module.Store(self.temp.name), self.registry, BRIDGE_HASH, WORKER_HASH)
        self.write()
        self.assertEqual(self.registry.prepare_count(), 1)
        self.assertEqual(self.registry.worker_launch_count(), 1)
        with self.assertRaises(module.BridgeError):
            self.write(content="different")
        with self.assertRaises(module.BridgeError):
            self.write(request_id="fixture_request_00000002")

    def test_uncertain_launch_keeps_lock_and_never_relaunches(self):
        self.registry.launch_timeout = True
        self.assertEqual(self.write()["result"]["state"], "unknown")
        self.write()
        self.assertEqual(self.registry.worker_launch_count(), 1)
        self.assertEqual(self.registry.prepare_count(), 1)
        self.assertFalse(self.store.get(RID)["terminal"])
        self.assertFalse(any(x[0] == "agent_coordination" and x[1]["action"] == "release" and x[1]["resource"] == module.USB_RESOURCE for x in self.registry.calls))
        with self.assertRaises(module.BridgeError):
            self.backend.call("sg_home_usb_read", {"path": "/etc/os-release"})
        with self.assertRaises(module.BridgeError):
            self.backend.call("sg_home_usb_list", {"path": "/"})

    def test_untrusted_launch_identity_cannot_start_worker(self):
        self.registry.wrong_launch = True
        self.assertEqual(self.write()["result"]["state"], "unknown")
        self.assertEqual(self.registry.worker_launch_count(), 0)

    def test_verified_requires_host_terminal_and_durable_process_exit(self):
        self.write()
        self.registry.state, self.registry.terminal = "verified", True
        self.backend.refresh(RID)
        self.assertFalse(self.store.get(RID)["terminal"])
        self.registry.process_alive, self.registry.exit_code = False, 0
        self.backend.refresh(RID)
        row = self.store.get(RID)
        self.assertTrue(row["terminal"])
        self.assertEqual(row["state"], "verified")
        self.assertTrue(row["data"]["leases_released"])

    def test_indeterminate_blocks_new_write_even_after_restart(self):
        self.write()
        self.registry.state, self.registry.terminal = "indeterminate", True
        self.registry.process_alive, self.registry.exit_code = False, 1
        self.backend.refresh(RID)
        self.assertTrue(self.store.get(RID)["terminal"])
        self.backend = module.Backend(module.Store(self.temp.name), self.registry, BRIDGE_HASH, WORKER_HASH)
        with self.assertRaises(module.BridgeError):
            self.write(request_id="fixture_request_00000002")
        self.assertTrue(self.backend.call("sg_home_usb_status", {"request_id": RID})["result"]["needs_review"])

    def test_definite_pre_dispatch_lease_conflict_does_not_freeze_future_requests(self):
        self.registry.lease_conflict = True
        self.assertEqual(self.write()["result"]["state"], "failed")
        self.assertTrue(self.store.get(RID)["terminal"])
        self.assertEqual(self.registry.prepare_count(), 0)
        self.registry.lease_conflict = False
        self.write(request_id="fixture_request_00000002")
        self.assertEqual(self.registry.prepare_count(), 1)

    def test_status_heartbeat_and_durable_observations_bypass_receipt_cache(self):
        self.write()
        self.registry.state, self.registry.terminal = "verified", True
        self.backend.refresh(RID)
        self.assertFalse(self.store.get(RID)["terminal"])
        self.registry.process_alive, self.registry.exit_code = False, 0
        self.backend.refresh(RID)
        self.assertTrue(self.store.get(RID)["terminal"])
        for tool in ("admin_run", "admin_durable_status"):
            ids = [rid for name, args, rid in self.registry.calls if name == tool]
            self.assertEqual(len(ids), len(set(ids)))
        heartbeats = [rid for name, args, rid in self.registry.calls
                      if name == "agent_coordination" and args["action"] == "heartbeat"]
        self.assertGreaterEqual(len(heartbeats), 4)
        self.assertEqual(len(heartbeats), len(set(heartbeats)))

    def test_unknown_status_id_gets_new_read_lease_and_gateway_id(self):
        self.backend.call("sg_home_usb_status", {"request_id": RID})
        self.backend.call("sg_home_usb_status", {"request_id": RID})
        acquisitions = [(args["owner"], rid) for tool, args, rid in self.registry.calls
                        if tool == "agent_coordination" and args["action"] == "acquire" and
                        args["resource"] == "file:" + module.BRIDGE.replace("\\", "/").lower()]
        self.assertEqual(len(acquisitions), 2)
        self.assertNotEqual(acquisitions[0][0], acquisitions[1][0])
        self.assertNotEqual(acquisitions[0][1], acquisitions[1][1])
        observations = [rid for tool, args, rid in self.registry.calls if tool == "admin_run"]
        self.assertNotEqual(observations[0], observations[1])
        self.assertEqual(sum(tool == "agent_coordination" and args["action"] == "release"
                             and args["resource"] == "file:" + module.BRIDGE.replace("\\", "/").lower()
                             for tool, args, rid in self.registry.calls), 2)

    def test_identical_content_terminal_receipt_does_not_launch_and_releases_usb(self):
        self.registry.prepare_mode = "noop"
        digest = hashlib.sha256(self.args["content"].encode()).hexdigest()
        response = self.write(expected_sha256=digest)
        row = self.store.get(RID)
        self.assertEqual(response["result"]["state"], "verified")
        self.assertTrue(row["terminal"])
        self.assertTrue(row["data"]["leases_released"])
        self.assertFalse(row["data"]["launch_attempted"])
        self.assertFalse(self.store.blocks_filesystem_access())
        self.assertEqual(self.registry.worker_launch_count(), 0)
        releases = [args for tool, args, rid in self.registry.calls
                    if tool == "agent_coordination" and args["action"] == "release" and args["resource"] == module.USB_RESOURCE]
        self.assertEqual([args["resource"] for args in releases], [module.USB_RESOURCE])
        self.write(expected_sha256=digest)
        self.assertEqual(self.registry.prepare_count(), 1)

    def test_mismatched_unchanged_hashes_do_not_claim_verified(self):
        self.registry.prepare_mode = "invalid_noop"
        self.assertEqual(self.write()["result"]["state"], "unknown")
        self.assertFalse(self.store.get(RID)["terminal"])
        self.assertEqual(self.registry.worker_launch_count(), 0)

    def test_unchanged_receipt_cannot_hide_changed_requested_content(self):
        self.registry.prepare_mode = "noop"
        # The fake receipt repeats expected_sha256, but requested bytes differ.
        self.assertEqual(self.write()["result"]["state"], "unknown")
        self.assertFalse(self.store.get(RID)["terminal"])
        self.assertEqual(self.registry.worker_launch_count(), 0)

    def test_explicit_prepare_refusal_is_terminal_and_releases_without_launch(self):
        self.registry.prepare_mode = "refused"
        result = self.write()
        row = self.store.get(RID)
        self.assertEqual(result["result"]["state"], "failed")
        self.assertTrue(row["terminal"])
        self.assertTrue(row["data"]["leases_released"])
        self.assertFalse(self.store.blocks_filesystem_access())
        self.assertEqual(self.registry.worker_launch_count(), 0)
        self.assertTrue(any(tool == "agent_coordination" and args["action"] == "release" and
                            args["resource"] == module.USB_RESOURCE for tool, args, rid in self.registry.calls))
        self.backend.call("sg_home_usb_read", {"path": "/etc/os-release"})
        self.registry.prepare_mode = "prepared"
        self.write(request_id="fixture_request_00000002")
        self.assertEqual(self.registry.worker_launch_count(), 1)

    def test_lost_prepare_response_remains_unknown_and_is_not_reprepared(self):
        self.registry.prepare_mode = "transport_timeout"
        self.assertEqual(self.write()["result"]["state"], "unknown")
        self.assertFalse(self.store.get(RID)["terminal"])
        self.assertFalse(any(tool == "agent_coordination" and args["action"] == "release"
                             for tool, args, rid in self.registry.calls))
        self.assertEqual(self.registry.worker_launch_count(), 0)
        self.write()
        self.assertEqual(self.registry.prepare_count(), 1)

    def test_bridge_execution_uses_only_pinned_purpose_built_task(self):
        self.backend.call("sg_home_usb_read", {"path": "/etc/os-release"})
        bridge_calls = [(args, rid) for tool, args, rid in self.registry.calls
                        if tool == "admin_launch_durable" and args["path"] == module.BRIDGE]
        self.assertEqual(len(bridge_calls), 1)
        args, unused = bridge_calls[0]
        invocation_id = args["arguments"][1]
        self.assertRegex(invocation_id, r"^[0-9a-f]{32}$")
        self.assertEqual(args["arguments"][0], "-InvocationId")
        self.assertEqual(args["arguments"][2], "-RequestSHA256")
        self.assertEqual(args["arguments"][3], self.registry.inputs[invocation_id]["sha256"])
        self.assertEqual(args["request_id"], "sgusb_read_" + invocation_id)
        self.assertLessEqual(len(args["request_id"]), 64)
        self.assertEqual(args["coord_resource"], "scheduled-task:sg-durable-" + args["request_id"])
        self.assertEqual(args["sha256"], BRIDGE_HASH)
        self.assertEqual(args["expected_hostname"], module.HOST)
        self.assertEqual(args["expected_user_sid"], module.SID)
        self.assertEqual(args["run_level"], "highest")
        self.assertFalse(args["show_window"])
        self.assertEqual(args["max_runtime_seconds"], 0)
        for tool, call, rid in self.registry.calls:
            if tool == "admin_run":
                self.assertNotIn("& '", call["command"])
                self.assertNotIn("-RequestBase64", call["command"])
                self.assertEqual(call["coord_resource"], "file:" +
                                 (module.INVOCATIONS + "\\" + invocation_id).replace("\\", "/").lower())
        self.assertEqual(self.registry.worker_launch_count(), 0)

    def test_bridge_output_requires_process_exit_and_fresh_status_ids(self):
        self.registry.bridge_alive_polls = 1
        result = self.backend.call("sg_home_usb_status", {})
        self.assertTrue(result["ok"])
        polls = [(index, rid) for index, (tool, args, rid) in enumerate(self.registry.calls)
                 if tool == "admin_durable_status" and args["request_id"].startswith("sgusb_read_")]
        self.assertEqual(len(polls), 2)
        self.assertNotEqual(polls[0][1], polls[1][1])
        output_index = next(index for index, (tool, args, rid) in enumerate(self.registry.calls)
                            if tool == "admin_run" and "[IO.File]::ReadAllText(" in args["command"])
        self.assertGreater(output_index, polls[-1][0])

    def test_bridge_output_identity_mismatches_are_rejected(self):
        for field in ("schema", "invocation_id", "request_sha256", "operation", "response"):
            with self.subTest(field=field):
                self.registry.wrong_envelope = field
                with self.assertRaises(module.BridgeError):
                    self.backend.call("sg_home_usb_status", {})
        self.assertEqual(self.registry.worker_launch_count(), 0)

    def test_nonzero_bridge_exit_never_accepts_output(self):
        self.registry.bridge_exit_code = 1
        with self.assertRaises(module.BridgeError):
            self.backend.call("sg_home_usb_read", {"path": "/etc/os-release"})
        self.assertFalse(any(tool == "admin_run" and "[IO.File]::ReadAllText(" in args["command"]
                             for tool, args, rid in self.registry.calls))
        self.assertTrue(any(tool == "agent_coordination" and args["action"] == "release" and
                            args["resource"] == module.USB_RESOURCE for tool, args, rid in self.registry.calls))

    def test_uncertain_reader_retains_usb_and_invocation_leases(self):
        self.registry.bridge_alive_polls = 100
        self.backend.stop.set()  # End the bounded wait immediately without exit proof.
        with self.assertRaises(module.BridgeError):
            self.backend.call("sg_home_usb_read", {"path": "/etc/os-release"})
        self.assertFalse(any(tool == "agent_coordination" and args["action"] == "release"
                             for tool, args, rid in self.registry.calls))
        self.assertEqual(len(self.registry.invocations), 1)

    def test_uncertain_prepare_polls_same_task_without_second_bridge_launch(self):
        self.registry.prepare_mode = "transport_timeout"
        self.write()
        invocation = self.store.get(RID)["data"]["bridge_invocation"]
        self.assertFalse(invocation["process_completed"])
        self.backend.refresh(RID)
        self.assertTrue(self.store.get(RID)["data"]["bridge_invocation"]["process_completed"])
        matching_launches = [args for tool, args, rid in self.registry.calls
                             if tool == "admin_launch_durable" and
                             args["request_id"] == invocation["launch_request_id"]]
        self.assertEqual(len(matching_launches), 1)
        self.assertEqual(self.registry.worker_launch_count(), 0)

    def assert_indeterminate_retains_usb(self, code):
        row = self.store.get(RID)
        self.assertTrue(row["terminal"])
        self.assertEqual(row["state"], "indeterminate")
        self.assertEqual(row["data"]["last_error"]["code"], code)
        self.assertFalse(row["data"]["leases_released"])
        self.assertFalse(any(tool == "agent_coordination" and args["action"] == "release" and
                             args["resource"] == module.USB_RESOURCE for tool, args, rid in self.registry.calls))
        self.assertTrue(self.store.blocks_filesystem_access())
        self.assertTrue(self.backend.public(row)["result"]["needs_review"])
        with self.assertRaises(module.BridgeError):
            self.write(request_id="fixture_request_00000002")
        self.write()
        self.assertEqual(self.registry.worker_launch_count(), 1)

    def test_exited_worker_without_result_is_indeterminate(self):
        self.write()
        self.registry.state, self.registry.terminal = "prepared", False
        self.registry.process_alive, self.registry.exit_code = False, 1
        self.backend.refresh(RID)
        self.assert_indeterminate_retains_usb("worker_exited_without_terminal_receipt")

    def test_zero_exit_without_result_is_still_indeterminate(self):
        self.write()
        self.registry.state, self.registry.terminal = "running", False
        self.registry.process_alive, self.registry.exit_code = False, 0
        self.backend.refresh(RID)
        self.assert_indeterminate_retains_usb("worker_exited_without_terminal_receipt")

    def test_verified_file_result_with_nonzero_worker_exit_is_indeterminate(self):
        self.write()
        self.registry.state, self.registry.terminal = "verified", True
        self.registry.process_alive, self.registry.exit_code = False, 9
        self.backend.refresh(RID)
        self.assert_indeterminate_retains_usb("verified_result_exit_mismatch")

    def test_worker_exit_is_observed_even_when_host_status_cannot_be_verified(self):
        self.write()
        self.registry.process_alive, self.registry.exit_code = False, 1
        self.registry.wrong_envelope = "schema"
        self.backend.refresh(RID)
        self.assert_indeterminate_retains_usb("worker_exited_without_terminal_receipt")

    def test_indeterminate_watch_renews_usb_without_reclassification_or_relaunch(self):
        self.write()
        self.registry.process_alive, self.registry.exit_code = False, 1
        self.backend.refresh(RID)
        self.assertEqual([row["request_id"] for row in self.store.outstanding()], [RID])
        before = len(self.registry.calls)
        self.registry.state, self.registry.terminal = "verified", True
        self.registry.exit_code = 0
        self.backend.refresh(RID)
        later = self.registry.calls[before:]
        self.assertTrue(any(tool == "agent_coordination" and args["action"] == "heartbeat" and
                            args["resource"] == module.USB_RESOURCE for tool, args, rid in later))
        self.assertFalse(any(tool == "admin_launch_durable" for tool, args, rid in later))
        self.assertEqual(self.store.get(RID)["state"], "indeterminate")
        self.assertFalse(self.store.get(RID)["data"]["leases_released"])

    def test_registry_endpoint_pins_synthetic_documentation_address(self):
        token = "fixture_dummy_token_" + "x" * 44  # Exactly 64 chars; not a real credential.
        url = "http://192.0.2.10:3346/" + token + "/mcp"
        self.assertEqual(module.Registry(url).url, url)
        for rejected in ("http://127.0.0.1:3346/" + token + "/mcp", "http://localhost:3346/mcp",
                    "http://0.0.0.0:3346/mcp", "https://192.0.2.10:3346/" + token + "/mcp",
                    "http://192.0.2.20:3346/mcp", "https://example.com/mcp", "http://192.0.2.10:3346/mcp",
                    url + "?q=1", url + "#fragment", url.replace("://", "://user:pass@"),
                    url.replace(token, "short")):
            with self.subTest(url_shape=rejected.replace(token, "REDACTED")), self.assertRaises(module.BridgeError):
                module.Registry(rejected)

    def test_registry_loads_private_credential_and_never_echoes_it(self):
        token = "fixture_dummy_token_" + "x" * 44
        url = "http://192.0.2.10:3346/" + token + "/mcp"
        credential = Path(self.temp.name) / "registry_url"
        credential.write_text(url + "\n")
        credential.chmod(0o600)
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(module.BridgeError):
                module.Registry()
        with patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": self.temp.name}, clear=True):
            self.assertEqual(module.Registry().url, url)
        with patch.dict(os.environ, {"SG_HOME_USB_REGISTRY_URL_FILE": str(credential)}, clear=True):
            self.assertEqual(module.Registry().url, url)
            credential.chmod(0o644)
            with self.assertRaises(module.BridgeError):
                module.Registry()
            credential.chmod(0o600)
            credential.write_text(url.replace("192.0.2.10", "other.invalid"))
            with self.assertRaises(module.BridgeError) as caught:
                module.Registry()
            self.assertNotIn(token, str(caught.exception))
            self.assertNotIn("other.invalid", str(caught.exception))

    def test_only_trusted_systemd_runtime_allows_root_group_read(self):
        token = "fixture_dummy_token_" + "x" * 44
        url = "http://192.0.2.10:3346/" + token + "/mcp"
        directory = Path(self.temp.name) / "runtime-credentials"
        directory.mkdir(mode=0o700)
        credential = directory / "registry_url"
        credential.write_text(url + "\n")
        credential.chmod(0o440)
        directory.chmod(0o550)
        ownership = {"directory": (0, 0), "file": (0, 0)}
        real_lstat = Path.lstat

        def root_runtime_metadata(path):
            value = real_lstat(path)
            if path in (directory, credential):
                fields = list(value)
                fields[4], fields[5] = ownership["directory" if path == directory else "file"]
                return os.stat_result(fields)
            return value

        try:
            # Actual files/modes, with only root ownership represented for an
            # unprivileged test runner. Mirrors the observed systemd mount.
            with patch.object(Path, "lstat", root_runtime_metadata):
                with patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": str(directory)}, clear=True):
                    self.assertEqual(module.Registry().url, url)
                    for field, identity in (("directory", (1000, 0)), ("directory", (0, 1000)),
                                             ("file", (1000, 0)), ("file", (0, 1000))):
                        with self.subTest(field=field, identity=identity):
                            ownership[field] = identity
                            with self.assertRaises(module.BridgeError):
                                module.Registry()
                            ownership[field] = (0, 0)
                    directory.chmod(0o570)
                    with self.assertRaises(module.BridgeError):
                        module.Registry()
                    directory.chmod(0o555)
                    with self.assertRaises(module.BridgeError):
                        module.Registry()
                    directory.chmod(0o550)
                    credential.chmod(0o444)
                    with self.assertRaises(module.BridgeError):
                        module.Registry()
                    credential.chmod(0o440)
                # Even a matching root:root file does not gain this exception
                # through the manual override, including with both env vars set.
                with patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": str(directory),
                                             "SG_HOME_USB_REGISTRY_URL_FILE": str(credential)}, clear=True):
                    with self.assertRaises(module.BridgeError):
                        module.Registry()
        finally:
            directory.chmod(0o700)
            credential.chmod(0o600)

    def test_windows_broker_lowercase_resource_and_pipeline_capture(self):
        self.assertEqual(module.USB_RESOURCE, "usb:" + module.SERIAL.lower())
        response = self.write()
        self.assertEqual(response["result"]["state"], "pending")
        usb_lease = self.store.get(RID)["data"]["leases"]["usb"]
        self.assertEqual(usb_lease["resource"], "usb:" + module.SERIAL.lower())
        output_reads = [args["command"] for tool, args, rid in self.registry.calls
                        if tool == "admin_run" and "[IO.File]::ReadAllText(" in args["command"]]
        self.assertTrue(output_reads)
        for command in output_reads:
            self.assertNotIn("[Console]::Out.Write", command)
            self.assertRegex(command, r"; \[IO\.File\]::ReadAllText\('[^']+\\output\.json'\)$")


if __name__ == "__main__":
    unittest.main(verbosity=2)
