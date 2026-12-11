#!/usr/bin/env python3
"""Meaningful no-device transaction fixtures; never references a physical disk."""
import base64
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import guest_helper as g


class FixtureMount:
    def __init__(self, root):
        self.root = root
        self.info = {"uuid": "00000000-0000-0000-0000-000000000001", "clean": True}
        self.read_only, self.mounted, self.poisoned = True, True, False
        self.writes = 0

    def begin_write(self):
        if not self.info["clean"]:
            raise g.Refused("Filesystem is unclean")
        self.writes += 1
        self.read_only = False

    def end_write(self):
        self.read_only = True


class GuestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="sg-usb-guest-fixture-")
        self.root = Path(self.tmp.name)
        (self.root / "etc").mkdir()
        (self.root / "var/tmp").mkdir(parents=True)
        self.file = self.root / "etc/example.conf"
        self.file.write_bytes(b"before\n")
        os.chmod(self.file, 0o640)
        os.setxattr(self.file, "user.sg_fixture", b"exact\x00bytes")
        self.mount = FixtureMount(str(self.root))
        self.guest = g.Guest(self.mount)

    def tearDown(self):
        self.tmp.cleanup()

    def stage(self):
        read = self.guest.read({"path": "/etc/example.conf"})
        stage = self.guest.stage({"path": "/etc/example.conf", "read_token": read["read_token"],
                                  "expected_sha256": read["sha256"], "content_b64": g.b64(b"after\n")})
        return read, stage

    def test_atomic_commit_preserves_metadata_and_backup(self):
        read, stage = self.stage()
        backup_bytes = base64.b64decode(stage["backup_b64"])
        self.assertEqual(g.sha(backup_bytes), stage["backup_sha256"])
        backup = json.loads(backup_bytes)
        self.assertEqual(base64.b64decode(backup["content_b64"]), b"before\n")
        self.assertEqual(backup["stat"]["mode"], 0o640)
        result = self.guest.commit({"stage_id": stage["stage_id"], "apply": True,
                                    "backup_ack_sha256": stage["backup_sha256"]})
        self.assertEqual(self.file.read_bytes(), b"after\n")
        self.assertEqual(result["sha256"], g.sha(b"after\n"))
        self.assertEqual(os.stat(self.file).st_mode & 0o7777, 0o640)
        self.assertEqual(os.getxattr(self.file, "user.sg_fixture"), b"exact\x00bytes")
        self.assertEqual((os.stat(self.file).st_uid, os.stat(self.file).st_gid),
                         (read["stat"]["uid"], read["stat"]["gid"]))
        self.assertTrue(self.mount.read_only)

    def test_hash_conflict_never_overwrites_changed_file(self):
        unused, stage = self.stage()
        self.file.write_bytes(b"concurrent edit\n")
        with self.assertRaises(g.Refused):
            self.guest.commit({"stage_id": stage["stage_id"], "apply": True,
                               "backup_ack_sha256": stage["backup_sha256"]})
        self.assertEqual(self.file.read_bytes(), b"concurrent edit\n")
        self.assertTrue(self.mount.read_only)
        self.assertNotIn(stage["stage_id"], self.guest.stages)

    def test_missing_ack_never_enters_write_mount(self):
        unused, stage = self.stage()
        with self.assertRaises(g.Refused):
            self.guest.commit({"stage_id": stage["stage_id"], "apply": True})
        self.assertEqual(self.mount.writes, 0)
        self.assertEqual(self.file.read_bytes(), b"before\n")

    def test_symlinks_and_fifo_refused_without_blocking(self):
        (self.root / "link").symlink_to("etc", target_is_directory=True)
        (self.root / "etc/filelink").symlink_to("example.conf")
        os.mkfifo(self.root / "etc/pipe")
        for path in ("/link/example.conf", "/etc/filelink", "/etc/pipe"):
            with self.assertRaises((g.Refused, OSError)):
                self.guest.read({"path": path})

    def test_hardlink_and_unknown_path_stage_refused(self):
        os.link(self.file, self.root / "etc/hardlink")
        read = self.guest.read({"path": "/etc/example.conf"})
        for token in (read["read_token"], "unknown"):
            with self.assertRaises(g.Refused):
                self.guest.stage({"path": "/etc/example.conf", "read_token": token,
                                  "expected_sha256": read["sha256"], "content_b64": g.b64(b"x")})
        self.assertEqual(self.mount.writes, 0)

    def test_rename_failure_leaves_old_file_and_no_temporary_file(self):
        unused, stage = self.stage()
        with patch.object(g.os, "replace", side_effect=OSError("fixture rename failure")):
            with self.assertRaises(g.Refused):
                self.guest.commit({"stage_id": stage["stage_id"], "apply": True,
                                   "backup_ack_sha256": stage["backup_sha256"]})
        self.assertEqual(self.file.read_bytes(), b"before\n")
        self.assertEqual(sorted(p.name for p in (self.root / "etc").iterdir()), ["example.conf"])
        self.assertTrue(self.mount.read_only)

    def test_dirty_state_refused(self):
        unused, stage = self.stage()
        self.mount.info["clean"] = False
        with self.assertRaises(g.Refused):
            self.guest.commit({"stage_id": stage["stage_id"], "apply": True,
                               "backup_ack_sha256": stage["backup_sha256"]})
        self.assertEqual(self.mount.writes, 0)
        self.assertEqual(self.file.read_bytes(), b"before\n")

    def test_acceptance_test_cleans_one_file_and_cannot_repeat(self):
        q = {"path": "/var/tmp/sg-home-usb-write-test-fixture01.txt", "apply": True}
        result = self.guest.acceptance_test(q)
        self.assertTrue(result["removed"])
        self.assertEqual(list((self.root / "var/tmp").iterdir()), [])
        with self.assertRaises(g.Refused):
            self.guest.acceptance_test(q)

    def test_traversal_and_non_text_edit_refused(self):
        for path in ("etc/example.conf", "/etc/../etc/example.conf", "/etc//example.conf", "/etc/./example.conf"):
            with self.assertRaises(g.Refused):
                self.guest.read({"path": path})
        read = self.guest.read({"path": "/etc/example.conf"})
        for data in (b"nul\x00", b"\xff"):
            with self.assertRaises(g.Refused):
                self.guest.stage({"path": "/etc/example.conf", "read_token": read["read_token"],
                                  "expected_sha256": read["sha256"], "content_b64": g.b64(data)})


if __name__ == "__main__":
    unittest.main(verbosity=2)
