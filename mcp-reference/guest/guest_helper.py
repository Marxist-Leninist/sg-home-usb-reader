#!/usr/bin/env python3
"""SG Home USB maintenance guest. No guest OS services or network are started.

The host MUST pin the physical USB identity, release all other filesystem views,
expose only the bounded root partition, and durably save each backup before ack.
This protocol is not a substitute for the host's identity/authorization guard.
"""
import base64
import contextlib
import hashlib
import json
import os
import re
import stat
import struct
import subprocess
import sys
import time
import uuid

# The public reference cannot mount a block device until explicitly reviewed.
TEMPLATE_CONFIGURED = False
PROTOCOL = "sg-home-usb-guest/1"
ROOT_BYTES = 3085959168
MAX_FILE = 1048576
MAX_LINE = 3 * MAX_FILE
MAX_STAGES = 4
NOFOLLOW = os.O_NOFOLLOW | os.O_CLOEXEC


class Refused(Exception):
    pass


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("utf-8")


def b64(data):
    return base64.b64encode(data).decode("ascii")


def decode_b64(value):
    if not isinstance(value, str) or len(value) > 4 * ((MAX_FILE + 2) // 3):
        raise Refused("content_b64 is missing or too large")
    try:
        data = base64.b64decode(value, validate=True)
    except Exception:
        raise Refused("Invalid base64")
    if len(data) > MAX_FILE:
        raise Refused("File exceeds 1 MiB")
    return data


def text_bytes(data):
    try:
        data.decode("utf-8", "strict")
    except UnicodeDecodeError:
        raise Refused("Only UTF-8 text can be edited")
    if b"\x00" in data:
        raise Refused("NUL bytes are not accepted in text edits")


def path_parts(path, allow_root=False):
    if not isinstance(path, str) or not path.startswith("/") or "\x00" in path:
        raise Refused("An absolute POSIX path is required")
    if path == "/" and allow_root:
        return []
    parts = path.split("/")[1:]
    if not parts or any(p in ("", ".", "..") for p in parts):
        raise Refused("Empty, dot, and traversal components are refused")
    if len(path.encode("utf-8")) > 4095:
        raise Refused("Path is too long")
    return parts


def stat_dict(s):
    return {"dev": s.st_dev, "ino": s.st_ino, "mode": stat.S_IMODE(s.st_mode),
            "uid": s.st_uid, "gid": s.st_gid, "nlink": s.st_nlink,
            "size": s.st_size, "atime_ns": s.st_atime_ns,
            "mtime_ns": s.st_mtime_ns, "ctime_ns": s.st_ctime_ns}


def same_identity(a, b):
    return all(a[k] == b[k] for k in
               ("dev", "ino", "mode", "uid", "gid", "nlink", "size", "mtime_ns", "ctime_ns"))


def run_fixed(args):
    p = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, timeout=30)
    if p.returncode:
        detail = p.stderr.decode("utf-8", "replace")[:500]
        raise Refused("Maintenance command failed (%s): %s" % (args[0], detail))


def ext4_info(device, expected_size=ROOT_BYTES):
    fd = os.open(device, os.O_RDONLY | NOFOLLOW)
    try:
        size = os.lseek(fd, 0, os.SEEK_END)
        sb = os.pread(fd, 1024, 1024)
    finally:
        os.close(fd)
    if size != expected_size or len(sb) != 1024:
        raise Refused("Bounded root block-device size differs from the pinned geometry")
    if struct.unpack_from("<H", sb, 56)[0] != 0xEF53:
        raise Refused("Root device is not ext4")
    state = struct.unpack_from("<H", sb, 58)[0]
    incompat = struct.unpack_from("<I", sb, 96)[0]
    log_block = struct.unpack_from("<I", sb, 24)[0]
    if log_block > 6:
        raise Refused("Invalid ext4 block size")
    blocks = struct.unpack_from("<I", sb, 4)[0]
    if incompat & 0x80:
        blocks |= struct.unpack_from("<I", sb, 0x150)[0] << 32
    fs_bytes = blocks * (1024 << log_block)
    if fs_bytes <= 0 or fs_bytes > size:
        raise Refused("ext4 filesystem exceeds the bounded partition")
    return {"device_bytes": size, "filesystem_bytes": fs_bytes,
            "uuid": str(uuid.UUID(bytes=sb[104:120])), "state": state,
            "needs_recovery": bool(incompat & 4),
            "clean": state == 1 and not bool(incompat & 4)}


class MountController:
    def __init__(self, device="/dev/vda", root="/mnt/sgroot"):
        self.device, self.root = device, root
        self.read_only, self.mounted, self.poisoned = True, False, False
        self.info = ext4_info(device)
        os.makedirs(root, mode=0o700, exist_ok=True)
        self.mount_ro()

    def mount_ro(self):
        run_fixed(["/bin/mount", "-t", "ext4", "-o",
                   "ro,noload,noatime,nodev,nosuid,noexec", self.device, self.root])
        self.mounted, self.read_only = True, True

    def begin_write(self):
        if self.poisoned or not self.read_only or not self.mounted:
            raise Refused("Guest is not in a usable read-only state")
        # Unmount first: no read-only mount may share a writable ext4 superblock.
        run_fixed(["/bin/umount", self.root])
        self.mounted = False
        try:
            self.info = ext4_info(self.device)
            if not self.info["clean"]:
                raise Refused("Filesystem is unclean or needs journal recovery; writes refused")
            run_fixed(["/bin/mount", "-t", "ext4", "-o",
                       "rw,noatime,nodev,nosuid,noexec", self.device, self.root])
            self.mounted, self.read_only = True, False
        except Exception:
            if not self.mounted:
                self.mount_ro()
            raise

    def end_write(self):
        try:
            os.sync()
            if self.mounted:
                run_fixed(["/bin/umount", self.root])
                self.mounted = False
            self.info = ext4_info(self.device)
            if not self.info["clean"]:
                raise Refused("Post-write ext4 did not unmount cleanly")
            self.mount_ro()
        except Exception:
            self.poisoned = True
            raise

    def shutdown(self):
        os.sync()
        if self.mounted:
            run_fixed(["/bin/umount", self.root])
            self.mounted = False
        self.info = ext4_info(self.device)
        return {"unmounted": True, "clean": self.info["clean"], "filesystem": self.info}


class Guest:
    def __init__(self, mount):
        self.mount, self.root = mount, mount.root
        self.reads, self.stages = {}, {}
        self.acceptance_used = False
        self.shutdown_requested = False
        self.last_write_state = {"writes_started": False}

    @contextlib.contextmanager
    def parent(self, path):
        parts = path_parts(path)
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | NOFOLLOW)
        root_dev = os.fstat(fd).st_dev
        try:
            for part in parts[:-1]:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | NOFOLLOW, dir_fd=fd)
                if os.fstat(nxt).st_dev != root_dev:
                    os.close(nxt)
                    raise Refused("Cross-filesystem paths are refused")
                os.close(fd)
                fd = nxt
            yield fd, parts[-1], root_dev
        finally:
            os.close(fd)

    @contextlib.contextmanager
    def directory(self, path):
        parts = path_parts(path, allow_root=True)
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | NOFOLLOW)
        root_dev = os.fstat(fd).st_dev
        try:
            for part in parts:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | NOFOLLOW, dir_fd=fd)
                if os.fstat(nxt).st_dev != root_dev:
                    os.close(nxt)
                    raise Refused("Cross-filesystem paths are refused")
                os.close(fd)
                fd = nxt
            yield fd
        finally:
            os.close(fd)

    def snapshot(self, path, limit=MAX_FILE):
        with self.parent(path) as (pfd, name, root_dev):
            fd = os.open(name, os.O_RDONLY | os.O_NONBLOCK | NOFOLLOW, dir_fd=pfd)
            try:
                s = os.fstat(fd)
                if not stat.S_ISREG(s.st_mode) or s.st_dev != root_dev:
                    raise Refused("Only regular files in the root filesystem are accepted")
                if s.st_size > limit:
                    raise Refused("File exceeds requested size limit")
                before = stat_dict(s)
                data = bytearray()
                while len(data) <= limit:
                    block = os.read(fd, min(65536, limit + 1 - len(data)))
                    if not block:
                        break
                    data.extend(block)
                if len(data) > limit:
                    raise Refused("File grew beyond the size limit")
                attrs = {key: b64(os.getxattr(fd, key)) for key in sorted(os.listxattr(fd))}
                after = stat_dict(os.fstat(fd))
                if not same_identity(before, after) or len(data) != after["size"]:
                    raise Refused("File changed while being read")
                return {"path": path, "data": bytes(data), "sha256": sha(data),
                        "stat": after, "xattrs": attrs}
            finally:
                os.close(fd)

    def list_dir(self, q):
        count = q.get("max_entries", 128)
        if type(count) is not int or not 1 <= count <= 256:
            raise Refused("max_entries must be 1..256")
        with self.directory(q.get("path", "/")) as fd:
            names = sorted(os.listdir(fd))
            entries = []
            for name in names[:count]:
                s = os.stat(name, dir_fd=fd, follow_symlinks=False)
                kind = "directory" if stat.S_ISDIR(s.st_mode) else (
                    "file" if stat.S_ISREG(s.st_mode) else "unsupported")
                entries.append({"name": name, "type": kind, "size": s.st_size,
                                "mode": stat.S_IMODE(s.st_mode)})
        return {"path": q.get("path", "/"), "entries": entries,
                "truncated": len(names) > count}

    def read(self, q):
        limit = q.get("max_bytes", MAX_FILE)
        if type(limit) is not int or not 1 <= limit <= MAX_FILE:
            raise Refused("max_bytes must be 1..1048576")
        snap = self.snapshot(q.get("path"), limit)
        token = uuid.uuid4().hex
        if len(self.reads) >= 16:
            self.reads.pop(next(iter(self.reads)))
        self.reads[token] = snap
        return {"path": snap["path"], "content_b64": b64(snap["data"]),
                "sha256": snap["sha256"], "stat": snap["stat"], "read_token": token}

    def stage(self, q):
        if len(self.stages) >= MAX_STAGES:
            raise Refused("Cancel or commit an existing stage first")
        snap = self.reads.get(q.get("read_token"))
        if snap is None or snap["path"] != q.get("path"):
            raise Refused("An existing file must first be read in this session")
        if q.get("expected_sha256") != snap["sha256"]:
            raise Refused("Expected SHA-256 differs from the read result")
        if snap["stat"]["nlink"] != 1:
            raise Refused("Hardlinked files cannot be atomically replaced")
        text_bytes(snap["data"])
        data = decode_b64(q.get("content_b64"))
        text_bytes(data)
        current = self.snapshot(snap["path"])
        if not same_identity(snap["stat"], current["stat"]) or current["sha256"] != snap["sha256"] or current["xattrs"] != snap["xattrs"]:
            raise Refused("Source changed since read; read again")
        backup = canonical({"schema": "sg-home-usb-backup/1", "path": snap["path"],
                            "filesystem_uuid": self.mount.info["uuid"],
                            "content_b64": b64(snap["data"]), "sha256": snap["sha256"],
                            "stat": snap["stat"], "xattrs": snap["xattrs"]})
        stage_id = uuid.uuid4().hex
        self.stages[stage_id] = {"source": snap, "data": data, "backup_sha256": sha(backup)}
        return {"stage_id": stage_id, "path": snap["path"], "old_sha256": snap["sha256"],
                "new_sha256": sha(data), "backup_b64": b64(backup), "backup_sha256": sha(backup),
                "writes_started": False}

    def atomic_replace(self, stage):
        old, data = stage["source"], stage["data"]
        current = self.snapshot(old["path"])
        if not same_identity(old["stat"], current["stat"]) or current["sha256"] != old["sha256"] or current["xattrs"] != old["xattrs"]:
            raise Refused("Source changed before commit")
        temp_name = ".sg-home-usb-edit-" + uuid.uuid4().hex
        renamed = False
        with self.parent(old["path"]) as (pfd, name, unused):
            fd = os.open(temp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW,
                         0o600, dir_fd=pfd)
            try:
                view = memoryview(data)
                while view:
                    wrote = os.write(fd, view)
                    if wrote <= 0:
                        raise OSError("Short write")
                    view = view[wrote:]
                os.fchown(fd, old["stat"]["uid"], old["stat"]["gid"])
                os.fchmod(fd, old["stat"]["mode"])
                # Remove inherited ACL/xattrs before reproducing the exact old set.
                for key in os.listxattr(fd):
                    if key not in old["xattrs"]:
                        os.removexattr(fd, key)
                for key, value in old["xattrs"].items():
                    os.setxattr(fd, key, base64.b64decode(value, validate=True))
                actual_attrs = {key: b64(os.getxattr(fd, key)) for key in sorted(os.listxattr(fd))}
                s = stat_dict(os.fstat(fd))
                if actual_attrs != old["xattrs"] or any(s[k] != old["stat"][k] for k in ("uid", "gid", "mode")):
                    raise Refused("Replacement metadata cannot be preserved exactly")
                os.fsync(fd)
                os.replace(temp_name, name, src_dir_fd=pfd, dst_dir_fd=pfd)
                renamed = True
                stage["replacement_committed"] = True
                self.last_write_state["replacement_committed"] = True
                os.fsync(pfd)
            finally:
                os.close(fd)
                if not renamed:
                    try:
                        os.unlink(temp_name, dir_fd=pfd)
                        os.fsync(pfd)
                    except FileNotFoundError:
                        pass
        result = self.snapshot(old["path"])
        if result["sha256"] != sha(data) or result["xattrs"] != old["xattrs"]:
            raise Refused("Written file readback or metadata verification failed")
        if any(result["stat"][k] != old["stat"][k] for k in ("mode", "uid", "gid")):
            raise Refused("Written file ownership/mode differs")
        return {"path": old["path"], "old_sha256": old["sha256"],
                "sha256": result["sha256"], "new_sha256": result["sha256"],
                "stat": result["stat"], "backup_sha256": stage["backup_sha256"]}

    def commit(self, q):
        stage_id = q.get("stage_id")
        stage = self.stages.get(stage_id)
        if stage is None:
            raise Refused("Unknown or consumed stage_id")
        if q.get("apply") is not True or q.get("backup_ack_sha256") != stage["backup_sha256"]:
            raise Refused("Explicit apply and durable backup hash acknowledgement are required")
        # Consume before attempting anything: failed commits are never auto-retryable.
        del self.stages[stage_id]
        self.last_write_state = {"writes_started": True, "replacement_committed": False,
                                 "stage_id": stage_id, "backup_sha256": stage["backup_sha256"]}
        self.mount.begin_write()
        try:
            result = self.atomic_replace(stage)
        except Exception as exc:
            self.mount.end_write()
            raise Refused("Commit failed; replacement_committed=%s; inspect before any retry: %s" %
                          (bool(stage.get("replacement_committed")), str(exc)))
        self.mount.end_write()
        # Verify after a full unmount/remount, not only through the writable page cache.
        after = self.snapshot(result["path"])
        if after["sha256"] != result["sha256"]:
            self.mount.poisoned = True
            raise Refused("Post-unmount readback differs; do not retry")
        self.reads.clear()
        return dict(result, read_only=True, clean=self.mount.info["clean"],
                    replacement_committed=True, stage_id=stage_id)

    def acceptance_test(self, q):
        path = q.get("path", "")
        if q.get("apply") is not True or self.acceptance_used:
            raise Refused("Acceptance test requires apply and may run only once per guest")
        if not re.fullmatch(r"/(?:var/tmp|tmp)/sg-home-usb-write-test-[A-Za-z0-9_-]{8,64}\.txt", path):
            raise Refused("Acceptance path must be one dedicated test file under /tmp or /var/tmp")
        with self.parent(path) as (fd, name, unused):
            try:
                os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise Refused("Acceptance path already exists")
        self.acceptance_used = True
        self.last_write_state = {"writes_started": True, "acceptance_test": True,
                                 "path": path, "test_removed": False}
        self.mount.begin_write()
        created = False
        data = b"SG Home USB write acceptance test\n"
        try:
            with self.parent(path) as (pfd, name, unused):
                fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | NOFOLLOW,
                             0o600, dir_fd=pfd)
                created = True
                try:
                    if os.write(fd, data) != len(data):
                        raise OSError("Short acceptance write")
                    os.fsync(fd)
                finally:
                    os.close(fd)
                os.fsync(pfd)
            if self.snapshot(path)["sha256"] != sha(data):
                raise Refused("Acceptance readback mismatch")
        finally:
            try:
                if created:
                    with self.parent(path) as (pfd, name, unused):
                        os.unlink(name, dir_fd=pfd)
                        os.fsync(pfd)
                    self.last_write_state["test_removed"] = True
            finally:
                self.mount.end_write()
        with self.parent(path) as (pfd, name, unused):
            try:
                os.stat(name, dir_fd=pfd, follow_symlinks=False)
            except FileNotFoundError:
                return {"path": path, "test_sha256": sha(data), "removed": True,
                        "read_only": True, "clean": self.mount.info["clean"]}
        raise Refused("Acceptance file remains after cleanup")

    def dispatch(self, q):
        if not isinstance(q, dict):
            raise Refused("Request must be an object")
        op = q.get("op")
        if self.mount.poisoned and op not in ("status", "shutdown"):
            raise Refused("Guest requires shutdown after an I/O/state failure")
        if op == "status":
            return {"read_only": self.mount.read_only, "mounted": self.mount.mounted,
                    "poisoned": self.mount.poisoned, "filesystem": self.mount.info,
                    "stages": len(self.stages), "max_file_bytes": MAX_FILE}
        if op == "list":
            return self.list_dir(q)
        if op == "read":
            return self.read(q)
        if op == "stage_write":
            return self.stage(q)
        if op == "commit_write":
            return self.commit(q)
        if op == "cancel":
            return {"cancelled": self.stages.pop(q.get("stage_id"), None) is not None}
        if op == "acceptance_test":
            return self.acceptance_test(q)
        if op == "shutdown":
            result = self.mount.shutdown()
            self.shutdown_requested = True
            return result
        raise Refused("Unsupported operation")


def emit(value):
    value["protocol"] = PROTOCOL
    sys.stdout.write(canonical(value).decode("ascii") + "\n")
    sys.stdout.flush()


def main():
    if TEMPLATE_CONFIGURED is not True:
        raise Refused("Unconfigured guest reference; review the host and guest configuration first")
    # No configurable real-device path: QEMU must present exactly the bounded root.
    for attempt in range(100):
        if os.path.exists("/dev/vda"):
            break
        time.sleep(0.1)
    mount = MountController()
    guest = Guest(mount)
    emit({"event": "ready", "read_only": True, "filesystem": mount.info,
          "max_file_bytes": MAX_FILE})
    while not guest.shutdown_requested:
        line = sys.stdin.buffer.readline(MAX_LINE + 1)
        if not line:
            mount.shutdown()
            break
        q = {}
        try:
            if len(line) > MAX_LINE or not line.endswith(b"\n"):
                raise Refused("Request line exceeds limit or is incomplete")
            q = json.loads(line)
            result = guest.dispatch(q)
            emit({"id": q.get("id"), "op": q.get("op"), "ok": True, "result": result})
        except Exception as exc:
            emit({"id": q.get("id") if isinstance(q, dict) else None,
                  "op": q.get("op") if isinstance(q, dict) else None, "ok": False,
                  "error": {"type": type(exc).__name__, "message": str(exc)[:1000],
                            "read_only": mount.read_only, "poisoned": mount.poisoned,
                            "last_write_state": guest.last_write_state}})
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        emit({"event": "fatal", "ok": False,
              "error": {"type": type(exc).__name__, "message": str(exc)[:1000]}})
        sys.exit(1)
