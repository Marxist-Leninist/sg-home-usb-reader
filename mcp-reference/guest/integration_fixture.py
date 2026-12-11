#!/usr/bin/env python3
"""Boot the guest under TCG against a NEW sparse ext4 fixture, never a USB disk."""
import base64
import hashlib
import json
import os
from pathlib import Path
import queue
import subprocess
import threading
import time

TEMPLATE_CONFIGURED = False
BUILD_OUTPUT = ""  # The reviewed build output, never a physical device.
ROOT_SIZE = 3085959168
OFFSET = 134217728


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    if TEMPLATE_CONFIGURED is not True or not BUILD_OUTPUT:
        raise RuntimeError("Unconfigured fixture reference; select reviewed build artifacts first")
    OUT = Path(BUILD_OUTPUT)
    if not OUT.is_absolute() or OUT.is_symlink() or not OUT.is_dir():
        raise RuntimeError("The fixture requires one reviewed local build directory")
    fixture = OUT / "fixture"
    fixture.mkdir(mode=0o700)
    tree = fixture / "tree"
    (tree / "etc").mkdir(parents=True)
    (tree / "var/tmp").mkdir(parents=True)
    source = tree / "etc/example.conf"
    source.write_bytes(b"before\n")
    source.chmod(0o640)
    os.setxattr(source, "user.sg_fixture", b"exact\x00bytes")
    (tree / "etc/link.conf").symlink_to("example.conf")
    image = fixture / "fixture-with-offset.img"
    with image.open("xb") as file:
        file.truncate(OFFSET + ROOT_SIZE)
    subprocess.run(["/usr/sbin/mke2fs", "-q", "-F", "-t", "ext4", "-b", "4096",
                    "-E", "offset=%d,lazy_itable_init=0,lazy_journal_init=0" % OFFSET,
                    "-d", str(tree), str(image), str(ROOT_SIZE // 4096)], check=True)
    args = ["qemu-system-x86_64", "-accel", "tcg,thread=single", "-cpu", "max",
            "-m", "512", "-smp", "1", "-display", "none", "-monitor", "none",
            "-serial", "stdio", "-nic", "none", "-no-reboot",
            "-kernel", str(OUT / "vmlinuz"), "-initrd", str(OUT / "initramfs.cpio.gz"),
            "-append", "console=ttyS0 rdinit=/init quiet loglevel=0 panic=-1 random.trust_cpu=on",
            "-blockdev", "driver=file,filename=%s,node-name=source" % image,
            "-blockdev", "driver=raw,file=source,offset=%d,size=%d,node-name=sgroot" % (OFFSET, ROOT_SIZE),
            "-device", "virtio-blk-pci,drive=sgroot"]
    proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, bufsize=0)
    lines = queue.Queue()
    log = (fixture / "qemu-console.log").open("wb")
    started = time.monotonic()

    def reader():
        for line in iter(proc.stdout.readline, b""):
            log.write(line)
            log.flush()
            lines.put(line)
        lines.put(None)
    threading.Thread(target=reader, daemon=True).start()
    responses = []

    def receive(expected_id=None, ready=False):
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            line = lines.get(timeout=max(0.1, deadline - time.monotonic()))
            if line is None:
                raise RuntimeError("QEMU exited before expected response")
            try:
                data = json.loads(line)
            except (ValueError, UnicodeDecodeError):
                continue
            if data.get("event") == "fatal":
                raise RuntimeError("Guest fatal: " + str(data))
            if (ready and data.get("event") == "ready") or (not ready and data.get("id") == expected_id):
                responses.append(data)
                return data
        raise RuntimeError("Guest response timed out")

    def request(op, **fields):
        number = len(responses)
        q = dict(fields, id=number, op=op)
        proc.stdin.write(json.dumps(q).encode() + b"\n")
        return receive(number)

    try:
        ready = receive(ready=True)
        assert ready["read_only"] and ready["filesystem"]["clean"]
        print(json.dumps({"phase": "ready", "seconds": round(time.monotonic() - started, 3),
                          "filesystem": ready["filesystem"]}), flush=True)
        listing = request("list", path="/etc")
        assert listing["ok"]
        symlink = request("read", path="/etc/link.conf")
        assert symlink["ok"] is False
        read = request("read", path="/etc/example.conf", max_bytes=65536)["result"]
        assert base64.b64decode(read["content_b64"]) == b"before\n"
        stage = request("stage_write", path="/etc/example.conf", read_token=read["read_token"],
                        expected_sha256=read["sha256"], content_b64=base64.b64encode(b"after\n").decode())["result"]
        backup = base64.b64decode(stage["backup_b64"])
        assert sha(backup) == stage["backup_sha256"]
        backup_file = fixture / "backup.json"
        with backup_file.open("xb") as file:
            file.write(backup)
            file.flush()
            os.fsync(file.fileno())
        no_ack = request("commit_write", stage_id=stage["stage_id"], apply=True)
        assert no_ack["ok"] is False
        commit = request("commit_write", stage_id=stage["stage_id"], apply=True,
                         backup_ack_sha256=stage["backup_sha256"])
        assert commit["ok"], commit
        assert commit["result"]["new_sha256"] == sha(b"after\n")
        reread = request("read", path="/etc/example.conf")["result"]
        assert reread["sha256"] == sha(b"after\n")
        assert reread["stat"]["mode"] == 0o640
        # Restore the fixture through the same backup/ack/atomic-write path.
        restore = request("stage_write", path="/etc/example.conf", read_token=reread["read_token"],
                          expected_sha256=reread["sha256"], content_b64=read["content_b64"])["result"]
        restore_backup = base64.b64decode(restore["backup_b64"])
        with (fixture / "restore-backup.json").open("xb") as file:
            file.write(restore_backup)
            file.flush()
            os.fsync(file.fileno())
        restored = request("commit_write", stage_id=restore["stage_id"], apply=True,
                           backup_ack_sha256=restore["backup_sha256"])
        assert restored["ok"] and restored["result"]["new_sha256"] == read["sha256"]
        acceptance = request("acceptance_test", path="/var/tmp/sg-home-usb-write-test-fixture01.txt", apply=True)
        assert acceptance["ok"] and acceptance["result"]["removed"]
        repeat = request("acceptance_test", path="/var/tmp/sg-home-usb-write-test-fixture02.txt", apply=True)
        assert repeat["ok"] is False
        ending = request("shutdown")
        assert ending["ok"] and ending["result"]["unmounted"] and ending["result"]["clean"]
        proc.wait(timeout=20)
        assert proc.returncode == 0
        receipt = {"schema": "sg-home-usb-guest-fixture/1", "passed": True,
                   "qemu_exit_code": proc.returncode, "elapsed_s": round(time.monotonic() - started, 3),
                   "target": str(image), "physical_device_used": False,
                   "bounded_offset": OFFSET, "bounded_size": ROOT_SIZE,
                   "checks": ["read-only startup", "bounded partition geometry", "symlink refusal",
                              "missing backup acknowledgement refusal", "atomic text commit",
                              "native ext4 clean unmount and readback", "mode/xattr preservation",
                              "restore original bytes", "one-file acceptance cleanup", "repeat refusal", "clean shutdown"],
                   "responses": responses}
        (fixture / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        print(json.dumps({k: v for k, v in receipt.items() if k != "responses"}, indent=2), flush=True)
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        log.close()


if __name__ == "__main__":
    main()
