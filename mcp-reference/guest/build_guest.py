#!/usr/bin/env python3
"""Assemble public installed runtimes in an isolated directory; no host installs.

Configure one new isolated build directory and review runtime inputs before use.
All dependencies are copied from Debian/Ubuntu package-owned runtime paths.
No host initramfs, credentials, application configuration, or private OS image.
"""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys


TEMPLATE_CONFIGURED = False
BUILD_OUTPUT = ""  # One explicit new, isolated local directory; never a device.


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for part in iter(lambda: f.read(1024 * 1024), b""):
            h.update(part)
    return h.hexdigest()


def main():
    if TEMPLATE_CONFIGURED is not True or not BUILD_OUTPUT:
        raise RuntimeError("Unconfigured build reference; review and pin one fresh output directory")
    p = argparse.ArgumentParser()
    p.add_argument("--output", required=True)
    p.add_argument("--kernel", required=True)
    a = p.parse_args()
    out = Path(a.output).resolve()
    configured = Path(BUILD_OUTPUT)
    if not configured.is_absolute() or configured.is_symlink() or out != configured.resolve():
        raise RuntimeError("This build requires the exact reviewed local output directory")
    if out.exists() or out == out.parent or not out.parent.is_dir():
        raise RuntimeError("Output must be a new directory under an existing reviewed parent")
    if shutil.disk_usage(out.parent).free < 512 * 1024 * 1024:
        raise RuntimeError("Build requires at least 512 MiB free")
    root = out / "initramfs-root"
    if root.exists():
        raise RuntimeError("Build tree already exists; review before using a fresh build directory")
    out.mkdir(mode=0o700, exist_ok=False)
    root.mkdir(mode=0o700)
    for d in ("bin", "sbin", "usr/bin", "usr/lib", "lib", "lib64", "proc", "sys", "dev", "tmp", "mnt/sgroot", "etc", "run"):
        (root / d).mkdir(parents=True, exist_ok=True)
    os.chmod(root / "tmp", 0o1777)
    copied = set()

    def copy_runtime(source, target=None):
        source = Path(source)
        target = root / (target or str(source).lstrip("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        if target in copied:
            return
        shutil.copy2(source, target, follow_symlinks=True)
        copied.add(target)

    def elf_dependencies(source):
        run = subprocess.run(["ldd", str(source)], capture_output=True, text=True)
        if run.returncode and "not a dynamic executable" not in run.stdout + run.stderr:
            raise RuntimeError("Cannot enumerate runtime dependencies: " + str(source))
        if "not found" in run.stdout:
            raise RuntimeError("A runtime shared library is missing")
        for line in run.stdout.splitlines():
            for lib in re.findall(r"(?:=>\s+)?(/[^\s]+)", line):
                copy_runtime(lib)

    copy_runtime("/usr/bin/busybox", "bin/busybox")
    elf_dependencies("/usr/bin/busybox")
    for name in ("sh", "mount", "umount", "poweroff", "sync", "stty", "sleep", "mkdir", "mknod", "insmod"):
        (root / "bin" / name).symlink_to("busybox")
    pyexe = Path(sys.executable).resolve()
    if str(pyexe) != "/usr/bin/python3.12":
        raise RuntimeError("Use the package-owned /usr/bin/python3.12 interpreter")
    copy_runtime(pyexe, "usr/bin/python3.12")
    (root / "usr/bin/python3").symlink_to("python3.12")
    elf_dependencies(pyexe)
    lib = Path("/usr/lib/python3.12")
    skip = {"__pycache__", "test", "tests", "idlelib", "tkinter", "turtledemo", "ensurepip", "venv", "dist-packages", "site-packages"}
    for base, dirs, files in os.walk(lib):
        dirs[:] = sorted(d for d in dirs if d not in skip)
        for name in sorted(files):
            if name.endswith((".pyc", ".pyo")):
                continue
            source = Path(base) / name
            if source.is_symlink():
                # Standard-library package symlinks must resolve inside its runtime.
                if not str(source.resolve()).startswith(str(lib) + "/"):
                    continue
            copy_runtime(source)
            if ".so" in name:
                elf_dependencies(source)
    helper = Path(__file__).with_name("guest_helper.py")
    shutil.copy2(helper, root / "guest_helper.py")
    module_commands = []
    seen_modules = set()
    for feature in ("ext4", "virtio_pci", "virtio_blk"):
        dep = subprocess.check_output(["modprobe", "--show-depends", "-S", a.kernel, feature], text=True)
        for line in dep.splitlines():
            if line.startswith("insmod "):
                path = line.split()[1]
                if path not in seen_modules:
                    copy_runtime(path)
                    module_commands.append("/bin/insmod " + path)
                    seen_modules.add(path)
            elif not line.startswith("builtin "):
                raise RuntimeError("Unexpected module dependency directive: " + line)
    init = """#!/bin/sh
export PATH=/bin:/sbin:/usr/bin
export PYTHONDONTWRITEBYTECODE=1 PYTHONNOUSERSITE=1 PYTHONUNBUFFERED=1
/bin/mount -t proc proc /proc
/bin/mount -t sysfs sysfs /sys
/bin/mount -t devtmpfs devtmpfs /dev
/bin/mkdir -p /tmp /mnt/sgroot /run
%s
/bin/stty -F /dev/ttyS0 raw -echo
/usr/bin/python3 -I -u /guest_helper.py </dev/ttyS0 >/dev/ttyS0 2>/dev/console
/bin/sync
/bin/poweroff -f
while true; do /bin/sleep 60; done
""" % "\n".join(module_commands)
    (root / "init").write_text(init)
    os.chmod(root / "init", 0o755)
    # Explicit console node permits init stderr even before devtmpfs mount.
    os.mknod(root / "dev/console", stat.S_IFCHR | 0o600, os.makedev(5, 1))
    os.mknod(root / "dev/null", stat.S_IFCHR | 0o666, os.makedev(1, 3))
    kernel_source = Path("/boot/vmlinuz-" + a.kernel)
    kernel = out / "vmlinuz"
    shutil.copy2(kernel_source, kernel)
    entries = ["."] + sorted(str(p.relative_to(root)) for p in root.rglob("*"))
    manifest = []
    for name in entries[1:]:
        file = root / name
        st = file.lstat()
        item = {"path": name, "mode": stat.S_IMODE(st.st_mode), "size": st.st_size}
        if file.is_symlink():
            item["symlink"] = os.readlink(file)
        elif stat.S_ISREG(st.st_mode):
            item["sha256"] = digest(file)
        manifest.append(item)
    archive = out / "initramfs.cpio.gz"
    # cpio ownership is normalized without changing package-owned source files.
    cp = subprocess.Popen(["cpio", "--null", "-o", "--format=newc", "--owner=0:0", "--reproducible"],
                          cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    payload = ("\0".join(entries) + "\0").encode()
    raw, error = cp.communicate(payload)
    if cp.returncode:
        raise RuntimeError(error.decode())
    with open(archive, "wb") as file:
        with gzip.GzipFile(filename="", fileobj=file, mode="wb", compresslevel=6, mtime=0) as gz:
            gz.write(raw)
    package_names = ["linux-image-" + a.kernel, "linux-modules-" + a.kernel,
                     "busybox-static", "python3.12-minimal", "libpython3.12-stdlib"]
    packages = subprocess.run(["dpkg-query", "-W", "-f=${Package} ${Version}\n"] + package_names,
                              capture_output=True, text=True)
    result = {"schema": "sg-home-usb-guest-build/1", "kernel_release": a.kernel,
              "packages": packages.stdout.strip().splitlines(),
              "files": [{"path": str(f), "bytes": f.stat().st_size, "sha256": digest(f)}
                        for f in (kernel, archive, helper, Path(__file__))],
              "initramfs_entries": manifest,
              "scope": "public kernel, BusyBox, Python runtime and helper only; no host initramfs/configuration"}
    (out / "build-manifest.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({k: v for k, v in result.items() if k != "initramfs_entries"}, indent=2))


if __name__ == "__main__":
    main()
