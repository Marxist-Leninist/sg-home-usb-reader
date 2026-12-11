# Optional MCP write path — disabled reference templates

This directory contains source templates for a scoped MCP backend, Windows
bridge, durable Windows worker, and isolated Linux maintenance guest. The existing
GUI remains a read-only USB filesystem viewer. Adding these files does not
configure or enable an editing service.

**The reference entry points deliberately refuse to run.** Identity values and
protected host paths are empty, the registry URL matcher rejects every URL, and
each executable component has a false `TEMPLATE_CONFIGURED` or
`$TemplateConfigured` source-review gate. Configure a private copy and test that
exact copy; retain every device, filesystem and launch identity check.

These templates depend on an existing device broker that verifies the selected
Windows host and user before each call, supports resource leases, and can launch
and observe a hash-pinned durable process. That broker is not included here.
This directory is a reference implementation, not a plug-and-play deployment.

## Components

| Component | Purpose |
|---|---|
| `backend/sg_home_usb_backend.py` | Four MCP tools, durable request identity, broker leases, fixed-path launch validation, process-exit and terminal-result checks |
| `windows/Invoke-SgUsbTool.ps1` | Read-only DiscUtils access and immutable write-job preparation under the filesystem mutex |
| `windows/Write-SgUsbWorker.ps1` | Device verification, GUI disconnect/reconnect, bounded QEMU guest, durable backup, one commit attempt and readback |
| `guest/guest_helper.py` | Native ext4 operations in the isolated guest; starts read-only and refuses writes on an unclean filesystem |
| `guest/build_guest.py` | Separate initramfs from reviewed package-owned runtime files in a new output directory |
| `guest/integration_fixture.py` | Optional QEMU test against a new sparse file; accepts no physical disk path |

The templates retain the reference root offset of 134,217,728 bytes and root
length of 3,085,959,168 bytes. These are layout constants, not device identities.
The native reader also checks model, capacity, GPT headers, partition-table CRCs
and exact root/EFI/BIOS geometry. Adapting the layout requires coordinated review
across the reader, worker, guest and fixtures.

## Tool scope

| MCP tool | Contract |
|---|---|
| `sg_home_usb_status` | Device/view status, or outcome of an existing write request ID |
| `sg_home_usb_list` | At most 200 entries inside the verified Linux root |
| `sg_home_usb_read` | At most 65,536 bytes from a file inside that root |
| `sg_home_usb_write_text` | Replace one existing, single-link, regular UTF-8 file of at most 65,536 bytes, with its expected SHA-256 and stable request ID |

No public tool accepts arbitrary commands, disk selection, formatting, filesystem
repair, creating arbitrary files or deleting files. File contents are data and are
not executed. The guest's internal acceptance operation is not exposed through MCP.

## Transaction and recovery

The backend reserves a request ID and argument hash before dispatch. An identical
repeated request polls the original attempt; different arguments for that ID are
refused. The host validates the pinned reader and job profile, takes the filesystem
mutex, disconnects the GUI view, and exposes only the root partition to a networkless
QEMU guest. The reader's retained source handle stays read-only. The separate QEMU
path is explicitly writable within that bounded partition for the transaction.

The guest initially mounts `ro,noload,noatime,nodev,nosuid,noexec`. The host checks
filesystem UUID, content hash and metadata, then persists the guest's exact backup
bytes with write-through flush and hash readback. Only that backup hash can
acknowledge commit. The guest rechecks the file, writes a same-directory temporary
file, preserves ownership/mode/xattrs, atomically replaces the target, and verifies
after clean unmount/remount. Old inode and timestamps remain in the backup; they
are not claimed to survive replacement unchanged.

### Windows serial transport

The Windows worker uses QEMU's local named-pipe chardev with a cryptographically
random 32-hex pipe name. It stores the launched process before attempting the
connection. The client checks the named-pipe server PID against that exact QEMU
process, uses anonymous impersonation level and non-inheritable handles, and
restricts and re-reads the pipe ACL before sending requests. The permitted
principals are the pinned current user, SYSTEM and Administrators.

The protocol writer is explicitly UTF-8 without a BOM. Connection and send waits
are bounded to 15 and 10 seconds respectively; a send failure disables further
sends and closes the pipe. QEMU host diagnostics and guest boot text remain
bounded. Protocol JSON, file contents and backups are excluded from the boot tail.
The Linux-only integration fixture retains its stdio transport.

Success requires new-content verification, clean unmount, QEMU exit and restoration
of the prior GUI view. Lost replies after possible commit, missing trustworthy
terminal results, abandoned mutexes or unclean shutdown require manual review.
Any surviving QEMU child also requires review and retains the backend's leases,
even if commit was never dispatched. Before commit, a confirmed exited child
allows the read-only GUI view to be restored; a nonzero exit remains a failed
operation.
An uncertain attempt is never automatically replayed. Keep durable state and
recovery backups private. Storage flush semantics cannot guarantee survival of
every power loss or hardware failure.

## Setup and offline checks

Read [DEPLOYMENT.md](DEPLOYMENT.md). The existing public reader's empty serial and
disk GUID still cause `VerifiedUsb.Open()` to refuse access; these templates do not
bypass that guard.

```sh
cd mcp-reference/backend
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -q test_sg_home_usb_backend
cd ../guest
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -q test_guest_helper
cd ..
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -v
```

Backend tests use a fake registry and synthetic identities. Documentation network
addresses and dummy credentials are test data. Guest tests use temporary ordinary
files and a fake mount controller. Refusal tests check that entry points stop
before external access. These tests do not establish Windows/device/QEMU or
power-loss correctness for any configured deployment.

See [guest/README.md](guest/README.md) for the protocol and build contract, and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for dependencies. No binaries,
OS image, actual profile, credential, live receipt or backup is included.

See [VALIDATION.md](VALIDATION.md) for the completed private deployment checks and their scope.
