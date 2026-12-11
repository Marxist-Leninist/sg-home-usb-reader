# Isolated Linux maintenance guest reference

The helper runs from a separate initramfs in a networkless QEMU guest. It does not
boot the USB operating system. Its public `main()` is disabled by the false
`TEMPLATE_CONFIGURED` gate before any device probe or mount. Build and fixture
entry points have separate disabled-source gates.

The helper is not a physical-device identity guard. The Windows worker must verify
the USB, retain the native checked handle, release the GUI filesystem view, take
the filesystem mutex, and expose only the bounded root partition. The host must
pin the filesystem UUID in both `ready` and `status` before staging any change.

## Build and runtime contract

Select and review one new local build directory in `BUILD_OUTPUT`, set the build
gate true, and supply `--output` with that exact directory and `--kernel` with the
installed kernel release. The builder expects the package-owned Python 3.12
interpreter, BusyBox, kernel/modules, `ldd`, `modprobe`, `dpkg-query` and `cpio`.
Creating the archive's device nodes requires suitable local privileges. It does
not install host packages or copy a host initramfs. Configure the helper's gate in
the private source before building; otherwise that image also refuses startup.

Review and hash the resulting kernel and initramfs before transferring them to the
protected host runtime directory. No runtime binary is distributed here. Keep
package licenses and source obligations with any runtime you redistribute.

The host uses TCG, one CPU, 512 MiB memory, `-nic none`, `-display none`,
`-monitor none` and `-no-reboot`. On Windows, the worker uses
`-chardev pipe,id=sgpipe,path=<random32hex> -serial chardev:sgpipe`, with a local
client that verifies the exact QEMU server PID and restricts/rechecks the pipe ACL
before requests. Its writer is UTF-8 without a BOM, and a timed-out write disables
further sends and closes the connection. The Linux-only integration fixture uses
`-serial stdio`. Kernel command line:

```text
console=ttyS0 rdinit=/init quiet loglevel=0 panic=-1 random.trust_cpu=on
```

The raw block node has reference offset 134,217,728 bytes and length 3,085,959,168
bytes. Expose that node as the only virtio block device, `/dev/vda`. Never expose a
whole disk to this guest. Persistent edits must not use a snapshot overlay or
disabled flushes. The helper checks the exact bounded device size and ext4 magic.

## JSON-line protocol

Every request is one JSON line with flat fields and an `id`. Every reply echoes
`id`/`op` and includes `protocol: "sg-home-usb-guest/1"`:

```json
{"id":1,"op":"read","path":"/etc/example.conf","max_bytes":65536}
```

Success has `ok:true,result:{...}`. Failure has `ok:false,error:{type,message,
read_only,poisoned,last_write_state}`. The host must validate envelopes and bounded
line lengths, allow a bounded boot timeout, and preserve uncertainty after a lost
commit reply.

| Message/operation | Fields or result |
|---|---|
| Initial `event:"ready"` | `read_only:true,filesystem:{device_bytes,filesystem_bytes,uuid,state,needs_recovery,clean},max_file_bytes` |
| `status` | `read_only,mounted,poisoned,filesystem,stages,max_file_bytes` |
| `list` | Request `path,max_entries`; result `path,entries,truncated` |
| `read` | Request `path,max_bytes`; result `path,content_b64,sha256,stat,read_token` |
| `stage_write` | Request `path,read_token,expected_sha256,content_b64`; result `stage_id,path,old_sha256,new_sha256,backup_b64,backup_sha256,writes_started:false` |
| `commit_write` | Request `stage_id,apply:true,backup_ack_sha256`; result hashes, metadata, backup hash, `read_only:true,clean:true,replacement_committed:true` |
| `cancel` | Request `stage_id`; result `cancelled` |
| `shutdown` | Result `unmounted:true,clean,filesystem`, then guest poweroff and QEMU exit |

Initial mount is `ro,noload,noatime,nodev,nosuid,noexec`. All writes reject unclean
ext4 state or journal recovery requirements before a writable mount. No repair
tool is invoked. Only previously read existing regular UTF-8 files are staged.
Symlinks, hardlinked edit targets, special files, cross-filesystem paths, traversal,
NUL text and oversized content are refused. Stage/read snapshot counts are bounded.

`stat` has integer `dev,ino,mode,uid,gid,nlink,size,atime_ns,mtime_ns,ctime_ns`.
`mode` contains permission/set-ID/sticky bits. Preserve 64-bit timestamps when
transporting JSON; do not round through floating-point parse/stringify.

## Durable backup acknowledgement

Decode `backup_b64` and save those exact bytes durably. Verify their SHA-256 against
`backup_sha256` before sending that hash in `commit_write`. Never parse/reserialize
the backup before computing the acknowledgement. Canonical encoding is Python
`json.dumps(sort_keys=True,separators=(',',':'),ensure_ascii=True)` as ASCII bytes
without a trailing newline.

Backup schema `sg-home-usb-backup/1` includes path, filesystem UUID, old content,
content hash, stat and base64 xattrs. Commit consumes its stage and rechecks the
file. It writes/fsyncs an exclusive same-directory temporary file, restores
ownership/mode/xattrs, atomically replaces the target and fsyncs the directory,
then verifies after clean unmount/remount. A writable ext4 mount can also update
filesystem metadata. Failed or uncertain commit attempts must not be auto-retried.

## Tests and limits

`test_guest_helper.py` uses temporary regular files with a fake mount controller;
it does not mount or open a block device. The separate `integration_fixture.py`
requires explicit review of its `BUILD_OUTPUT` and gate. It creates a new sparse
file, populates ext4, starts QEMU and exercises commit/restore/clean shutdown. It
does not accept a physical device argument. Its results are local fixture evidence,
not an acceptance claim for any public template or live USB.

The internal `acceptance_test` operation creates and removes one dedicated test
file once per guest session. It is for an explicitly authorized controlled test,
and it is not an MCP tool. The host remains responsible for exclusivity, backups,
honest indeterminate outcomes and avoiding replay after interruption.
