# Configure and review a private deployment

The published source is disabled. Work on a private copy and record hashes of the
final installed files. Nothing here automatically registers a service, contacts a
broker, discovers a USB device, starts a VM or changes the read-only GUI.

## 1. Verify the reader and target

Configure the repository's native reader with one verified USB serial and GPT disk
GUID. Retain model, bus, capacity, native-handle identity, GPT/CRC and partition
checks. Confirm reference geometry independently. Keep physical disk discovery
dynamic. Build and verify the read-only application first. Never replace its
identity pins with wildcards or bypass `VerifiedUsb.Open()`.

## 2. Create private Windows configuration

Copy `windows/profile.example.json` into the protected application MCP directory
as `profile.json`. Fill the verified hostname, current user SID, USB serial,
filesystem UUID, local runtime paths and actual SHA-256 values. Keep the profile
out of public source control. Geometry must agree with the reader.

Configure the bridge's `$app`. Configure the worker's `$app`, `$ExpectedSerial` and
`$ExpectedFilesystemUuid` to the same verified target. Review both scripts before
setting their source-review flags true. All identity/profile checks remain active.
The worker requires the selected current user and does not alter machine security.

Review ACLs for scripts, profile and durable state, and forbid reparse points.
Only the selected user, Administrators and SYSTEM should mutate job state. The
worker also accepts the exact built-in TrustedInstaller servicing SID inherited by
protected Program Files paths; this does not allow an arbitrary writable account.
Create `SGHomeUSB/McpInvocations` and `SGHomeUSB/McpJobs` under Windows ProgramData
with these restrictions. Their paths must agree across components. Runtime
request content and backup bytes are sensitive.

Install reviewed QEMU, kernel and initramfs assets separately and hash the installed
files. The worker checks all three before launch. Preserve TCG, the bounded root
block device, normal flush behavior, no network/display/monitor and finite timeouts.

The Windows worker supplies `-chardev pipe,id=sgpipe,path=<random32hex>` and
`-serial chardev:sgpipe`; QEMU creates the local server pipe. Keep the bare random
name, local-only client, exact server-PID check, anonymous impersonation level,
non-inheritable handles, protected ACL and ACL readback. The QEMU child is retained
before connection begins, and any unresolved child lifetime blocks further edits.
The worker records the actual pipe writer encoding and zero-byte BOM preamble in
private runtime diagnostics. Do not substitute Windows stdio for this transport.

## 3. Adapt the broker contract

The backend assumes a registry MCP tool named `sg_device_call`, with an `admin`
service implementing `agent_coordination`, `admin_run`, `admin_launch_durable` and
`admin_durable_status`. The registry must freshly verify device identity and
machine/user binding before every forwarded call. Leases must enforce exact owner,
resource and token. This broker is a separate required dependency.

Set `DEVICE`, `HOST`, `SID`, `SERIAL`, `BRIDGE`, `WORKER`, `WORKDIR` and `INVOCATIONS`
in the private backend copy. Paths must be explicit local Windows paths without
shell quoting/control characters. `USB_RESOURCE` derives from the configured serial.
Set a narrowly anchored `REGISTRY_URL_RE` for the exact reviewed authenticated
route; the shipped matcher rejects every URL. Retain redirect/proxy refusal and
reject alternate hosts, userinfo, query strings, fragments and arbitrary paths.

Load the registry credential from a private file, preferably using systemd
`LoadCredential`. Never place the actual URL in source, environment values or logs.
The loader requires a mode-0600 private file, or a restricted root-owned credential
supplied through the trusted systemd runtime directory. It rejects oversized or
untrusted files without echoing their content. The service example contains
placeholders and cannot run unchanged.

Set `CONFIGURED_BIND_ADDRESSES` and the environment allowlist to reviewed private
addresses. The source defaults to loopback only. The HTTP listener has an IP
allowlist, not end-user authentication; keep it behind the existing authenticated
private gateway. Configure the protected state directory, listener port and exact
installed bridge/worker hashes. Missing hashes refuse calls. Set
`TEMPLATE_CONFIGURED` true only after reviewing all pins and broker behavior.

## 4. Review the guest build

Follow `guest/README.md`. Configure the guest's own source gate before building and
inspect the archive contents. The build requires one new reviewed local output
directory and an explicitly selected installed kernel. It copies selected
package-owned runtimes, not a host initramfs or private OS image. Do not add host
accounts, application configuration or credentials.

The optional integration fixture creates and formats an exclusive new regular
sparse file, then starts QEMU. It is separate from the offline unit tests and must
never be adapted to a physical disk. Passing it does not establish Windows device
exclusivity.

## 5. Validate the configured installation

Run offline tests, PowerShell parsing and embedded C# compilation. Record final
source/runtime hashes. Validate actual status/list/read through the identity-checked
broker, fresh process observations, durable output envelopes and exclusion between
reads and edits.

For an explicitly authorized controlled edit, use a disposable existing regular
text file, its just-read SHA-256 and a new stable ID. Inspect backup, terminal
receipt, clean shutdown, worker exit and GUI reconnect. Repeating the same ID must
only poll; uncertainty must block further edits. Public offline tests are not a
live acceptance result.

Reconcile uncertainty manually while retaining original job, backup and process
evidence. Inspect surviving QEMU processes and the exact device before releasing
locks or clearing review markers. Do not automatically replay the original edit.
