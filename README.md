# SG Home USB Reader

A Windows x64 application that presents an explicitly verified USB's ext4 root as a **read-only drive in File Explorer**, using WinFsp and DiscUtils. It supports browsing and copying files out. It does not write, repair, resize, format, lock, dismount, or physically eject the source device.

This repository contains the initial GUI application's source as a **configuration template**. No device is enabled by default. The expected serial is empty and the expected GPT disk GUID is `Guid.Empty`; `VerifiedUsb.Open()` throws before any disk enumeration or handle opening until both are configured. No compiled executable, device identity, Windows account SID, host name, private path, or runtime receipt is distributed.

## Optional MCP text editing

The Explorer GUI remains read-only. The separate [MCP reference templates](mcp-reference/README.md)
provide scoped text editing through a verified, backed-up Linux maintenance worker.
A configured private deployment completed a controlled edit, exact file restoration
and repeated-request checks on one Windows computer and USB device; see the
[sanitized validation summary](mcp-reference/VALIDATION.md).

The public MCP templates are unconfigured and explicitly disabled. Follow their
private setup and identity-check instructions before use. They do not change the
GUI build or its read-only behavior, and the validation makes no hardware-boot claim.

## Configuration and reference layout

Use a private local copy. Independently establish the intended USB serial and GPT disk GUID, then set `ExpectedSerial` and `ExpectedDiskGuid` in `src/VerifiedUsb.cs`. The GUI uses that same serial constant. Do not commit your configured identifiers to this public repository.

The reference implementation retains a specific model, capacity and image layout. It is **not a universal ext4 mounting tool**. Its current checks require a SanDisk Ultra USB 3.0, capacity 123,010,547,712 bytes, 512-byte sectors, and exactly these partitions:

| Purpose | GPT type GUID | First sector | Sector count |
| --- | --- | ---: | ---: |
| Linux x86-64 root | `4f68bce3-e8cd-4db1-96e7-fbcaf984b709` | 262,144 | 6,027,264 |
| BIOS boot | `21686148-6449-6e6f-744e-656564454649` | 2,048 | 6,144 |
| EFI system | `c12a7328-f81f-11d2-ba4b-00a0c93ec93b` | 8,192 | 253,952 |

The root starts at byte 134,217,728 and is 3,085,959,168 bytes long. These geometry values describe the reference image, not a private device identity. Supporting a different image requires a deliberate code review and fresh verification of all identity, geometry and bounds checks. A first-boot resize can make the reader correctly reject the changed layout.

The native reader discovers the current physical-disk number each time, then pins one read-only handle. It verifies that handle's serial, model, USB bus, device number and capacity. It validates both GPT headers, their agreement and the backup table CRC. If the primary table CRC fails but the backup is valid, it uses the backup only for this read-only view and displays a notice; it does not repair either copy. When both tables are valid, they must be identical. Partition selection uses unique type and exact geometry, allowing slot renumbering. Native reads remain bounded to the selected root partition after the initial metadata checks.

## Build

Target: **Windows x64, .NET Framework 4, C# 5**. Install WinFsp using its official signed distribution. Obtain these dependency DLLs separately:

| Dependency | Reference version | Source |
| --- | --- | --- |
| WinFsp and `winfsp-msil.dll` | 2.2.26323 | [WinFsp releases](https://winfsp.dev/rel/) · [repository](https://github.com/winfsp/winfsp) |
| `DiscUtils.Core.dll` (`net40`) | 0.16.13 | [NuGet package](https://www.nuget.org/packages/DiscUtils.Core/0.16.13) |
| `DiscUtils.Ext.dll` (`net40`) | 0.16.13 | [NuGet package](https://www.nuget.org/packages/DiscUtils.Ext/0.16.13) |
| `DiscUtils.Streams.dll` (`net40`) | 0.16.13 | [NuGet package](https://www.nuget.org/packages/DiscUtils.Streams/0.16.13) |

Place the four DLLs in `lib/`, then run `build.ps1` from PowerShell. The WinFsp native runtime must remain installed. The manifest requests administrator access for physical-disk reads and a global WinFsp mount. No UAC or driver-protection setting is changed.

## Use

After configuring and building your private copy, launch `bin/SGHomeUSB.exe`. The GUI offers Connect/Refresh, Open files, and Disconnect view. It prefers drive S: and chooses another free letter if necessary. Closing the window leaves the view available in the notification area; Exit disconnects and closes it. No sign-in autostart is installed.

The default access-control owner is the Windows identity launching the program. For an explicitly selected local account, `--owner-sid` accepts that account's SID. Access is limited to the owner, SYSTEM and Administrators; the mount is not world-readable. These Windows rules do not reproduce Linux account permissions. Runtime diagnostics may contain locally configured identities and are stored in `%LOCALAPPDATA%\SGHomeUSB`; keep those files private.

`--self-test` runs five host guard checks without USB access. `--probe` checks the configured USB and ext4 root without mounting a drive. `--drive S` chooses a preferred free drive letter. Unplugging causes the retained handle to fail; reconnect and use Connect/Refresh to establish a fresh verified handle.

## Verification and limits

The initial configured implementation was compiled and exercised on one Windows installation, including an actual USB source probe, visible GUI and Explorer view, file comparison and copy-out, write denial, and access-control checks. Those device-specific receipts remain private. They do not establish boot compatibility, security certification, performance, or support for arbitrary devices.

The public revision changes the two identifiers to empty values, makes the GUI reference the reader's serial, and adds the early configuration guard. See `VERIFICATION.md` for what was checked for publication. Rebuild and test your configured copy; no public device-specific executable is supplied.

## Licences

Original source, manifest and documentation: MIT, in `LICENSE`.

WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos. WinFsp has its own GPLv3 licence and FLOSS linking exception. DiscUtils is MIT licensed, with its upstream copyright notices preserved. See `THIRD_PARTY_NOTICES.md` and the exact upstream licence texts in `licenses/`. Dependency binaries and installers are not redistributed here, and the project's MIT licence does not relicense them.
