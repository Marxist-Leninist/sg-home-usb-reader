# Validation summary

**Overall result: PASS for controlled file editing, restoration and repeated-request
behavior in the tested private deployment.** Validation was completed on
2026-12-11 using one Windows computer and one USB device with the reference layout.

The published sources remain **disabled configuration templates**. Their identity
and path pins are empty and their entry points refuse startup until reviewed and
configured. The live results below concern the configured private implementation;
they do not mean an unconfigured checkout can open or edit a device.

## Controlled live checks

| Check | Result |
|---|---|
| Status, directory listing and file read through the two configured gateways | Passed |
| Stale expected-content hash | Refused before the write worker launched |
| Controlled edit of one existing small UTF-8 file | Verified |
| Recovery backup before commit | Exact canonical bytes persisted, flushed and hash-verified before acknowledgement |
| New content | Exact readback verified after guest remount |
| Repeating the completed request through the other gateway | Returned the same original job and worker receipt; no second application |
| Restoration through the other gateway | Verified |
| Independent final file read | Original file contents and uid/gid/mode restored exactly |
| Guest and worker cleanup for both successful operations | Clean unmount, QEMU exit zero, worker exit zero and GUI view restored |
| Serial transport | Exact QEMU pipe owner and restricted ACL verified; UTF-8 writer with no BOM |
| Final coordination state | Leases released, no review marker and no surviving worker-owned QEMU process |

Observed worker elapsed times were approximately 49 seconds for the edit and
26 seconds for restoration, including guest startup and cleanup. The live check
used one small file; the source's 65,536-byte edit limit is not a measured throughput
claim for that maximum size or for other computers.

The Explorer mount remains read-only. Editing is performed separately through the
scoped MCP text-edit worker after the view is disconnected, with device verification,
compare-and-swap, durable backup and cleanup gates.

## Demonstrated capability ranking

The single ranking below uses demonstrated file-operation coverage.

| Rank | Configured implementation | Verified capability |
|---:|---|---|
| 1 | Read-only GUI plus scoped MCP backend | Browse/copy out, API reads, controlled text edit, exact restoration and idempotent repeated requests |
| 2 | Original read-only GUI | Browse and copy out through a verified read-only Explorer view |

## Offline source checks

The sanitized reference passes 46 offline checks: 30 backend fixtures, nine guest
fixtures and seven unconfigured-entry-point refusal checks. All 13 Python source
and test files in the private/public candidate sets parse successfully. The public
worker's embedded C# is byte-identical to the private implementation reviewed and
compiled for the live test. Public entry-point validation also checks that its
configuration guards precede device, process and registry access.

Source scans exclude actual target identifiers, private endpoints, credentials,
runtime requests/results, backup data and runtime binaries. Original GUI source,
licences and its early device-configuration guard remain intact.

## Scope

These results cover one configured Windows/USB combination and file-level
operations. Normal file timestamps changed during edit and restoration. The whole
raw USB image was not asserted to be byte-identical to its original flashed image.
Hardware boot compatibility, arbitrary device/layout support, power-loss behavior
and broad performance are outside this validation.

Private runtime evidence is retained separately. This summary deliberately omits
target identifiers, actual edited paths, file contents and their hashes. Rebuild
and validate a privately configured copy before using it on another target.
