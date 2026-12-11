# Third-party dependencies

This directory distributes application source and reference configuration only.
It contains no QEMU, Linux kernel, BusyBox, Python runtime, WinFsp, DiscUtils or
filesystem-image binaries. The application-source license does not replace any
dependency's license.

The Windows bridge loads the existing GUI and DiscUtils assemblies. The GUI also
uses WinFsp. Preserve the repository's [third-party notices](../THIRD_PARTY_NOTICES.md),
included upstream license texts, GUI notices and applicable WinFsp linking
conditions when building or distributing a configured application.

The guest build selects installed kernel modules, BusyBox, CPython and their
required libraries. QEMU is installed separately on the Windows host. If you
distribute those binaries or a built initramfs, review their exact versions,
licenses, notices and corresponding-source obligations separately. The application
source license does not cover the runtime archive.

Upstream source and licensing references:

- [QEMU](https://www.qemu.org/) and [QEMU source repository](https://gitlab.com/qemu-project/qemu)
- [Linux kernel licensing rules](https://docs.kernel.org/process/license-rules.html)
- [BusyBox licensing](https://busybox.net/license.html)
- [Python license](https://docs.python.org/3/license.html)
- [WinFsp](https://github.com/winfsp/winfsp)
- [DiscUtils](https://github.com/DiscUtils/DiscUtils)

The build records copied file hashes and installed package versions. Retain that
information with the exact build, and obtain applicable source and notices from
the relevant upstream or package distributor before redistribution.
