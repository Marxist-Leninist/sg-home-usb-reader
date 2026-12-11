# Verification scope

This is a sanitized configuration template derived from the initial SG Home USB GUI implementation. The original configured build had one installation's acceptance checks for compilation, host guards, raw-source access, GUI and Explorer access, file comparison and copy-out, write denial and account access rules. The original executable and runtime evidence are not part of this public repository.

Publication checks cover the source tree and the first committed tree:

- The private USB serial, GPT disk GUID, account SID, host name, absolute user paths and original runtime receipts are absent.
- Credential-pattern checks cover API tokens, credential assignments, private-key material and authenticated URLs.
- Only original source, manifest, documentation, build instructions and upstream licence texts are included. No executable, dependency DLL, OS image, session transcript or device receipt is included.
- The public reader starts with an empty serial and `Guid.Empty` and rejects this configuration before physical-disk enumeration. The GUI references the same serial constant.
- Read-only access, actual-handle identity verification, GPT validation, exact partition bounds and access-control logic are retained from the configured build.

These checks are not a new hardware acceptance test of the unconfigured public template. A configured build must be compiled and checked against its independently verified target before use. Booting, first-boot resizing, installing the OS and arbitrary-device compatibility are outside this application's validation.
