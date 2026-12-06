# Kali new-tool request (copy into bugs.kali.org)

Submit at <https://bugs.kali.org> with:

- **Category:** New Tool Requests
- **Reproducibility:** N/A
- **Severity:** minor
- **Priority:** normal

## Summary

BlueBoy - Bluetooth security assessment framework (30 modules, lab-gated offensive pack)

## Description

[Name]
BlueBoy

[Version]
3.0.0 (tag `v3.0.0`; release tarball:
<https://github.com/grubberdubber/BlueBoy/releases/download/v3.0.0/blueboy-3.0.0.tar.gz>)

[Homepage]
<https://github.com/grubberdubber/BlueBoy>

[License]
MIT (Debian-free, DFSG compliant). `debian/copyright` ships the full text.

[Packaging]
The upstream source tree contains a `debian/` directory (debhelper 13, CMake
build, autopkgtest smoke test, manual page). No patches are required and the
build uses only packages in Debian main:

    debhelper-compat (= 13), cmake, libbluetooth-dev, libsystemd-dev, pkg-config

Runtime dependencies: `bluez`, `libbluetooth3`, `libsystemd0`.
Suggested: `obexftp` (only needed by the OBEX modules).

Build and test:

    sudo apt build-dep .
    dpkg-buildpackage -b -us -uc
    blueboy --version
    blueboy -l

The unit suite (121 checks) runs as part of `dpkg-buildpackage` through CTest and
needs no adapter, no root and no radio.

[Dependencies]
BlueZ (`libbluetooth3`) and `libsystemd0` for the optional D-Bus adapter query.
No Python, no vendored libraries, no network access at runtime.

[Similar tools]
`bluesnarfer`, `blueranger`, `spooftooph`, `bluetoothctl`/`hcitool`. BlueBoy is
not a wrapper: it implements the protocol work itself (HCI, L2CAP, RFCOMM, SDP,
OBEX), adds a data-driven CVE applicability engine, structured verdicts and
machine-readable reports, and its offensive modules are bounded and gated.

[Activity]
Actively maintained in 2026; release 3.0.0 published with a signed-off source
tarball and a pinned SHA-512 in the BlackArch PKGBUILD
(<https://github.com/BlackArch/blackarch/pull/5170>).

[How to install]
Build from source with the included `debian/` directory, or install the BlackArch
package (`blueboy`) on Arch-based systems.

[Why Kali]
Kali users currently assemble a Bluetooth assessment from `hcitool`, `bluesnarfer`
and manual OBEX calls. BlueBoy gives them one tool that names the adapter and
the verdict for every result, caps every active test, and produces
JSON/Markdown evidence suitable for a client report, while remaining useful for
defenders auditing their own fleet (`bt_privesc`, `bluez_policy`,
`link_key_inventory`, `rf_containment`).

[Authorised use]
The tool is published for authorised testing only; the offensive pack requires
`--lab`, an optional allowlist and prints its impact before running.
