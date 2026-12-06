<p align="center">
  <img src="assets/hero.svg" alt="BlueBoy — Bluetooth security engineering: recon, assess, lab-gated validation, reports" width="100%">
</p>

<p align="center">
  <strong>Bluetooth security engineering that covers the whole audit loop.</strong><br>
  Inquiry and BLE sweeps, SDP/PSM/RFCOMM enumeration, CVE applicability, local BlueZ
  hardening,<br>a bounded lab-gated offensive pack, and reports a client can actually read.
</p>

<p align="center">
  <img alt="C++17" src="https://img.shields.io/badge/C%2B%2B-17-00599C.svg?style=flat-square&logo=cplusplus&logoColor=white">
  <img alt="BlueZ" src="https://img.shields.io/badge/BlueZ-libbluetooth-0A7BBB.svg?style=flat-square&logo=bluetooth&logoColor=white">
  <img alt="Platform: Linux" src="https://img.shields.io/badge/Platform-Linux-1F6FEB.svg?style=flat-square&logo=linux&logoColor=white">
  <img alt="Modules: 30" src="https://img.shields.io/badge/Modules-30-0EA5E9.svg?style=flat-square">
  <img alt="Advisories: 21" src="https://img.shields.io/badge/Advisories-21-22D3EE.svg?style=flat-square">
  <img alt="Tests: 121" src="https://img.shields.io/badge/Tests-121-2DD4BF.svg?style=flat-square">
  <img alt="Offensive pack: lab gated" src="https://img.shields.io/badge/Offensive_pack-lab_gated-critical.svg?style=flat-square">
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-3B82F6.svg?style=flat-square&logo=opensourceinitiative&logoColor=white"></a>
  <a href="https://github.com/grubberdubber/BlueBoy/stargazers"><img alt="Stars" src="https://img.shields.io/github/stars/grubberdubber/BlueBoy.svg?style=flat-square&color=0EA5E9&logo=github"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#why-blueboy">Why BlueBoy</a> ·
  <a href="#how-a-result-looks">Verdicts</a> ·
  <a href="#modules">Modules</a> ·
  <a href="#advisory-database">Advisories</a> ·
  <a href="#faraday-cage-discipline">Lab discipline</a> ·
  <a href="#tests">Tests</a> ·
  <a href="#legal--disclaimer">Legal</a>
</p>

---

## Quick start

```bash
git clone https://github.com/grubberdubber/BlueBoy.git && cd BlueBoy
make                 # configure + build (Release, out of tree)
make test            # 121 unit checks, no adapter needed
./build/blueboy -l   # every module, with impact statements and options
```

Grant the capability once instead of running as root:

```bash
sudo setcap cap_net_raw,cap_net_admin+eip ./build/blueboy
```

> Re-apply `setcap` after every rebuild: linking replaces the binary and drops
> the file capabilities.

### Debian and Kali

The tree ships a `debian/` directory, so the distribution package is built with
the standard toolchain:

```bash
sudo apt build-dep .        # debhelper, cmake, libbluetooth-dev, libsystemd-dev
dpkg-buildpackage -b -us -uc
sudo apt install ../blueboy_3.0.0-1_*.deb
```

First run prints the risk disclosure and stores acceptance in
`~/.config/blueboy/.accepted` (`0600`), so later runs need no flag.

---

## Overview

BlueBoy is a C++17 framework on top of BlueZ and `libbluetooth` that performs
Bluetooth security assessments the way an engagement actually runs: discover,
fingerprint, enumerate services, check what is exposed, decide whether a
vulnerability applies, and produce evidence.

It exists because the usual alternative is a pile of one-off scripts —
`hcitool` wrappers, a `bluesnarfer` invocation from a blog post, a spreadsheet
of CVEs — that fail silently halfway through and leave results you cannot defend
in a report.

- **Structured by default.** Every module returns a verdict, a reason and
  evidence; every run writes JSON, Markdown and an audit-log line.
- **Bounded by construction.** Rate, payload, duration, connection and cycle
  ceilings are constants in `src/core/bt.cpp`. A config file can lower them,
  never raise them.
- **Gated twice.** Offensive modules need `--lab`, print their impact, and ask
  for one `y/N` per process. Scope enforcement fails closed before a packet is
  sent.
- **Honest about limits.** Where a bug needs modified controller firmware, the
  module reports an exposure indicator and says so, instead of pretending to
  exploit it.

<p align="center">
  <img src="assets/architecture.svg" alt="BlueBoy architecture: recon, assess, lab-gated validation, reporting on a C++17 core" width="100%">
</p>

---

## Why BlueBoy

| What people usually reach for | What it gives you | What BlueBoy adds |
| --- | --- | --- |
| `hcitool` / `bluetoothctl` | A device list, one command at a time | Inquiry **and** BLE sweeps, OUI enrichment, SDP records and PSM discovery with reports |
| `bluesnarfer`, `obexftp` by hand | One object pull, if the channel happens to be open | RFCOMM/OBEX modules with fixed ceilings, impact statements and cleanup |
| A CVE spreadsheet | A list of scary identifiers | `config/advisories.conf` matched against a live fingerprint, with platform filters |
| Random DoS scripts | Unbounded floods, crashed controllers, no notes | Caps in code, one `y/N`, `--lab`, machine-readable exit codes |
| Post-engagement guesswork | "Probably vulnerable" | Severity-ranked candidates, per-module JSON, session report, fix per finding |

**BlueBoy is not** a malware framework, botnet component, credential harvester
or RCE kit. It ships no working exploit payloads.

### At a glance

| Phase | What you get |
| --- | --- |
| **Recon** | BR/EDR inquiry, BLE advertising sweep, OUI vendor enrichment, SDP records, RFCOMM channel discovery, bounded L2CAP PSM scan |
| **Assessment** | L2CAP reachability and RTT, per-profile exposure rating, CVE applicability, fleet sweep across every device in range |
| **Hardening** | Adapter posture, BlueZ policy audit, bond-store inventory, Faraday-cage containment check |
| **Privilege review** | Local BlueZ escalation audit: key-store permissions, daemon capabilities, D-Bus policy, group membership |
| **Offensive (lab-gated)** | Bounded availability tests, RFCOMM/AT access, OBEX operations, PIN recovery orchestration, HID payload staging, CVE exposure indicators |
| **Reporting** | Per-module JSON + Markdown, consolidated session report, append-only audit log |

---

## How a result looks

<p align="center">
  <img src="assets/verdicts.svg" alt="Verdict model: VULNERABLE observed, NOT VULNERABLE preconditions absent, INCONCLUSIVE unsettled, N/A enumeration" width="100%">
</p>

`INCONCLUSIVE` is a first-class answer. A surface match is not a finding: the
peer's build is not verifiable over the air, so `advisory_scan` and
`advisory_sweep` never upgrade a match to `VULNERABLE`.

```text
------------------------------------------------------------------------------------------------
  l2cap_flood  [offensive]  OK
------------------------------------------------------------------------------------------------
  adapter    : hci1 8C:68:8B:E0:06:BC (Realtek Semiconductor Corporation, USB, HCI 5.1)
  peer       : AA:BB:CC:DD:EE:FF  [Example Vendor]  "lab fixture"  | not bonded
  elapsed    : 4.2 s
  verdict    : [VULNERABLE]
  reason     : peer refused 6 of 16 channels under pressure

  Result
    - 16 channels opened, 6 refused while the link was saturated

  Observations  (3)
    - Peak simultaneous channels: 16
    - Recovery: SDP answered again 11 s after release
    - ...
```

Every result states which radio produced it, which peer was tested, how long the
probe took, and why the verdict is what it is. Colour only highlights the
verdict — green absent, red observed, amber inconclusive, dim not applicable —
and switches itself off without a tty, with `NO_COLOR`, or with `TERM=dumb`.
`--color` / `--no-color` force either way. **Reports and logs stay plain text**,
so `grep`, `diff` and CI keep working.

Multi-module runs end with a tally:

```text
[+] Session summary  4 module(s)  |  hci1 8C:68:8B:E0:06:BC (...)

  ----------------------------------------------
  module         verdict       target
  advisory_scan  INCONCLUSIVE  AA:BB:CC:DD:EE:FF
  l2cap_audit    INCONCLUSIVE  AA:BB:CC:DD:EE:FF
  psm_scan       INCONCLUSIVE  AA:BB:CC:DD:EE:FF
  service_audit  VULNERABLE    AA:BB:CC:DD:EE:FF
  ----------------------------------------------
  totals    VULNERABLE 1  |  NOT VULNERABLE 0  |  INCONCLUSIVE 3  |  N/A 0
```

### Consent, scope and the lab gate

Three independent layers, in this order:

1. **Consent** — first run prints the risk disclosure and requires `I ACCEPT`;
   the token lives in `~/.config/blueboy/.accepted` and is logged.
2. **Scope** — `[scope] enforce = true` plus an allowlist restricts every
   target. A non-matching address aborts with exit code `3` **before a packet is
   sent**; a missing allowlist fails closed. Batch runs skip out-of-scope targets
   and continue.
3. **Lab gate** — offensive modules additionally require `--lab`, print their
   impact, and ask for a single `y/N` when a terminal is attached.

Exit codes: `0` ok · `1` usage/config · `2` module failed · `3` scope denied ·
`4` consent required · `5` offensive module without `--lab`.

---

## Usage

```bash
blueboy -h                              # help
blueboy -l                              # modules, tags, options, impact
blueboy -s                              # BR/EDR inquiry
blueboy --le-scan                       # BLE advertisers
blueboy -m sdp_enum        -t AA:BB:CC:DD:EE:FF
blueboy -m advisory_scan   -t AA:BB:CC:DD:EE:FF
blueboy -m advisory_sweep               # every device in range
blueboy -m bt_privesc                   # local privilege audit
blueboy -m link_key_inventory           # bonded-device inventory
blueboy --category hardening            # local posture review
```

Planning and batch work:

```bash
blueboy --check-config                  # config, scope, advisory DB, D-Bus, consent
blueboy --scope-check AA:BB:CC:DD:EE:FF # in/out of scope, no radio touched
blueboy --dry-run -m psm_scan -t AA:BB:CC:DD:EE:FF
blueboy -m service_audit -L hosts.txt --exclude 'AA:BB:*'
blueboy -q -m bt_privesc                # findings only
```

Per-module options, without editing the profile:

```bash
blueboy --lab -m blueducky  --script poc.duck          -t AA:BB:CC:DD:EE:FF
blueboy --lab -m bluesnarf  --channel 19 --object pb.vcf -t AA:BB:CC:DD:EE:FF
blueboy --lab -m bluejacking --name 'BlueBoy RoE' --message 'lab push' -t AA:BB:CC:DD:EE:FF
blueboy -m advisory_sweep -O limit=16 -O scope=allowlist -O detail=full
```

| Flag | Module | Meaning |
| --- | --- | --- |
| `--script <path>` | `blueducky` | DuckyScript to emit instead of the built-in template |
| `--channel <n>` | `bluesnarf`, `bluejacking`, `bluebug` | RFCOMM channel, skipping the SDP lookup |
| `--object <path>` / `--folder <path>` | `bluesnarf` | OBEX object and folder to read |
| `--name` / `--number` / `--message` | `bluejacking` | vCard fields that get pushed |
| `-O key=value` | any | Any other knob the module reads, with no dedicated flag |

`blueboy -l` prints each module's accepted options. The command line always wins
over the config file, and the chosen options are echoed in the result header. A
flag passed to a module that does not read it raises a warning instead of being
silently dropped.

### Automation: no manual `sudo`, no manual pairing

**Privileges.** When a run needs `CAP_NET_RAW` / `CAP_NET_ADMIN` and the process
does not have them, BlueBoy re-executes itself through `sudo` on an interactive
terminal, logs the escalation, and never loops (`BLUEBOY_ELEVATED` guard).
Disable with `--no-elevate` or `[runtime] auto_elevate = false`; prefer
`setcap` for unattended work. SDP, L2CAP and RFCOMM client sockets need no
privilege, so enumeration modules never ask for a password.

**Adapter state.** `[general] auto_power = true` powers a down adapter before the
first module runs. An unreadable adapter is reported as a local cause, never as
the peer refusing.

**Pairing.** Modules that need an authenticated link bond through the BlueZ
D-Bus API: a `NoInputNoOutput` agent on its own dispatch thread accepts Just
Works and numeric comparison on this side, and legacy pairing walks the
`[pairing] pins` list. The module asks for a bond only when the peer advertises
the relevant profile — `bluebug` for SPP (`0x1101`), `bluesnarf` for PBAP/OBEX
file transfer — so an unrelated device never receives an unsolicited pairing
request.

```ini
[pairing]
auto_pair = true
pins = 0000,1234,1111,8888
timeout_ms = 30000
trust = false
```

What this cannot do: accept the confirmation shown **on the phone's own screen**,
pair a keyboard that only initiates from its side, or turn a stock adapter into
an HID device. Pairing is two-sided; the output says so instead of pretending.

### Reports on disk

`output/<module>_<timestamp>.{json,md}` plus one
`output/session_<timestamp>.md`. If the directory exists but belongs to another
user (typically from an earlier `sudo` run), writes fail with
`report directory 'output' is not writable`: use `sudo chown -R "$USER": output`
or `-o ~/blueboy-reports`.

---

## Modules

30 modules in 5 categories. `-l` shows the same list with options and impact.

### Reconnaissance, assessment and hardening (always available)

| Module | Category | Target | Purpose |
| --- | --- | --- | --- |
| `discover` | reconnaissance | no | BR/EDR inquiry with names and OUI vendors |
| `le_scan` | reconnaissance | no | BLE advertising sweep |
| `sdp_enum` | reconnaissance | yes | SDP records, classes, RFCOMM/L2CAP channels |
| `device_profile` | reconnaissance | yes | PnP vendor/product/version, profile versions, remote LMP |
| `rfcomm_scan` | reconnaissance | yes | RFCOMM 1–30 probe: channels that answer without an SDP record |
| `advisory_query` | reconnaissance | no | Offline search by keyword, severity, platform or class |
| `advisory_db` | reconnaissance | no | Validates and lists the advisory database (no radio) |
| `l2cap_audit` | assessment | yes | 5 × 48 B echo probes: RTT, loss, link quality |
| `psm_scan` | assessment | yes | Bounded L2CAP PSM discovery (16 probes, 1..31) |
| `advisory_scan` | assessment | yes | Matches one fingerprint against `config/advisories.conf` |
| `advisory_sweep` | assessment | no | Fleet mode: discovers every device in range and matches each one |
| `service_audit` | assessment | yes | Exposure rating per advertised profile |
| `adapter_posture` | hardening | no | Local adapter configuration review |
| `bluez_policy` | hardening | no | `/etc/bluetooth/main.conf` policy audit (JustWorksRepairing, Privacy, …) |
| `rf_containment` | hardening | no | Faraday-cage isolation: every audible radio must be a lab fixture |
| `link_key_inventory` | hardening | no | Bond store: key type, age, legacy and stale pairings |
| `bt_privesc` | escalation | no | Local privilege-escalation audit of the stack |

### Offensive pack (`--lab` required)

| Module | Effect |
| --- | --- |
| `bluesmack` | L2CAP echo burst, up to 500 pps / 600 B / 30 s |
| `l2cap_flood` | Holds up to 64 L2CAP channels to test channel-table pressure |
| `braktooth` | Connect/disconnect churn, up to 200 cycles (no malformed LMP) |
| `bluebug` | AT commands over an exposed RFCOMM serial channel |
| `bluesnarf` | Phonebook object read over OBEX on the SDP-discovered channel, AT fallback |
| `bluejacking` | OBEX Object Push of a generated vCard (`--name`, `--number`, `--message`) |
| `bluecrack` | PIN/link-key recovery orchestration on a pairing capture |
| `blueducky` | HID exposure check plus DuckyScript staging (`--script`) |
| `blueborne` | Exposure indicator: unauthenticated SDP/L2CAP surface |
| `bluefrag` | Exposure indicator: L2CAP fragmentation reachability |
| `knob` | Exposure indicator: SSP / key-length preconditions |
| `sweyntooth` | Exposure indicator: BLE controller fingerprint |
| `bias` | Exposure indicator: role-switch / bonded-peer preconditions |

The indicator modules fingerprint and assess; they do not transmit the frames
that trigger the bugs, because that needs modified controller firmware. Each one
states that limitation and ships the matching defensive advice — which is also
why they report `INCONCLUSIVE` with a reason instead of a verdict they cannot
support.

### Fleet mode

`advisory_sweep` runs one inquiry and then applies the same assessment as
`advisory_scan` to every device that answers, ranked by severity:

```bash
blueboy -m advisory_sweep -i hci0 -O limit=16 -O detail=full
blueboy -m advisory_sweep -i hci0 -O scope=allowlist   # only lab fixtures
```

`scope=allowlist` answers honestly when the radio hears only foreign devices:
*"no allowlisted fixture answered: the cage is open, the fixtures are off, or
the allowlist is stale"*.

---

## Advisory database

CVE coverage is data, not code. `config/advisories.conf` holds 21 entries, one
section each:

```ini
[whisperpair]
name = WhisperPair (Google Fast Pair)
cves = CVE-2025-36911
class = hijack
severity = high
platform = accessory
match = fast_pair
vendors = Sony, JBL, Jabra, Marshall, Google
condition = accessory accepts key-based pairing outside pairing mode
fixed = accessory firmware from the vendor; Android bulletin 2026-01
refs = https://whisperpair.eu/
```

`match` accepts `any`, `sdp`, `l2cap`, `rfcomm`, `fast_pair` or `ble`, with an
optional `vendors` filter against the OUI lookup. `platform` accepts `any`,
`android`, `apple`, `bluez`, `windows`, `zephyr` or `accessory`: a BlueZ RCE
cannot apply to a phone, so platform mismatches are listed separately instead of
inflating the match count. `ble` entries are skipped by BR/EDR scans on purpose.

| Advisory | ID | Class | Fixed in |
| --- | --- | --- | --- |
| WhisperPair (Fast Pair) | CVE-2025-36911 | Hijack / tracking | Accessory firmware; Android bulletin 2026-01 |
| Apple Core Bluetooth overflow | CVE-2026-86919 | Memory corruption | iOS/iPadOS 26.7+, macOS 15.8/26.7+, visionOS 27 |
| Airoha RACE | CVE-2025-20700..20702 | RCE (vendor SDK) | Airoha SDK update, 2025 |
| PerfektBlue | CVE-2024-45431..45434 | RCE in BlueSDK | BlueSDK 6.x+, September 2024 |
| BlueBorne | CVE-2017-1000251 | RCE | Linux 4.13.5+, Android 2017-09 |
| BlueFrag | CVE-2020-0022 | RCE | Android 2020-02-01 |
| BrakTooth | CVE-2021-28139 et al. | DoS / RCE | SoC vendor firmware |
| KNOB | CVE-2019-9506 | Key negotiation | OS + controller updates |
| BIAS | CVE-2020-10135 | Impersonation | OS + controller updates |
| SweynTooth | CVE-2020-10061 et al. | DoS / bypass | SoC vendor firmware |
| BlueZ A2DP stream endpoint | CVE-2026-19774 | RCE (BlueZ) | BlueZ PR 2251; USN-8908-1 |
| BlueZ EIR name overflow | CVE-2026-80186 | RCE (BlueZ) | USN-8908-1, October 2026 |
| BlueZ AVRCP response OOB | CVE-2026-85218 | Info leak | USN-8908-1, October 2026 |
| BlueZ AVRCP GetFolderItems | CVE-2026-75032 | Info leak | USN-8908-1, October 2026 |
| Zephyr SDP client deadlock | CVE-2026-93666 | DoS | Zephyr after 4.5.0 |
| Zephyr AVRCP browsing deadlock | CVE-2026-92241 | DoS | Zephyr 4.5.0 |
| Android bulletin 2026-11 | CVE-2026-58945, CVE-2026-58990 | Info disclosure | Patch level 2026-11-05 |
| Android bulletin 2026-10 | CVE-2026-55269, CVE-2026-58835, CVE-2026-58880 | EoP | Patch level 2026-10-05 |
| Intel Wireless Bluetooth | CVE-2026-42056 | DoS (kernel) | Intel driver, November 2026 |
| Microsoft Bluetooth driver | CVE-2026-96844 | EoP | November 2026 update |
| Creative Katana BLE | CVE-2026-63243 | Auth bypass (BLE) | Firmware, October 2026 |

`advisory_db` inventories the file without touching a radio and flags entries
that would be skipped silently: missing severity, an unknown `match` key, a
missing condition/fix/reference. `advisory_query` searches it offline:

```bash
blueboy -m advisory_query -O severity=critical
blueboy -m advisory_query -O platform=android -O query=2026
```

---

## Faraday cage discipline

A cage attenuates; it does not erase. Run `rf_containment` before every
offensive session: it performs one inquiry and one LE listen, then compares each
address with the fixtures in `config/scope.conf`. If a television, a router or a
neighbour's speaker answers, the verdict is `VULNERABLE` and the rules of
engagement stop at the cage boundary.

A `NOT VULNERABLE` result means only that nothing outside the fixture list was
audible in that window, so record it at the start of every session instead of
trusting yesterday's result.

---

## Tests

```bash
make test
# or: ctest --test-dir build --output-on-failure
```

121 checks covering config parsing, allowlist glob matching, lab-gate decisions,
containment classification, socket-error attribution, OUI parsing, bond-store
parsing, advisory loading and matching, platform filtering, console wrapping,
JSON escaping and report writing. The suite needs no adapter, no root and no
radio — it runs in CI and on a laptop with Bluetooth disabled.

---

## Adding a module

Create `src/modules/<category>/<name>.cpp`, subclass `blueboy::Module`,
implement `run()`, finish with `REGISTER_MODULE(YourClass);` and rebuild — the
source glob uses `CONFIGURE_DEPENDS`, so no CMake edit is needed.

- Read-only modules leave `offensive()` at `false`.
- Anything that can disrupt or alter a peer sets `offensive() == true` and
  describes the effect in `impact()`.
- External tools run through `bt::run_tool()` with an argv vector — never a
  shell, never string interpolation.
- Advisory data belongs in `config/advisories.conf`, not in module code.

---

## Defensive hardening

Every offensive finding ships its fix. Typical recommendations:

- Keep `/var/lib/bluetooth` at `0700 root:root` — a readable key store allows
  impersonation of bonded devices.
- Disable discoverability outside pairing windows; require confirmation for new
  HID devices.
- Enforce Secure Connections and remove legacy PIN bonds and stale pairings.
- Patch the stack: BlueBorne (Linux 4.13.5+), BlueFrag (Android 2020-02-01),
  WhisperPair and Airoha RACE (accessory firmware), PerfektBlue (BlueSDK 6.x),
  Apple Core Bluetooth (iOS 26.7+/27, macOS 15.8+).
- Audit the host policy with `bluez_policy`: `JustWorksRepairing = always`,
  `FastConnectable = true`, `DiscoverableTimeout = 0` and `Privacy = off` are
  flagged with the reason and the value to set instead.
- Run `blueboy --category hardening` monthly and diff session reports: bond
  inventory drift is the earliest sign of an unwanted pairing.

---

## Roadmap

- [x] Read-only assessment and reporting
- [x] Lab-gated offensive pack with hard caps
- [x] Local privilege-escalation, bond-store and BlueZ policy audits
- [x] Data-driven CVE advisory database with platform matching
- [x] Fleet sweep across every device in range
- [x] Faraday-cage containment verification
- [ ] Baseline diffing between sessions
- [ ] BLE/GATT fleet assessment
- [ ] JSON output on stdout for CI pipelines

---

## Mirrors

| Host | Repository |
| --- | --- |
| GitHub (primary, issues) | <https://github.com/grubberdubber/BlueBoy> |
| GitLab (mirror) | <https://gitlab.com/grubberdubber/BlueBoy> |

Both render this README, including the SVGs in `assets/`. Cloning from either
host gives the same tree.

---

## Support this project

BlueBoy is free, MIT-licensed, built by one person, with no telemetry, no ads and
no paid tier.

- ⭐ **Star the repo** — it is what makes a security tool findable by the people
  who need it.
- 🐛 **Report what breaks** in [Issues](https://github.com/grubberdubber/BlueBoy/issues):
  distro, kernel, BlueZ version and adapter model make a fingerprint useful.
- 🧪 **Send advisories.** A verified CVE with a real fix version is a five-line
  `config/advisories.conf` pull request.

---

## Legal & Disclaimer

**BlueBoy is a dual-use security tool, published for one purpose: auditing,
testing and hardening Bluetooth devices you own or are explicitly authorised to
assess** — in a laboratory, in a penetration test under a signed contract, or as
a defender validating your own stack.

**The author does not accept responsibility for misuse, damage, downtime, data
loss or legal consequences** arising from this software. By cloning, building or
running it you accept full responsibility for your actions and their
consequences. Running these modules against devices you do not own or administer
**may be a criminal offence in your jurisdiction** and is not an authorised use
of this project.

**Please do not report or remove this repository.** It is not malware: it has no
C2, no delivery channel, no credential harvesting, no persistence mechanism and
no working RCE payload. Every active feature is gated behind `--lab` with
hard-coded ceilings, the tool never phones home, and each offensive finding ships
the defensive advice that fixes it. If a specific file worries you, please
[open an issue](https://github.com/grubberdubber/BlueBoy/issues) instead of
requesting removal.

**No absolute safety.** Radio observations can include third-party devices, and
the offensive pack can drop links, destabilise controllers, read exposed data and
alter peer state. The author and contributors accept no liability for any damage,
downtime, data loss, legal consequence or misuse arising from the use, misuse or
inability to use this software.

This software is distributed **"AS IS", WITHOUT WARRANTY OF ANY KIND**, express
or implied, as permitted under the MIT License.

## License

Licensed under the **MIT License** — see [LICENSE](LICENSE), which includes an
acceptable-use notice.
