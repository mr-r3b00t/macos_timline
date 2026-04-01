# macos-log-timeline

A Python tool that reads macOS Unified Log data across six security-relevant event categories and renders a self-contained, interactive HTML timeline suitable for incident response reports and forensic documentation.

```
sudo python3 macos_log_timeline.py --live --hours 24 --output timeline.html
```

---

## Overview

macOS stores the majority of its security-relevant telemetry in the Unified Log — a binary store under `/var/db/diagnostics/` queried via the `log` command-line utility. This tool wraps that interface with targeted predicates for six categories, normalises the output into a consistent schema, and produces a single self-contained HTML file with no external dependencies.

The HTML output is designed to be dropped directly into an incident report or shared with a client: it includes filtering, search, severity triage, and a print/PDF export mode.

---

## Features

- **Three input modes** — live collection, `.logarchive` import, or pre-collected JSON
- **Six event categories** — process, auth/logon, network, app launch, sudo/privesc, app firewall
- **Self-contained HTML output** — no CDN, no JavaScript dependencies, works offline
- **Interactive timeline** — filter by category, severity, free-text search across message/process/subsystem
- **Expandable event rows** — click any event to reveal subsystem, PID, raw log level, and full message
- **Print/PDF export** — controls hidden in print view for clean report inclusion
- **Deduplication** — normalises and deduplicates on (timestamp, message) before rendering

---

## Requirements

| Requirement | Notes |
|---|---|
| Python 3.8+ | Standard library only — no pip dependencies |
| macOS | Required for `--live` and `--archive` modes |
| `sudo` | Recommended for full kernel and auth event visibility in `--live` mode |

The `--json` mode works on any platform and is suitable for offline analysis of pre-collected data.

---

## Installation

```bash
git clone https://github.com/your-org/macos-log-timeline.git
cd macos-log-timeline
# No dependencies to install
```

---

## Usage

### Live collection

Collects from the local macOS system. Runs `log show` with predefined predicates for each category.

```bash
sudo python3 macos_log_timeline.py --live --hours 24 --output timeline.html
```

`--hours` defaults to 24 if not specified.

---

### From a `.logarchive`

Use this against an archive collected from a remote or imaged system.

```bash
python3 macos_log_timeline.py --archive /path/to/system.logarchive --output timeline.html
```

To collect a logarchive from a target system prior to analysis:

```bash
# On the target Mac
sudo log collect --last 24h --output /tmp/collection.logarchive
# Transfer collection.logarchive to your analysis host
```

---

### From pre-collected JSON

Useful when you want to control collection separately, or collect individual category dumps and merge them.

```bash
# Collect individual categories
log show --style json --info --predicate 'subsystem == "com.apple.authd"' > auth.json
log show --style json --info --predicate 'process == "sudo"' > sudo.json

# Feed one or more files to the tool
python3 macos_log_timeline.py --json auth.json sudo.json --output timeline.html
```

The tool accepts multiple `--json` files and merges them before normalisation. Events without a `_category` field are auto-classified based on process name, subsystem, and message keywords.

---

## Event categories

| Badge | Category | Primary sources |
|---|---|---|
| **Process** | Process launch, fork, exec | `com.apple.kernel`, `com.apple.launchd`, `com.apple.xpc` |
| **Auth / Logon** | Login, SSH, unlock, OD auth | `com.apple.authd`, `com.apple.opendirectory`, `sshd`, `login` |
| **Network** | Socket activity, NE | `com.apple.network`, `com.apple.networkextension` |
| **App Launch** | GUI app launch via LaunchServices | `com.apple.runningboard`, `com.apple.coreservices` |
| **Sudo / Privesc** | Privilege escalation | `sudo`, `su`, `osascript` |
| **App Firewall** | ALF allow/deny decisions | `com.apple.alf`, `socketfilterfw` |

---

## Collection predicates

The tool uses the following `log show` predicates internally. You can use these directly for custom collection:

```bash
# Process events
log show --predicate 'subsystem == "com.apple.kernel" OR subsystem == "com.apple.launchd" OR subsystem == "com.apple.xpc"' --style json --info

# Auth / logon
log show --predicate 'subsystem == "com.apple.authd" OR subsystem == "com.apple.opendirectory" OR process == "login" OR process == "sshd"' --style json --info

# Network
log show --predicate 'subsystem == "com.apple.network" OR subsystem == "com.apple.networkextension" OR process == "socketfilterfw"' --style json --info

# App launches
log show --predicate 'subsystem == "com.apple.runningboard" OR subsystem == "com.apple.coreservices"' --style json --info

# Sudo / privilege escalation
log show --predicate 'process == "sudo" OR process == "su" OR eventMessage CONTAINS "TTY=" OR eventMessage CONTAINS "COMMAND="' --style json --info

# App firewall
log show --predicate 'process == "socketfilterfw" OR subsystem == "com.apple.alf"' --style json --info
```

---

## HTML timeline interface

| Control | Function |
|---|---|
| Category pills (header) | Toggle individual categories on/off |
| Search box | Free-text filter across message, process, subsystem, PID |
| Severity dropdown | Filter to `high` (Error/Fault), `medium` (Warning), or `low` (Default) |
| Sort | Oldest first / newest first |
| Limit | Cap rendered events at 200 / 500 / 1000 / all |
| Click any event | Expand full detail: subsystem, PID, raw log level, full message |
| Print / Export PDF | Renders without controls for clean report inclusion |

---

## Operational notes

**Permissions.** Without `sudo`, some subsystems are restricted and will return zero events. Full coverage of `com.apple.kernel`, `com.apple.authd`, and `com.apple.opendirectory` requires root. Run with `sudo` on the target system or collect a logarchive as root and analyse offline.

**macOS Sonoma (14+).** Some subsystems require SIP to be partially relaxed for full event fidelity in live mode. On a forensic image or logarchive this does not apply.

**Volume.** The Unified Log is extremely high-volume. The predicates are intentionally scoped to avoid pulling millions of entries. If extending the predicates, use `--last` or `--start`/`--end` bounds in `log show` to avoid timeouts.

**Timestamps.** All timestamps are normalised to ISO 8601 with timezone offset as emitted by `log show`. The HTML timeline displays in local time as reported by the log.

**Deduplication.** Events are deduplicated on `(timestamp, message[:80])`. In practice, some Unified Log subsystems emit near-identical entries across multiple categories — deduplication reduces noise in the rendered output.

**OpenBSM / auditd.** This tool does not parse `/var/audit/` BSM audit trails. For deeper syscall-level forensics (process creation with full argv, file access, socket calls), enable `auditd` via `/etc/security/audit_control` and use `praudit` or `auditreduce` to process the BSM stream separately.

---

## Output example

```
[+] Live collection — last 24 hours
  [process]     Running: log show --style json --info --predicate 'subsystem == "com.apple.kernel"...'
  [auth]        Running: log show --style json --info --predicate 'subsystem == "com.apple.authd"...'
  [network]     Running: log show --style json --info --predicate 'subsystem == "com.apple.network"...'
  [applaunch]   Running: log show --style json --info --predicate 'subsystem == "com.apple.runningboard"...'
  [sudo]        Running: log show --style json --info --predicate 'process == "sudo"...'
  [appfirewall] Running: log show --style json --info --predicate 'process == "socketfilterfw"...'

[+] Normalising 4,821 raw events
    → 3,204 unique events after normalisation

[✓] Written: timeline.html (1.4 MB, 3,204 events)
    Open in any browser — fully self-contained, no internet required.
```

---

## Extending the tool

**Adding a category.** Add a new entry to the `CATEGORIES` dict at the top of the script with a `label`, `color` (hex), and `predicate` (NSPredicate syntax as accepted by `log show`). The normaliser, renderer, and HTML legend all derive from this dict automatically.

**Custom predicates.** The `predicate` values use the NSPredicate syntax accepted by `log show --predicate`. Fields available for filtering include `subsystem`, `category`, `process`, `processID`, `messageType`, `eventMessage`, and `senderImagePath`. Use `[c]` suffix on string operators for case-insensitive matching.

**Integrating with SIEM.** The normalised event list is embedded as a JSON array in the HTML output. You can extract it for ingestion:

```bash
python3 - << 'EOF'
import re, json
html = open('timeline.html').read()
m = re.search(r'const ALL_EVENTS = (\[.*?\]);', html, re.DOTALL)
events = json.loads(m.group(1))
print(json.dumps(events, indent=2))
EOF
```

---

## Related artefacts

For a complete macOS forensic collection, this tool should be used alongside:

| Artefact | Path | Notes |
|---|---|---|
| TCC database | `/Library/Application Support/com.apple.TCC/TCC.db` | App permission grants (camera, mic, FDA) |
| BSM audit trail | `/var/audit/` | Syscall-level events if `auditd` enabled |
| Application Firewall log | `/var/log/appfirewall.log` | Persistent text log, predates Unified Log |
| wtmp / utmpx | `/var/run/utmpx` | Login session records (binary, parse with `last`) |
| ASL store | `/private/var/log/asl/` | Legacy syslog, partially bridged to Unified Log |
| Quarantine database | `~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2` | Downloaded file history |

---

## Licence

MIT. See `LICENSE`.
