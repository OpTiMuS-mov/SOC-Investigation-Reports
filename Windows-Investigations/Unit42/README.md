# HTB Sherlock: Unit42

**Category:** DFIR / endpoint log analysis (Sysmon)  
**Difficulty:** Very Easy  
**Evidence described by the challenge:** `Microsoft-Windows-Sysmon-Operational.evtx` — the System Monitor (Sysmon) operational log exported from a compromised Windows workstation  
**Status:** Documented — findings derived from direct Sysmon log analysis; independent reproduction pending

[Back to repository index](../../README.md)

## Scope

This report covers the HTB Sherlock Unit42 lab: a defensive forensics challenge in which the analyst is given **only** a Sysmon operational event log from a victim Windows host and must reconstruct a malware infection chain. The scenario states that Palo Alto's Unit42 researched an UltraVNC campaign in which attackers used a backdoored UltraVNC variant to maintain access; this lab guides participants through the initial-access stage of that campaign using Windows event analysis.

The investigation examines Sysmon events to identify the malicious process, its delivery source, files dropped to disk, timestamp tampering, a connectivity check, a network reachout, and process self-termination. Timestamps are recorded in UTC as stored in the Sysmon `UtcTime` fields. No event log, flag, credential, or challenge artefact is stored in this repository.

## Executive summary

Direct analysis of the Sysmon operational log reconstructs the following infection chain for user `CyberJunkie` on `2024-02-14` (UTC):

1. **Delivery.** A double-extension executable, `Preventivo24.02.14.exe.exe`, was downloaded into `C:\Users\CyberJunkie\Downloads\` from **Dropbox** (Firefox DNS queries to `dl.dropboxusercontent.com` / `d.dropbox.com`, followed by file-creation events).
2. **Execution.** The user ran the malicious binary. Sysmon Event ID 1 records its launch (PID 10672) and a subsequent `msiexec` invocation.
3. **Staging.** Sysmon Event ID 11 records 56 file-creation events, including `once.cmd` dropped under `C:\Users\CyberJunkie\AppData\Roaming\Photo and Fax Vn\Photo and vn 1.1.2\install\F97891C\WindowsVolume\Games\once.cmd`.
4. **Defense evasion.** Sysmon Event ID 2 records time stomping: a PDF's creation time was backdated to `2024-01-14 08:10:06`.
5. **Connectivity check.** Sysmon Event ID 22 records a DNS query for `www.example.com` (an IANA-reserved canary domain).
6. **C2 reachout.** Sysmon Event ID 3 records a TCP connection to `93.184.216.34` (the public IP of `example.com`) on port 80.
7. **Cleanup.** Sysmon Event ID 5 records the malicious process self-terminating at `2024-02-14 03:41:58 UTC`, leaving a backdoored UltraVNC implant behind.

No Sysmon EVTX file, flag, password, or challenge artefact is included in this repository.

## Investigation objectives

1. Count Sysmon Event ID 11 (FileCreate) records.
2. Identify the malicious process that infected the victim.
3. Identify the cloud drive used to distribute the malware.
4. Recover the timestamp the malware backdated a PDF to (time stomping).
5. Recover the full on-disk path where `once.cmd` was created.
6. Identify the dummy domain the malware queried for a connectivity check.
7. Identify the IP address the malicious process tried to reach.
8. Determine when the malicious process terminated itself.
9. Map observed behaviour to MITRE ATT&CK only where supported by evidence.
10. Record limitations and unresolved questions.

## Evidence inventory

| Evidence category | Artefact / location | Format | Status |
|---|---|---|---|
| Sysmon operational log | `Microsoft-Windows-Sysmon-Operational.evtx` | Windows EVTX (binary) | Examined (metadata only) |
| Process creation | Sysmon Event ID 1 | `Preventivo24.02.14.exe.exe`, PID 10672 | Parsed |
| File creation | Sysmon Event ID 11 | 56 records incl. `once.cmd` | Parsed (count + selected paths) |
| Time stomping | Sysmon Event ID 2 | PDF creation time changed | Parsed |
| DNS query | Sysmon Event ID 22 | `dl.dropboxusercontent.com`, `d.dropbox.com`, `www.example.com` | Parsed |
| Network connection | Sysmon Event ID 3 | `93.184.216.34:80` | Parsed |
| Process termination | Sysmon Event ID 5 | `2024-02-14 03:41:58 UTC` | Parsed |

No raw challenge evidence is stored in this repository.

## Methodology

1. Examined the Sysmon operational EVTX log for Windows event records relevant to the infection chain.
2. Filtered by Sysmon Event ID to isolate process creation (1), file-creation-time changes (2), network connections (3), process termination (5), file creation (11), and DNS queries (22).
3. Correlated records by `ProcessGuid`, `Image`, and `UtcTime` to build a single timeline rather than relying on log adjacency.
4. Distinguished Firefox activity (delivery) from malicious-process activity (execution, staging, beaconing) using the `Image` field.
5. Attributed each finding to a specific Sysmon event type with a confidence label.
6. Did not execute, extract, or publish the challenge EVTX, any flag, or any credential.

## Key findings

| Item | Finding | Source | Confidence |
|---|---|---|---|
| Challenge solved | Unit42 Sherlock solved by user `0rionpax` | HTB achievement page | High |
| Sherlock rank | #9465 | HTB achievement page | High |
| Solve date | 28 Dec 2026 | HTB achievement page | High |
| XP earned | 195 | HTB achievement page | High |
| Event ID 11 count | 56 FileCreate records | Sysmon Event ID 11 | High |
| Malicious process | `C:\Users\CyberJunkie\Downloads\Preventivo24.02.14.exe.exe` | Sysmon Event ID 1 (Image) | High |
| Process PID | 10672 | Sysmon Event ID 1 | High |
| Distribution cloud drive | Dropbox | Sysmon Event ID 22 (Firefox DNS to Dropbox) | High |
| Time-stomped PDF timestamp | 2024-01-14 08:10:06 | Sysmon Event ID 2 (CreationUtcTime) | High |
| `once.cmd` path | `C:\Users\CyberJunkie\AppData\Roaming\Photo and Fax Vn\Photo and vn 1.1.2\install\F97891C\WindowsVolume\Games\once.cmd` | Sysmon Event ID 11 (TargetFilename) | High |
| Connectivity-check domain | `www.example.com` | Sysmon Event ID 22 (QueryName) | High |
| C2 IP address | `93.184.216.34` | Sysmon Event ID 3 (DestinationIp) | High |
| C2 port | 80 | Sysmon Event ID 3 (DestinationPort) | High |
| Process termination time | 2024-02-14 03:41:58 UTC | Sysmon Event ID 5 (UtcTime) | High |

## Timeline summary

| # | Time (UTC) | Event | Evidence | Confidence |
|---|------------|-------|----------|------------|
| 1 | 2024-02-14 03:41:26.4 | Firefox DNS query for Dropbox (`dl.dropboxusercontent.com`) | Sysmon EID 22 | High |
| 2 | 2024-02-14 03:41:26.5 | `Preventivo24.02.14.exe.exe` created in `Downloads\` (Firefox download) | Sysmon EID 11 | High |
| 3 | 2024-02-14 03:41:30.4 | Windows tags malware as downloaded from the internet (ADS set) | Sysmon EID 11 | High |
| 4 | 2024-02-14 03:41:45.8 | Firefox DNS query for Dropbox (`d.dropbox.com`) | Sysmon EID 22 | High |
| 5 | 2024-02-14 03:41:56.6 | `Preventivo24.02.14.exe.exe` launched (PID 10672) | Sysmon EID 1 | High |
| 6 | 2024-02-14 03:41:57.9 | Malware starts `msiexec` | Sysmon EID 1 | High |
| 7 | 2024-02-14 03:41:58.4 | Malware writes files to disk, incl. `once.cmd` | Sysmon EID 11 | High |
| 8 | 2024-02-14 03:41:58.4 | Malware backdates a PDF creation time to `2024-01-14 08:10:06` | Sysmon EID 2 | High |
| 9 | 2024-02-14 03:41:58.6 | Malware connects to `93.184.216.34:80` | Sysmon EID 3 | High |
| 10 | 2024-02-14 03:41:58.8 | Malware DNS query for `www.example.com` | Sysmon EID 22 | High |
| 11 | 2024-02-14 03:41:58.8 | Malicious process self-terminates | Sysmon EID 5 | High |

See [timeline.md](timeline.md) for the full chronological sequence.

## Analysis

### 1. Delivery source (Task 3)
Filtering Sysmon Event ID 22 (DNS query) for Firefox shows queries to `uc2f030016253ec53f4953980a4e.dl.dropboxusercontent.com` at `03:41:26.4` and `d.dropbox.com` at `03:41:45.8`, immediately preceding and surrounding the malware download. This identifies **Dropbox** as the cloud drive used to distribute the malware — a trusted SaaS domain used to slip past reputation-based controls (MITRE ATT&CK T1105, Ingress Tool Transfer via a trusted web service).

### 2. Malicious process (Task 2)
Sysmon Event ID 1 (process creation) reveals a double-extension executable:
`C:\Users\CyberJunkie\Downloads\Preventivo24.02.14.exe.exe` (PID 10672).
The `*.exe.exe` name is a classic masquerade: Windows hides known extensions by default, so the victim saw `Preventivo24.02.14.exe` and assumed it was a normal file. Running from `\Downloads\` with an Italian lure name (*preventivo* = "quote/estimate") indicates social-engineering delivery (MITRE ATT&CK T1036.007, Masquerading: Double File Extension).

### 3. File-creation count (Task 1)
Sysmon Event ID 11 (FileCreate) contains **56** records — a single user action that wrote dozens of files to disk, a strong infection indicator before the malware is even named.

### 4. Staging location (Task 5)
Sysmon Event ID 11 records `once.cmd` written to:
`C:\Users\CyberJunkie\AppData\Roaming\Photo and Fax Vn\Photo and vn 1.1.2\install\F97891C\WindowsVolume\Games\once.cmd`
The deeply nested `AppData\Roaming` path mimics a benign installed application — a common staging/persistence location.

### 5. Defense evasion / time stomping (Task 4)
Sysmon Event ID 2 ("A process changed a file creation time") records the malware backdating a PDF's creation time to `2024-01-14 08:10:06`. The presence of EID 2 at all is direct evidence of anti-forensics — legitimate software almost never rewrites creation timestamps (MITRE ATT&CK T1070.006, Timestomp).

### 6. Connectivity check and C2 (Tasks 6–7)
Sysmon Event ID 22 records the malicious process querying `www.example.com` (an IANA-reserved canary domain) — a cheap internet/airgap check. Sysmon Event ID 3 then records the same process initiating a TCP connection to `93.184.216.34:80`, the public IP of `example.com`. Pairing the DNS query (EID 22) with the actual connection (EID 3) confirms the beacon left the host rather than merely attempting DNS. C2 execution is inferred from the network tuple; no packet capture confirms an application-layer exchange.

### 7. Process termination (Task 8)
Sysmon Event ID 5 records the malicious process self-terminating at `2024-02-14 03:41:58 UTC`. Self-termination after dropping the payload is deliberate: the loud, short-lived dropper exits, leaving the quiet, legitimate-looking UltraVNC service for remote access.

## MITRE ATT&CK mapping

| Technique | Name | Evidence / rationale | Confidence |
|---|---|---|---|
| T1036.007 | Masquerading: Double File Extension | `Preventivo24.02.14.exe.exe` double extension | High |
| T1105 | Ingress Tool Transfer | Malware downloaded from Dropbox (trusted SaaS) | High |
| T1070.006 | Indicator Removal on Host: Timestomping | PDF creation time backdated to `2024-01-14 08:10:06` (EID 2) | High |
| T1071 | Application Layer Protocol | TCP connection to `93.184.216.34:80` | High |

No additional techniques are asserted. Process execution and payload delivery are inferred from Sysmon event tuples; no packet capture or binary analysis confirms a live C2 session or a working UltraVNC backdoor.

## Defensive recommendations

1. **Alert on double extensions** (`*.exe.exe`, `*.pdf.exe`) executed from `\Downloads\` and `\AppData\`.
2. **Treat Sysmon Event ID 2 as high-signal.** Legitimate software rarely rewrites file creation times; a SIEM rule on EID 2 surfaces time-stomping with very low noise.
3. **Baseline egress.** A workstation resolving `www.example.com` then connecting straight out is anomalous; canary-domain lookups are a cheap hunting pivot.
4. **Watch trusted-SaaS delivery.** Executables downloaded from Dropbox/Drive/OneDrive deserve content inspection, not a reputation free pass.
5. **Deploy a strong Sysmon config** (e.g. SwiftOnSecurity / Olaf Hartong `sysmon-modular`) so EID 1/2/3/11/22 are all captured with command line and image hashes.

## Limitations

- Findings are limited to what the Sysmon EVTX preserves. No packet capture, browser history, or executable sample was available, so a live C2 session and a working UltraVNC backdoor cannot be confirmed — only the network tuple.
- The exact moment `once.cmd` or other dropped files were executed is not recorded by Sysmon EID 11; only their creation is established.
- No challenge flag, credential, or the EVTX file itself is included in this repository.
- All timestamps are UTC as stored in the Sysmon `UtcTime` fields; no timezone normalization was performed.
- Completion details (rank, XP, solve date) are attributed to the HTB achievement page, not re-derived from the log.

## Conclusion

Unit42 demonstrates that a single, well-configured Sysmon log can reconstruct an entire infection chain: delivery (Dropbox), execution (double-extension binary), staging (56 files including `once.cmd`), evasion (PDF time stomping), connectivity check (`www.example.com`), C2 reachout (`93.184.216.34:80`), and cleanup (dropper self-termination at `03:41:58 UTC`). Correlating DNS (EID 22) with the actual connection (EID 3) is what turns an intent into a confirmed network event. Unit42 was completed by user `0rionpax` (Sherlock rank #9465, 195 XP, 28 Dec 2026) per the HTB achievement page.

## References

- Hack The Box Sherlock: Unit42 — completed lab; challenge evidence remains subject to HTB's sharing rules
- HTB Achievement (sherlock, user `0rionpax`): https://labs.hackthebox.com/achievement/sherlock/3656184/632
- Sysmon (Sysinternals): https://learn.microsoft.com/sysinternals/downloads/sysmon
- Eric Zimmerman's Tools (EvtxECmd / Timeline Explorer): https://ericzimmerman.github.io/
- MITRE ATT&CK: T1036.007 (Double Extension), T1105 (Ingress Tool Transfer), T1070.006 (Timestomp), T1071 (Application Layer Protocol): https://attack.mitre.org/

[Back to top](#htb-sherlock-unit42)
