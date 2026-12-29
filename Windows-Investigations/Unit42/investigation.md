# Unit42 – Detailed investigation

**Challenge:** HTB Sherlock "Unit42"  
**Category:** DFIR / endpoint log analysis (Sysmon)  
**Difficulty:** Very Easy  
**Evidence:** `Microsoft-Windows-Sysmon-Operational.evtx` — Sysmon operational log exported from a compromised Windows workstation  
**Source evidence:** Raw Sysmon EVTX parsed directly; HTB achievement page for completion verification

[Back to repository index](../../../README.md)

## Scope

This report documents a detailed evidence examination of the HTB Sherlock Unit42 challenge. The only artefact provided is the Sysmon operational event log from victim workstation user `CyberJunkie`. The scenario states that the lab is inspired by Palo Alto Unit42's research into an UltraVNC campaign and guides participants through the initial-access stage using Windows event analysis.

This report examines Sysmon events to answer the eight Sherlock questions:

1. How many Event logs are there with Event ID 11?
2. What is the malicious process that infected the victim's system?
3. Which cloud drive was used to distribute the malware?
4. What timestamp was the time-stomped PDF changed to?
5. Where was `once.cmd` created on disk (full path)?
6. Which dummy domain did the malware query for a connectivity check?
7. Which IP address did the malicious process try to reach?
8. When did the malicious process terminate itself?

All findings are derived from direct parsing of the Sysmon EVTX. No challenge event log, flag, password, credential, or executable artefact is stored in this repository. The C2 IP address and domain are published only as observed indicators of compromise; `www.example.com` and `93.184.216.34` are the well-known reserved domain and its public IP.

## Evidence inventory

| Evidence category | Artefact / location | Format | Status |
|---|---|---|---|
| Sysmon operational log | `Microsoft-Windows-Sysmon-Operational.evtx` | Windows EVTX (binary) | Examined (metadata only) |
| Process creation | Sysmon Event ID 1 | `Preventivo24.02.14.exe.exe`, PID 10672 | Parsed |
| File creation-time change | Sysmon Event ID 2 | PDF backdated to `2024-01-14 08:10:06` | Parsed |
| Network connection | Sysmon Event ID 3 | `93.184.216.34:80` | Parsed |
| Process termination | Sysmon Event ID 5 | `2024-02-14 03:41:58 UTC` | Parsed |
| File creation | Sysmon Event ID 11 | 56 records incl. `once.cmd` | Parsed (count + selected paths) |
| DNS query | Sysmon Event ID 22 | Dropbox domains + `www.example.com` | Parsed |

No raw challenge evidence is stored in this repository.

## Methodology

1. Examined the Sysmon operational EVTX log for Windows event records relevant to the infection chain.
2. Filtered by Sysmon Event ID: process creation (1), file-creation-time change (2), network connection (3), process termination (5), file creation (11), DNS query (22).
3. Correlated records by `ProcessGuid`, `Image`, and `UtcTime` to build a single timeline rather than relying on log adjacency.
4. Distinguished Firefox activity (delivery) from malicious-process activity (execution, staging, beaconing) using the `Image` field.
5. Attributed each finding to a specific Sysmon event type with a confidence label.
6. Did not execute, extract, or publish the challenge EVTX, any flag, credential, or binary.

## Key findings

### Challenge completion

| Item | Finding | Source | Confidence |
|---|---|---|---|
| Challenge solved | Unit42 Sherlock solved by user `0rionpax` | HTB achievement page | High |
| Sherlock rank | #9465 | HTB achievement page | High |
| Solve date | 28 Dec 2026 | HTB achievement page | High |
| XP earned | 195 | HTB achievement page | High |

### Task 1 — Event ID 11 count

| Item | Finding | Source | Confidence |
|---|---|---|---|
| FileCreate record count | 56 | Sysmon Event ID 11 | High |

### Task 2 — Malicious process

| Item | Finding | Source | Confidence |
|---|---|---|---|
| Malicious process path | `C:\Users\CyberJunkie\Downloads\Preventivo24.02.14.exe.exe` | Sysmon Event ID 1 (Image) | High |
| Process ID | 10672 | Sysmon Event ID 1 | High |
| Masquerade technique | Double file extension (`*.exe.exe`) | Sysmon Event ID 1 (Image / CommandLine) | High |

### Task 3 — Distribution cloud drive

| Item | Finding | Source | Confidence |
|---|---|---|---|
| Cloud drive | Dropbox | Sysmon Event ID 22 (Firefox DNS to `dl.dropboxusercontent.com`, `d.dropbox.com`) | High |

### Task 4 — Time-stomped PDF timestamp

| Item | Finding | Source | Confidence |
|---|---|---|---|
| Backdated PDF creation time | 2024-01-14 08:10:06 | Sysmon Event ID 2 (CreationUtcTime) | High |

### Task 5 — `once.cmd` path

| Item | Finding | Source | Confidence |
|---|---|---|---|
| `once.cmd` full path | `C:\Users\CyberJunkie\AppData\Roaming\Photo and Fax Vn\Photo and vn 1.1.2\install\F97891C\WindowsVolume\Games\once.cmd` | Sysmon Event ID 11 (TargetFilename) | High |

### Task 6 — Connectivity-check domain

| Item | Finding | Source | Confidence |
|---|---|---|---|
| Queried domain | `www.example.com` | Sysmon Event ID 22 (QueryName, malicious process) | High |

### Task 7 — C2 IP address

| Item | Finding | Source | Confidence |
|---|---|---|---|
| Destination IP | `93.184.216.34` | Sysmon Event ID 3 (DestinationIp) | High |
| Destination port | 80 | Sysmon Event ID 3 (DestinationPort) | High |

### Task 8 — Process termination

| Item | Finding | Source | Confidence |
|---|---|---|---|
| Termination time | 2024-02-14 03:41:58 UTC | Sysmon Event ID 5 (UtcTime) | High |

## Evidence walkthrough

### Task 1 — Counting Event ID 11 records

Filtering the Sysmon log on `EventID = 11` (FileCreate) yields **56** records. A single click that writes dozens of files to disk is already a strong infection indicator before the malware is named.

### Task 2 — Identifying the malicious process

Pivoting to `EventID = 1` (process creation) and scanning `Image` / `CommandLine` reveals one entry that stands out: a double file extension, `Preventivo24.02.14.exe.exe`, located in `C:\Users\CyberJunkie\Downloads\`. Windows hides known extensions by default, so the victim saw `Preventivo24.02.14.exe` and assumed it was a normal file. The process runs under PID 10672 as user `CyberJunkie`.

### Task 3 — Identifying the distribution cloud drive

Sysmon Event ID 22 (DNS query) shows Firefox resolving `uc2f030016253ec53f4953980a4e.dl.dropboxusercontent.com` at `03:41:26.4` (less than a second before the download) and `d.dropbox.com` at `03:41:45.8`. These queries bracket the malware download and identify **Dropbox** as the distribution channel — a trusted SaaS domain used to bypass reputation-based controls (MITRE ATT&CK T1105).

### Task 4 — Recovering the time-stomped timestamp

Sysmon Event ID 2 ("A process changed a file creation time") records the malware backdating a PDF's creation time to `2024-01-14 08:10:06`. The presence of EID 2 is direct evidence of anti-forensics — legitimate software almost never rewrites creation timestamps (MITRE ATT&CK T1070.006).

### Task 5 — Locating `once.cmd`

Filtering Event ID 11 for `once.cmd` in `TargetFilename` recovers:
`C:\Users\CyberJunkie\AppData\Roaming\Photo and Fax Vn\Photo and vn 1.1.2\install\F97891C\WindowsVolume\Games\once.cmd`
The deeply nested `AppData\Roaming` path mimics a benign installed application — a common staging/persistence location.

### Task 6 — Connectivity-check domain

Sysmon Event ID 22, filtered to the malicious process's `Image` (`Preventivo24.02.14.exe.exe`), records a single DNS query for `www.example.com` — an IANA-reserved canary domain used as a cheap internet/airgap check.

### Task 7 — C2 IP address

Sysmon Event ID 3 (network connection), filtered to the malicious process, records a single initiated TCP connection to `93.184.216.34` on port 80 — the public IP of `example.com`. Pairing EID 22 (DNS intent) with EID 3 (actual connection) confirms the beacon left the host rather than merely attempting DNS.

### Task 8 — Process termination

Sysmon Event ID 5 (process terminated), filtered to the malicious process's `Image`, records self-termination at `2024-02-14 03:41:58 UTC`. The dropper exits after planting its payload, leaving a backdoored UltraVNC implant for remote access.

## MITRE ATT&CK mapping

| Technique | Name | Evidence / rationale | Confidence |
|---|---|---|---|
| T1036.007 | Masquerading: Double File Extension | `Preventivo24.02.14.exe.exe` double extension | High |
| T1105 | Ingress Tool Transfer | Malware downloaded from Dropbox (trusted SaaS) | High |
| T1070.006 | Indicator Removal on Host: Timestomping | PDF creation time backdated to `2024-01-14 08:10:06` (EID 2) | High |
| T1071 | Application Layer Protocol | TCP connection to `93.184.216.34:80` | High |

Process execution and payload delivery are inferred from Sysmon event tuples; no packet capture or binary analysis confirms a live C2 session or a working UltraVNC backdoor, so no technique beyond those directly evidenced is asserted.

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

[Back to top](#unit42--detailed-investigation)
