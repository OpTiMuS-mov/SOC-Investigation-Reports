# Unit42 – Event timeline

All times below are recorded exactly as they appear in the source evidence (UTC, as stored in the Sysmon `UtcTime` fields). No timezone normalization has been performed. Entries are derived from direct Sysmon operational-log analysis (Event IDs 1, 2, 3, 5, 11, 22) and are attributed to specific Sysmon event records. No entries have been re-derived from evidence outside the Sysmon log.

| # | Time (UTC) | Event | Evidence | Confidence |
|---|------------|-------|----------|------------|
| 1 | 2024-02-14 03:41:26.4 | Firefox DNS query for Dropbox (`uc2f030016253ec53f4953980a4e.dl.dropboxusercontent.com`) | Sysmon EID 22 (Image: `firefox.exe`) | High |
| 2 | 2024-02-14 03:41:26.5 | `Preventivo24.02.14.exe.exe` created in `C:\Users\CyberJunkie\Downloads\` (Firefox download) | Sysmon EID 11 | High |
| 3 | 2024-02-14 03:41:30.4 | Windows tags malware as downloaded from the internet (alternate data stream set) | Sysmon EID 11 | High |
| 4 | 2024-02-14 03:41:45.8 | Firefox DNS query for Dropbox (`d.dropbox.com`) | Sysmon EID 22 (Image: `firefox.exe`) | High |
| 5 | 2024-02-14 03:41:56.6 | `Preventivo24.02.14.exe.exe` launched (PID 10672, user `CyberJunkie`) | Sysmon EID 1 | High |
| 6 | 2024-02-14 03:41:57.9 | Malware starts `msiexec` | Sysmon EID 1 | High |
| 7 | 2024-02-14 03:41:58.4 | Malware writes files to disk, including `once.cmd` | Sysmon EID 11 | High |
| 8 | 2024-02-14 03:41:58.4 | Malware backdates a PDF creation time to `2024-01-14 08:10:06` (time stomping) | Sysmon EID 2 | High |
| 9 | 2024-02-14 03:41:58.6 | Malware initiates TCP connection to `93.184.216.34:80` | Sysmon EID 3 | High |
| 10 | 2024-02-14 03:41:58.8 | Malware DNS query for `www.example.com` (connectivity check) | Sysmon EID 22 (Image: `Preventivo24.02.14.exe.exe`) | High |
| 11 | 2024-02-14 03:41:58.8 | Malicious process self-terminates | Sysmon EID 5 | High |

## Important distinction

The timeline records only observable Sysmon evidence. It does not confirm:

- That `once.cmd` or other dropped files were executed (Sysmon EID 11 records creation only)
- That a live C2 session to `93.184.216.34:80` completed (only the initiated TCP connection was recorded)
- That a working UltraVNC backdoor was installed or used (inferred from the scenario, not confirmed by telemetry)
- Any specific task answers or challenge flags beyond what the Sysmon log directly preserves

## Evidence attribution

All timeline entries are attributed to specific Sysmon Event IDs and `UtcTime` fields. Timestamps retain the UTC format recorded in the Sysmon log; no timezone normalization was performed. No raw challenge evidence is included in this repository.

[Back to top](#unit42--event-timeline)
