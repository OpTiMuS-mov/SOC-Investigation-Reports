# HTB Sherlock: Assistant

**Category:** Windows endpoint forensics / Program Compatibility Assistant (PCA) artefact analysis  
**Difficulty:** Planned  
**Evidence described by the challenge:** Windows compatibility artefacts including `PcaAppLaunchDic.txt`, `PcaGeneralDb0.txt`, `PcaGeneralDb1.txt`, plus application installation/execution, Rclone, Eraser, and KAPE activity  
**Status:** Documented — findings transcribed from raw evidence examination; independent reproduction pending

[Back to repository index](../../README.md)

## Scope

This report covers the HTB Sherlock Assistant lab: a Windows endpoint where Program Compatibility Assistant (PCA) compatibility artefacts and related application execution telemetry are reviewed. The investigation examines `PcaAppLaunchDic.txt`, `PcaGeneralDb0.txt`, and `PcaGeneralDb1.txt` for application execution and installation records, and correlates them with observed Rclone, Eraser, KAPE, and 7-Zip activity. Timestamps retain the timezone specified by the source evidence.

## Executive summary

This investigation documents raw observations from three PCA artefacts extracted from the Assistant Sherlock lab evidence. `PcaAppLaunchDic.txt` contains 25 application launch entries spanning 2025-10-27 to 2026-04-08. `PcaGeneralDb0.txt` contains 16 compatibility database records spanning 2026-02-16 to 2026-04-08, including installer failures, abnormal process exits, and PCA resolver calls. `PcaGeneralDb1.txt` is empty (0 bytes).

Rclone, Eraser, KAPE, and 7-Zip executables appear in the artefacts. Their presence in PCA telemetry indicates the Windows compatibility engine observed them; it does not establish successful execution, malicious intent, data exfiltration, or data destruction. No conclusions about malicious activity are asserted in this report.

## Investigation objectives

1. Examine and validate every record in `PcaAppLaunchDic.txt`, `PcaGeneralDb0.txt`, and `PcaGeneralDb1.txt`.
2. Document application paths, timestamps, PCA flags, resolver information, and result values.
3. Identify installer failure and abnormal process exit records.
4. Correlate Rclone, Eraser, KAPE, and 7-Zip activity across artefacts.
5. Attribute each observation to a specific source with a confidence label.
6. Map observed behaviour to MITRE ATT&CK only where supporting evidence exists.
7. Record limitations and unresolved questions.

## Evidence inventory

| Evidence category | Artefact / location | Purpose | Encoding | Size | Status |
|---|---|---|---|---|---|
| Program Compatibility Assistant | `PcaAppLaunchDic.txt` | Application launch dictionary (paths, timestamps) | No BOM (ANSI/UTF-8) | 2,428 bytes | Examined |
| Program Compatibility Assistant | `PcaGeneralDb0.txt` | General compatibility database (flags, resolvers, results) | UTF-16 LE with BOM | 7,692 bytes | Examined |
| Program Compatibility Assistant | `PcaGeneralDb1.txt` | General compatibility database (secondary) | N/A | 0 bytes | Examined (empty) |

No raw challenge evidence is stored in this repository.

## Methodology

1. Read each PCA artefact directly from the evidence directory without modification.
2. Detect and document file encoding (BOM presence, byte order).
3. Parse every record field-by-field, preserving exact values and field order.
4. Number all records and label each field (timestamp, flag, path, application name, vendor, version, hash, resolver, result).
5. Identify malformed, missing, or unexpected fields without guessing their meaning.
6. Correlate application paths across artefacts by resolving environment variables (`%programfiles%`, `%systemroot%`, `%USERPROFILE%`) and comparing executable names / path suffixes.
7. Separate directly observed evidence from interpretation and hypotheses.
8. Apply MITRE ATT&CK technique IDs only where observed behaviour maps to a published technique with supporting evidence; PCA telemetry alone is insufficient for ATT&CK mapping.
9. Record negative results explicitly (e.g., empty artefact, absent fields).

## Key findings

| Item | Finding | Source | Confidence |
|---|---|---|---|
| `PcaAppLaunchDic.txt` record count | 25 records, pipe-delimited `path|timestamp` | PcaAppLaunchDic.txt | High |
| `PcaGeneralDb0.txt` record count | 16 records, 9 pipe-delimited fields | PcaGeneralDb0.txt | High |
| `PcaGeneralDb1.txt` | Empty file (0 bytes) | PcaGeneralDb1.txt | High |
| `PcaAppLaunchDic.txt` encoding | No BOM, ANSI/UTF-8 | File header bytes | High |
| `PcaGeneralDb0.txt` encoding | UTF-16 LE with BOM | File header bytes | High |
| Rclone observed in PCA artefacts | `...\\rclone-v1.73.3-windows-amd64\\rclone.exe` in both files | PcaAppLaunchDic.txt #20; PcaGeneralDb0.txt #14, #15 | High |
| Eraser observed in PCA artefacts | `Eraser 6.2.0.2996.exe` and `Eraser.exe` | PcaAppLaunchDic.txt #23, #24 | High |
| KAPE observed in PCA artefacts | `gkape.exe` at two paths | PcaAppLaunchDic.txt #17, #25; PcaGeneralDb0.txt #10 | High |
| 7-Zip observed in PCA artefacts | `7zFM.exe` and `7z2600-x64.exe` | PcaAppLaunchDic.txt #19, #22; PcaGeneralDb0.txt #11, #12, #13, #16 | High |
| Installer failure records | 4 records flagged "Installer failed" | PcaGeneralDb0.txt #5, #7, #10, #12 | High |
| Abnormal process exit records | 2 records flagged "Abnormal process exit with code 0x1" | PcaGeneralDb0.txt #11, #14 | High |
| Rclone exfiltration established | Not established — PCA telemetry only | — | — |
| Eraser data destruction established | Not established — PCA telemetry only | — | — |
| KAPE malicious activity established | Not established — PCA telemetry only | — | — |

Findings are limited to directly observed artefact content. No malicious intent, exfiltration, or destruction is claimed.

## Timeline summary

| # | Time | Event | Source | Confidence |
|---|------|-------|--------|------------|
| 1 | 2025-10-27 09:31:49.928 | `D:\setup.exe` logged in PcaAppLaunchDic | PcaAppLaunchDic.txt #1 | High |
| 2 | 2026-02-16 19:40:54.609 | `Exterro_FTK_Imager_(x64).exe` logged | PcaAppLaunchDic.txt #2 | High |
| 3 | 2026-02-16 19:59:53.564 | Notepad v11.2510.14.0 PCA resolve (result 0) | PcaGeneralDb0.txt #1 | High |
| 4 | 2026-02-17 11:22:29.208 | dotnet-runtime-9.0.13 installer logged | PcaAppLaunchDic.txt #7 | High |
| 5 | 2026-02-17 11:27:48.626 | Photos.exe logged | PcaAppLaunchDic.txt #8 | High |
| 6 | 2026-02-17 11:37:53.913 | Photos.exe PCA resolve (result 0) | PcaGeneralDb0.txt #2 | High |
| 7 | 2026-02-19 12:17:41.263 | windowsdesktop-runtime-9.0.13 installer logged | PcaAppLaunchDic.txt #9 | High |
| 8 | 2026-02-19 13:59:10.630 | AppInstaller.exe PCA resolve (result 0) | PcaGeneralDb0.txt #3 | High |
| 9 | 2026-02-19 14:00:41.825 | Notepad v11.2507.26.0 PCA resolve (result 0) | PcaGeneralDb0.txt #4 | High |
| 10 | 2026-02-21 22:15:13.649 | MSIXPackagingTool installer failed | PcaGeneralDb0.txt #5 | High |
| 11 | 2026-02-22 16:33:15.082 | Notepad v11.2501.31.0 logged | PcaAppLaunchDic.txt #14 | High |
| 12 | 2026-02-22 18:51:50.829 | WindowsTerminal v1.18.10301.0 logged | PcaAppLaunchDic.txt #16 | High |
| 13 | 2026-02-22 18:56:36.285 | MSIXPackagingTool installer failed (2nd) | PcaGeneralDb0.txt #7 | High |
| 14 | 2026-02-22 19:13:49.370 | MsixPackageTool.exe logged | PcaAppLaunchDic.txt #12 | High |
| 15 | 2026-02-22 19:25:18.528 | AppInstaller.exe logged | PcaAppLaunchDic.txt #10 | High |
| 16 | 2026-02-22 20:56:11.492 | Notepad v11.2507.26.0 logged | PcaAppLaunchDic.txt #11 | High |
| 17 | 2026-03-04 14:49:39.141 | Notepad v11.2510.14.0 logged | PcaAppLaunchDic.txt #5 | High |
| 18 | 2026-03-04 17:13:04.264 | KAPE gkape.exe installer failed | PcaGeneralDb0.txt #10 | High |
| 19 | 2026-03-04 17:18:03.221 | KAPE gkape.exe (Temp\KAPE path) logged | PcaAppLaunchDic.txt #17 | High |
| 20 | 2026-03-04 18:06:26.595 | Notepad v11.2510.14.0 logged (2nd) | PcaAppLaunchDic.txt #15 | High |
| 21 | 2026-03-11 08:22:16.845 | Notepad v11.2512.26.0 PCA resolve (result 0) | PcaGeneralDb0.txt #8 | High |
| 22 | 2026-03-11 08:54:15.648 | SnippingTool.exe PCA resolve (result 0) | PcaGeneralDb0.txt #9 | High |
| 23 | 2026-04-08 10:12:30.451 | WindowsTerminal v1.23.20211.0 logged | PcaAppLaunchDic.txt #6 | High |
| 24 | 2026-04-08 10:33:11.997 | Notepad v11.2512.26.0 logged | PcaAppLaunchDic.txt #18 | High |
| 25 | 2026-04-08 11:30:26.117 | 7z2600-x64.exe abnormal process exit (0x1) | PcaGeneralDb0.txt #11 | High |
| 26 | 2026-04-08 11:30:26.150 | 7z2600-x64.exe installer failed | PcaGeneralDb0.txt #12 | High |
| 27 | 2026-04-08 11:30:37.758 | 7z2600-x64.exe logged | PcaAppLaunchDic.txt #19 | High |
| 28 | 2026-04-08 11:30:39.242 | 7z2600-x64.exe PCA resolve (result 0) | PcaGeneralDb0.txt #13 | High |
| 29 | 2026-04-08 11:32:00.303 | rclone.exe logged | PcaAppLaunchDic.txt #20 | High |
| 30 | 2026-04-08 11:32:08.187 | rclone.exe abnormal process exit (0x1) | PcaGeneralDb0.txt #14 | High |
| 31 | 2026-04-08 11:32:08.517 | rclone.exe PCA resolve (result 0) | PcaGeneralDb0.txt #15 | High |
| 32 | 2026-04-08 11:37:07.600 | 7zFM.exe logged | PcaAppLaunchDic.txt #22 | High |
| 33 | 2026-04-08 11:40:03.043 | 7zFM.exe PCA resolve (result 0) | PcaGeneralDb0.txt #16 | High |
| 34 | 2026-04-08 11:40:16.828 | WindowsTerminal v1.23.20211.0 logged (2nd) | PcaAppLaunchDic.txt #21 | High |
| 35 | 2026-04-08 11:42:11.726 | Eraser 6.2.0.2996 installer logged | PcaAppLaunchDic.txt #23 | High |
| 36 | 2026-04-08 11:43:38.671 | Eraser.exe logged | PcaAppLaunchDic.txt #24 | High |
| 37 | 2026-04-08 12:00:25.475 | KAPE gkape.exe (Desktop path) logged | PcaAppLaunchDic.txt #25 | High |

See [timeline.md](timeline.md) for the full chronological timeline with field-level detail.

## Analysis

### 1. Program Compatibility Assistant (PCA) artefacts

`PcaAppLaunchDic.txt` is the application launch dictionary. Each record logs an application path and the timestamp when the compatibility engine observed it. `PcaGeneralDb0.txt` is the general compatibility database. Each record includes a timestamp, flag, path, application name, vendor, version, hash, resolver/result string, and result value.

PCA telemetry records that the Windows compatibility engine encountered an executable. It does not, by itself, confirm that the executable launched successfully, completed installation, or performed any specific action.

### 2. `PcaAppLaunchDic.txt` — 25 records

All 25 records were parsed. Fields are pipe-delimited: `path|timestamp`. Encoding is No BOM (ANSI/UTF-8). Timestamps span from 2025-10-27 to 2026-04-08. Applications observed include setup.exe, FTK Imager, CodeMeterCC, Notepad (multiple WindowsApps versions), WindowsTerminal (multiple versions), dotnet-runtime, Photos, windowsdesktop-runtime, AppInstaller, MSIXPackagingTool, winsdksetup, 7z2600-x64, rclone, 7zFM, Eraser installer, Eraser.exe, and KAPE gkape.exe (two paths).

### 3. `PcaGeneralDb0.txt` — 16 records

All 16 records were parsed. Encoding is UTF-16 LE with BOM. Fields are pipe-delimited: `timestamp|flag|path|application name|vendor|version|hash|resolver|result`. Flag values observed: 0, 2, 3. Result categories observed: "PCA resolve is called, resolver name: DetectorShim_KernelDriver, result: 0", "Installer failed", "Abnormal process exit with code 0x1".

### 4. `PcaGeneralDb1.txt` — empty

This file exists but contains 0 bytes. No records are available from this artefact.

### 5. Rclone activity

rclone.exe v1.73.3 appears in:
- PcaAppLaunchDic.txt #20: path `...\rclone-v1.73.3-windows-amd64\rclone.exe`, timestamp 2026-04-08 11:32:00.303
- PcaGeneralDb0.txt #14: flag 2, abnormal process exit with code 0x1, timestamp 2026-04-08 11:32:08.187
- PcaGeneralDb0.txt #15: flag 3, PCA resolve result 0, timestamp 2026-04-08 11:32:08.517

The compatibility engine observed rclone launch, an abnormal exit (~8 seconds later), and a PCA resolve. No destination, transfer volume, or exfiltration is recorded in PCA artefacts. Data exfiltration is not established.

### 6. Eraser activity

Eraser appears in:
- PcaAppLaunchDic.txt #23: `Eraser 6.2.0.2996.exe`, timestamp 2026-04-08 11:42:11.726
- PcaAppLaunchDic.txt #24: `Eraser.exe`, timestamp 2026-04-08 11:43:38.671

Eraser does not appear in PcaGeneralDb0.txt. The installer and executable were observed by the compatibility engine. No erase targets, schedules, or destruction outcomes are recorded. Data destruction is not established.

### 7. KAPE activity

KAPE gkape.exe appears in:
- PcaAppLaunchDic.txt #17: `C:\Windows\Temp\KAPE\KAPE\gkape.exe`, timestamp 2026-03-04 17:18:03.221
- PcaAppLaunchDic.txt #25: `C:\Users\cyberjunkie\Desktop\KAPE\gkape.exe`, timestamp 2026-04-08 12:00:25.475
- PcaGeneralDb0.txt #10: `%systemroot%\Temp\KAPE\KAPE\gkape.exe`, flag 0, installer failed, timestamp 2026-03-04 17:13:04.264

Two different KAPE paths were observed. The Temp\KAPE path also generated an installer failure record ~5 minutes before the launch log. KAPE activity indicates evidence collection tooling was present; it does not establish malicious collection or exfiltration.

### 8. 7-Zip activity

7-Zip appears in:
- PcaAppLaunchDic.txt #19: `7z2600-x64.exe`, timestamp 2026-04-08 11:30:37.758
- PcaAppLaunchDic.txt #22: `7zFM.exe`, timestamp 2026-04-08 11:37:07.600
- PcaGeneralDb0.txt #11: flag 2, abnormal process exit 0x1, timestamp 2026-04-08 11:30:26.117
- PcaGeneralDb0.txt #12: flag 0, installer failed, timestamp 2026-04-08 11:30:26.150
- PcaGeneralDb0.txt #13: flag 3, PCA resolve result 0, timestamp 2026-04-08 11:30:39.242
- PcaGeneralDb0.txt #16: flag 3, PCA resolve result 0, timestamp 2026-04-08 11:40:03.043

The installer failed, an abnormal exit occurred, and PCA resolves were recorded. No archive creation, extraction, or exfiltration is recorded in PCA artefacts.

### 9. Other application activity

Notepad (WindowsApps) appears across 9 records with 4 different versions (11.2510.14.0, 11.2507.26.0, 11.2501.31.0, 11.2512.26.0). WindowsTerminal appears across 3 records with 2 versions (1.23.20211.0, 1.18.10301.0). AppInstaller, MSIXPackagingTool (installer failed twice), Photos, SnippingTool, CodeMeterCC, Exterro FTK Imager, dotnet-runtime, windowsdesktop-runtime, winsdksetup, and setup.exe also appear.

## MITRE ATT&CK mapping

| Technique | Name | Evidence / rationale | Confidence |
|---|---|---|---|
| — | — | No ATT&CK techniques are confirmed. PCA telemetry alone does not establish execution success, exfiltration, destruction, or malicious intent. | — |

The following techniques are noted only as hypotheses requiring validation from additional artefacts (Amcache, UserAssist, Prefetch, Event Logs, file system):

| Potential technique | Name | Basis for hypothesis | Validation required |
|---|---|---|---|
| T1567 | Exfiltration Over Cloud Storage | rclone.exe observed in PCA artefacts | Network logs, rclone config, transfer logs, destination evidence |
| T1070 | Indicator Removal on Host | Eraser.exe observed in PCA artefacts | Eraser logs, deleted file targets, USN journal, MFT records |
| T1002 | Data from Cloud Storage Object | rclone.exe observed | rclone config, cloud storage access logs |

No technique is asserted as confirmed. PCA telemetry is insufficient for ATT&CK mapping.

## Incident response recommendations

Recommendations are provisional and based on observed tooling presence only:

1. **Correlate with additional artefacts:** Review Amcache, UserAssist, Prefetch, ShimCache, and Event Logs (Application-Experience, Security 4688) to confirm whether observed applications executed successfully.
2. **Review rclone usage:** Inspect rclone configuration files and network logs for transfer destinations and volumes before assessing exfiltration.
3. **Review Eraser usage:** Inspect Eraser task configurations and target file paths before assessing data destruction.
4. **Review KAPE usage:** Inspect KAPE target modules and output directories to determine what was collected.
5. **Preserve evidence:** Retain PCA artefacts and correlating artefacts before any remediation.

## Limitations

- Only three PCA artefacts were examined. No Amcache, UserAssist, Prefetch, ShimCache, or Event Log data was available in this environment.
- `PcaGeneralDb1.txt` is empty (0 bytes).
- PCA telemetry confirms the compatibility engine observed an executable; it does not confirm successful execution, installation completion, or any post-execution behaviour.
- Timestamps are recorded as they appear in the artefacts; no timezone normalization was performed.
- File encoding was detected via BOM analysis; no independent validation was performed.
- No challenge archives, credentials, or restricted materials are stored in this repository.

## Conclusion

The Assistant Sherlock PCA artefacts show that the Windows compatibility engine observed numerous applications between 2025-10-27 and 2026-04-08, including Rclone, Eraser, KAPE, and 7-Zip on 2026-04-08. Several installer failures and abnormal process exits were recorded. PCA telemetry alone is insufficient to establish malicious intent, data exfiltration, or data destruction. Further correlation with additional endpoint artefacts is required before any investigative conclusions can be drawn.

## References

- Microsoft Learn: Program Compatibility Assistant (PCA) overview — https://learn.microsoft.com/
- Microsoft Documentation: Application Compatibility and Program Compatibility Assistant
- MITRE ATT&CK: https://attack.mitre.org/
- Hack The Box Sherlock: Assistant (planned lab; challenge evidence remains subject to HTB's sharing rules)

## Reproducibility checklist

- [ ] Re-read `PcaAppLaunchDic.txt` and confirm 25 records with paths and timestamps
- [ ] Re-read `PcaGeneralDb0.txt` (UTF-16 LE) and confirm 16 records with all 9 fields
- [ ] Confirm `PcaGeneralDb1.txt` is empty (0 bytes)
- [ ] Verify file encodings via BOM analysis
- [ ] Correlate paths across artefacts using environment variable resolution
- [ ] Review additional artefacts (Amcache, UserAssist, Prefetch, Event Logs) if available

[Back to top](#htb-sherlock-assistant)
