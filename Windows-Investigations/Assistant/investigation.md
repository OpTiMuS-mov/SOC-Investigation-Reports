# Assistant – Investigation walkthrough

This document records a detailed, artefact-by-artefact examination of the Windows endpoint evidence. All observations are drawn directly from the raw PCA artefacts. No findings are invented, and no conclusions about malicious intent, exfiltration, or destruction are asserted without corroborating evidence.

## Evidence directory

`D:\vs code\HTB practices\Assistant\C\Windows\appcompat\pca\`

## Artefacts examined

| File | Size | Encoding | Records | Status |
|------|------|----------|---------|--------|
| `PcaAppLaunchDic.txt` | 2,428 bytes | No BOM (ANSI/UTF-8) | 25 | Examined |
| `PcaGeneralDb0.txt` | 7,692 bytes | UTF-16 LE with BOM | 16 | Examined |
| `PcaGeneralDb1.txt` | 0 bytes | N/A | 0 | Examined (empty) |

No other artefacts (Amcache, UserAssist, Prefetch, ShimCache, Event Logs) were available in this environment.

## PCA artefact explanation

### `PcaAppLaunchDic.txt`

The Program Compatibility Assistant application launch dictionary. Each record is pipe-delimited with two fields: `path|timestamp`. It logs the path of an executable and the timestamp when the Windows compatibility engine observed it. PCA observation means the compatibility engine encountered the executable; it does not confirm successful execution.

### `PcaGeneralDb0.txt`

The Program Compatibility Assistant general compatibility database. Each record is pipe-delimited with up to nine fields:

1. Timestamp — when the compatibility event occurred
2. Flag — numeric PCA flag (observed values: 0, 2, 3)
3. Path — executable path, potentially using environment variables (`%programfiles%`, `%systemroot%`, `%USERPROFILE%`)
4. Application name — friendly name of the application (may be empty)
5. Vendor — application vendor (may be empty)
6. Version — application version string (may be empty)
7. Hash — file hash / compatibility identifier
8. Resolver / result — descriptive result string (varies by record type)
9. Result value — standalone result value where present

Flag meanings are not documented in the examined artefacts. Observed flag values (0, 2, 3) require external documentation for authoritative interpretation. Result categories observed:

- `PCA resolve is called, resolver name: DetectorShim_KernelDriver, result: 0` — compatibility resolution was attempted
- `Installer failed` — an installer process did not complete successfully
- `Abnormal process exit with code 0x1` — a process exited with a non-zero exit code

### `PcaGeneralDb1.txt`

Empty file (0 bytes). No records available.

## Detailed record examination

### PcaAppLaunchDic.txt — 25 records

Format: `Path | Timestamp`

| # | Path | Timestamp |
|---|------|-----------|
| 1 | D:\setup.exe | 2025-10-27 09:31:49.928 |
| 2 | E:\Exterro_FTK_Imager_(x64).exe | 2026-02-16 19:40:54.609 |
| 3 | C:\Program Files\CodeMeter\Runtime\bin\CodeMeterCC.exe | 2026-02-16 19:42:13.918 |
| 4 | C:\Windows\Installer\MSIA3F4.tmp | 2026-02-16 19:44:41.618 |
| 5 | C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2510.14.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe | 2026-03-04 14:49:39.141 |
| 6 | C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.23.20211.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe | 2026-04-08 10:12:30.451 |
| 7 | C:\Users\cyberjunkie\Downloads\dotnet-runtime-9.0.13-win-x64.exe | 2026-02-17 11:22:29.208 |
| 8 | C:\Program Files\WindowsApps\Microsoft.Windows.Photos_2025.11120.5001.0_x64__8wekyb3d8bbwe\Photos.exe | 2026-02-17 11:27:48.626 |
| 9 | C:\Users\cyberjunkie\Downloads\windowsdesktop-runtime-9.0.13-win-x64.exe | 2026-02-19 12:17:41.263 |
| 10 | C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.27.459.0_x64__8wekyb3d8bbwe\AppInstaller.exe | 2026-02-22 19:25:18.528 |
| 11 | C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2507.26.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe | 2026-02-22 20:56:11.492 |
| 12 | C:\Program Files\WindowsApps\Microsoft.MSIXPackagingTool_1.2024.405.0_x64__8wekyb3d8bbwe\MsixPackageTool.exe | 2026-02-22 19:13:49.370 |
| 13 | C:\Users\cyberjunkie\Downloads\winsdksetup.exe | 2026-02-22 19:27:02.022 |
| 14 | C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2501.31.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe | 2026-02-22 16:33:15.082 |
| 15 | C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2510.14.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe | 2026-03-04 18:06:26.595 |
| 16 | C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.18.10301.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe | 2026-02-22 18:51:50.829 |
| 17 | C:\Windows\Temp\KAPE\KAPE\gkape.exe | 2026-03-04 17:18:03.221 |
| 18 | C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2512.26.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe | 2026-04-08 10:33:11.997 |
| 19 | C:\Users\cyberjunkie\Downloads\7z2600-x64.exe | 2026-04-08 11:30:37.758 |
| 20 | C:\Users\cyberjunkie\Downloads\rclone-v1.73.3-windows-amd64\rclone.exe | 2026-04-08 11:32:00.303 |
| 21 | C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.23.20211.0_x64__8wekyb3d8bbwe\WindowsTerminal.exe | 2026-04-08 11:40:16.828 |
| 22 | C:\Program Files\7-Zip\7zFM.exe | 2026-04-08 11:37:07.600 |
| 23 | C:\Users\cyberjunkie\Downloads\Eraser 6.2.0.2996.exe | 2026-04-08 11:42:11.726 |
| 24 | C:\Program Files\Eraser\Eraser.exe | 2026-04-08 11:43:38.671 |
| 25 | C:\Users\cyberjunkie\Desktop\KAPE\gkape.exe | 2026-04-08 12:00:25.475 |

### PcaGeneralDb0.txt — 16 records

Format: `Timestamp | Flag | Path | Application name | Vendor | Version | Hash | Resolver / Result | Result value`

| # | Timestamp | Flag | Path | Application name | Vendor | Version | Hash | Resolver / Result | Result value |
|---|-----------|------|------|------------------|--------|---------|------|-------------------|--------------|
| 1 | 2026-02-16 19:59:53.564 | 3 | %programfiles%\WindowsApps\Microsoft.WindowsNotepad_11.2510.14.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe | notepad | microsoft corporation | 11.2510.14.0 | 0000375c2f579f3164fe83b51d7590461c5200000904 | PCA resolve is called, resolver name: DetectorShim_KernelDriver, result: 0 | — |
| 2 | 2026-02-17 11:37:53.913 | 3 | %programfiles%\WindowsApps\Microsoft.Windows.Photos_2025.11120.5001.0_x64__8wekyb3d8bbwe\Photos.exe | (empty) | (empty) | (empty) | 0006160fdd24c51a5e9fbbd351baaca661090000ffff | PCA resolve is called, resolver name: DetectorShim_KernelDriver, result: 0 | — |
| 3 | 2026-02-19 13:59:10.630 | 3 | %programfiles%\WindowsApps\Microsoft.DesktopAppInstaller_1.27.459.0_x64__8wekyb3d8bbwe\AppInstaller.exe | microsoft desktop app installer | microsoft corporation | 1.27.460.0 | 0000febc3d8a75a6b7e77b83dc59026edd5900000904 | PCA resolve is called, resolver name: DetectorShim_KernelDriver, result: 0 | — |
| 4 | 2026-02-19 14:00:41.825 | 3 | %programfiles%\WindowsApps\Microsoft.WindowsNotepad_11.2507.26.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe | notepad | microsoft corporation | 11.2507.26.0 | 0006026049e72a6a85a393d0cc960786003400000000 | PCA resolve is called, resolver name: DetectorShim_KernelDriver, result: 0 | — |
| 5 | 2026-02-21 22:15:13.649 | 0 | %programfiles%\WindowsApps\Microsoft.MSIXPackagingTool_1.2024.405.0_x64__8wekyb3d8bbwe\MsixPackageTool.exe | (empty) | microsoft corporation | 1.0.240405011-develop | 000680fb2a3f451e2925bdf1fb9f5d65f00100000000 | Installer failed | — |
| 6 | 2026-02-22 16:58:28.378 | 3 | %programfiles%\WindowsApps\Microsoft.WindowsNotepad_11.2510.14.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe | notepad | microsoft corporation | 11.2510.14.0 | 000698105ebeca826b46a7a0430c7b2e6d0a00000000 | PCA resolve is called, resolver name: DetectorShim_KernelDriver, result: 0 | — |
| 7 | 2026-02-22 18:56:36.285 | 0 | %programfiles%\WindowsApps\Microsoft.MSIXPackagingTool_1.2024.405.0_x64__8wekyb3d8bbwe\MsixPackageTool.exe | (empty) | microsoft corporation | 1.0.240405011-develop | 0000099cd6b00125330619d5b4a90f3c7c0400000904 | Installer failed | — |
| 8 | 2026-03-11 08:22:16.845 | 3 | %programfiles%\WindowsApps\Microsoft.WindowsNotepad_11.2512.26.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe | notepad | microsoft corporation | 11.2512.26. | 0006562802664359ed545e1f1921db73958f00000000 | PCA resolve is called, resolver name: DetectorShim_KernelDriver, result: 0 | — |
| 9 | 2026-03-11 08:54:15.648 | 3 | %programfiles%\WindowsApps\Microsoft.ScreenSketch_11.2601.0.0_x64__8wekyb3d8bbwe\SnippingTool\SnippingTool.exe | snipping tool | microsoft corporation | 11.2601.0.0 | 00062b88daf6f75fc35a41c3da3a15125cdd00000000 | PCA resolve is called, resolver name: DetectorShim_KernelDriver, result: 0 | — |
| 10 | 2026-03-04 17:13:04.264 | 0 | %systemroot%\Temp\KAPE\KAPE\gkape.exe | gkape | kroll | 1.3.0.2 | 00060dd1e4f4df8e5c618eb14b27cdd8ae1b00000000 | Installer failed | — |
| 11 | 2026-04-08 11:30:26.117 | 2 | %USERPROFILE%\Downloads\7z2600-x64.exe | 7-zip | igor pavlov | 26.00 | 0006ceb1b34ea9ee5ea546f4209ed0464b3e00000904 | Abnormal process exit with code 0x1 | — |
| 12 | 2026-04-08 11:30:26.150 | 0 | %USERPROFILE%\Downloads\7z2600-x64.exe | 7-zip | igor pavlov | 26.00 | 0006ceb1b34ea9ee5ea546f4209ed0464b3e00000904 | Installer failed | — |
| 13 | 2026-04-08 11:30:39.242 | 3 | %USERPROFILE%\Downloads\7z2600-x64.exe | 7-zip | igor pavlov | 26.00 | 0006ceb1b34ea9ee5ea546f4209ed0464b3e00000904 | PCA resolve is called, resolver name: DetectorShim_KernelDriver, result: 0 | — |
| 14 | 2026-04-08 11:32:08.187 | 2 | %USERPROFILE%\Downloads\rclone-v1.73.3-windows-amd64\rclone.exe | rclone | https://rclone.org | 1.73.3 | 000670af489e246bd6ef5defc28cdd97cd5700000000 | Abnormal process exit with code 0x1 | — |
| 15 | 2026-04-08 11:32:08.517 | 3 | %USERPROFILE%\Downloads\rclone-v1.73.3-windows-amd64\rclone.exe | rclone | https://rclone.org | 1.73.3 | 000670af489e246bd6ef5defc28cdd97cd5700000000 | PCA resolve is called, resolver name: DetectorShim_KernelDriver, result: 0 | — |
| 16 | 2026-04-08 11:40:03.043 | 3 | %programfiles%\7-Zip\7zFM.exe | 7-zip | igor pavlov | 26.00 | 0006ceb1b34ea9ee5ea546f4209ed0464b3e00000904 | PCA resolve is called, resolver name: DetectorShim_KernelDriver, result: 0 | — |

## Malformed, missing, and unexpected fields

| Record | Observation |
|--------|-------------|
| PcaGeneralDb0.txt #2 | Application name, Vendor, and Version fields are empty (consecutive empty fields). Other Photos records would be needed to determine if this is normal. |
| PcaGeneralDb0.txt #5 | Application name empty. Version `1.0.240405011-develop` contains a pre-release suffix. |
| PcaGeneralDb0.txt #7 | Application name empty. |
| PcaGeneralDb0.txt #8 | Version `11.2512.26.` appears truncated (trailing dot). |
| PcaGeneralDb0.txt #10 | Flag value `0`; path uses `%systemroot%` environment variable. |
| PcaGeneralDb0.txt #11 | Flag value `2`; result is "Abnormal process exit with code 0x1". |
| PcaGeneralDb0.txt #12 | Flag value `0`; result is "Installer failed". |
| PcaGeneralDb0.txt #14 | Flag value `2`; Vendor is a URL (`https://rclone.org`) rather than a company name. |
| PcaGeneralDb0.txt #15 | Flag value `3`; standard resolver record. |

No records exceed 9 fields. Record 2 has empty fields where data exists in other records (e.g., Notepad records #1, #4, #6 populate Application name, Vendor, Version).

## Application-specific investigations

### Rclone

**Observed in:**
- PcaAppLaunchDic.txt #20: `...\rclone-v1.73.3-windows-amd64\rclone.exe` | 2026-04-08 11:32:00.303
- PcaGeneralDb0.txt #14: flag 2, abnormal process exit with code 0x1 | 2026-04-08 11:32:08.187
- PcaGeneralDb0.txt #15: flag 3, PCA resolve result 0 | 2026-04-08 11:32:08.517

**Interpretation:** The compatibility engine observed rclone launch, followed ~8 seconds later by an abnormal process exit and a PCA resolve. No destination, transfer volume, or cloud storage target is recorded in PCA artefacts.

**Limitation:** Data exfiltration is not established. PCA telemetry shows the engine observed rclone; it does not record what rclone did, where it connected, or what data moved.

### Eraser

**Observed in:**
- PcaAppLaunchDic.txt #23: `Eraser 6.2.0.2996.exe` | 2026-04-08 11:42:11.726
- PcaAppLaunchDic.txt #24: `Eraser.exe` | 2026-04-08 11:43:38.671

**Not observed in:** PcaGeneralDb0.txt.

**Interpretation:** The Eraser installer and executable were observed by the compatibility engine approximately 27 seconds apart.

**Limitation:** Data destruction is not established. PCA telemetry does not record erase targets, schedules, or deletion outcomes. No conclusion about evidence destruction can be drawn from these records alone.

### KAPE

**Observed in:**
- PcaAppLaunchDic.txt #17: `C:\Windows\Temp\KAPE\KAPE\gkape.exe` | 2026-03-04 17:18:03.221
- PcaAppLaunchDic.txt #25: `C:\Users\cyberjunkie\Desktop\KAPE\gkape.exe` | 2026-04-08 12:00:25.475
- PcaGeneralDb0.txt #10: `%systemroot%\Temp\KAPE\KAPE\gkape.exe`, flag 0, installer failed | 2026-03-04 17:13:04.264

**Interpretation:** Two different KAPE executable paths were observed. The Temp\KAPE path also generated an installer failure record ~5 minutes before the launch log entry for the same path.

**Limitation:** KAPE activity indicates evidence collection tooling was present. PCA telemetry does not record which KAPE targets were selected, what was collected, or where output was written. Malicious collection is not established.

### 7-Zip

**Observed in:**
- PcaAppLaunchDic.txt #19: `7z2600-x64.exe` | 2026-04-08 11:30:37.758
- PcaAppLaunchDic.txt #22: `7zFM.exe` | 2026-04-08 11:37:07.600
- PcaGeneralDb0.txt #11: flag 2, abnormal process exit 0x1 | 2026-04-08 11:30:26.117
- PcaGeneralDb0.txt #12: flag 0, installer failed | 2026-04-08 11:30:26.150
- PcaGeneralDb0.txt #13: flag 3, PCA resolve result 0 | 2026-04-08 11:30:39.242
- PcaGeneralDb0.txt #16: flag 3, PCA resolve result 0 | 2026-04-08 11:40:03.043

**Interpretation:** Multiple 7-Zip executables were observed within a short window on 2026-04-08. An installer failure and abnormal exit were recorded for 7z2600-x64.exe, followed by PCA resolves for 7zFM.exe.

**Limitation:** No archive creation, extraction, or compression activity is recorded in PCA artefacts.

## Timestamp and path correlations

### Timestamps across artefacts for the same application

| Application | PcaAppLaunchDic.txt timestamp | PcaGeneralDb0.txt timestamp(s) | Delta |
|-------------|-------------------------------|--------------------------------|-------|
| Notepad v11.2510.14.0 | 2026-03-04 14:49:39.141 | 2026-02-16 19:59:53.564; 2026-02-22 16:58:28.378 | Different days; separate events |
| Notepad v11.2507.26.0 | 2026-02-22 20:56:11.492 | 2026-02-19 14:00:41.825 | Different days; separate events |
| AppInstaller | 2026-02-22 19:25:18.528 | 2026-02-19 13:59:10.630 | Different days; separate events |
| MSIXPackagingTool | 2026-02-22 19:13:49.370 | 2026-02-21 22:15:13.649; 2026-02-22 18:56:36.285 | Installer failures logged near launch time |
| KAPE gkape (Temp path) | 2026-03-04 17:18:03.221 | 2026-03-04 17:13:04.264 | ~5 minutes apart; installer failure precedes launch log |
| 7z2600-x64.exe | 2026-04-08 11:30:37.758 | 2026-04-08 11:30:26.117; 11:30:26.150; 11:30:39.242 | Within ~13 seconds; installer failure and abnormal exit precede/near launch log |
| rclone.exe | 2026-04-08 11:32:00.303 | 2026-04-08 11:32:08.187; 11:32:08.517 | Within ~8 seconds; abnormal exit and PCA resolve after launch log |
| 7zFM.exe | 2026-04-08 11:37:07.600 | 2026-04-08 11:40:03.043 | ~3 minutes apart |

**Observation:** For rclone, 7z2600-x64, and KAPE, PcaGeneralDb0 records cluster within seconds of the PcaAppLaunchDic record. This suggests the compatibility engine logged related events (launch, exit, resolution) in close succession. For other applications (Notepad, AppInstaller, MSIXPackagingTool), the records span different days, indicating separate observations at different times.

### Duplicate application records

| Application | Occurrences | Details |
|-------------|-------------|---------|
| Notepad (WindowsApps) | 9 records across both files | 4 different versions: 11.2510.14.0, 11.2507.26.0, 11.2501.31.0, 11.2512.26.0 |
| WindowsTerminal | 3 records across both files | 2 different versions: 1.23.20211.0, 1.18.10301.0 |
| MSIXPackagingTool / MsixPackageTool | 3 records | 2 installer failures + 1 launch log |
| 7-Zip (7zFM / 7z2600-x64) | 6 records across both files | All on 2026-04-08 |
| KAPE gkape.exe | 3 records | 2 different file paths |
| rclone.exe | 3 records | All on 2026-04-08 within ~8 seconds |

### Different executable paths

KAPE gkape.exe appears at two distinct paths:
- `C:\Windows\Temp\KAPE\KAPE\gkape.exe` (PcaAppLaunchDic #17; matches PcaGeneralDb0 #10 via `%systemroot%`)
- `C:\Users\cyberjunkie\Desktop\KAPE\gkape.exe` (PcaAppLaunchDic #25; no matching PcaGeneralDb0 record)

This indicates KAPE was present in at least two locations on the system.

## Suspicious or unusual observations

| Observation | Why it deserves attention | Can be established from PCA alone? |
|-------------|--------------------------|-----------------------------------|
| rclone, Eraser, and KAPE all appear within minutes of each other on 2026-04-08 | Co-occurrence of a transfer tool (rclone), a secure deletion tool (Eraser), and a forensic collection tool (KAPE) in a short window is notable | No — co-occurrence does not establish coordination or malicious intent |
| KAPE gkape.exe at two different paths | Suggests possible multiple KAPE installations or copies | No — does not establish why multiple copies exist |
| MSIXPackagingTool installer failed twice | Repeated installer failure for the same tool | No — does not establish cause or intent |
| 7-Zip installer failure + abnormal exit + PCA resolve in ~13 seconds | Rapid succession of failure/exit/resolution events | No — does not establish what the user was attempting |
| PcaGeneralDb1.txt is empty | Secondary compatibility database contains no records | No — may be normal for this system configuration |

All observations above are hypotheses requiring validation from additional artefacts. None can be confirmed from PCA telemetry alone.

## Hypotheses requiring further validation

1. **Hypothesis:** Rclone was used to transfer data out of the system.
   - **Validation required:** rclone configuration files, network connection logs, firewall logs, destination evidence, transfer volume records.
   - **Status:** Unconfirmed. PCA telemetry only shows rclone was observed.

2. **Hypothesis:** Eraser was used to delete evidence.
   - **Validation required:** Eraser task configuration, target file paths, deletion logs, USN journal, MFT records.
   - **Status:** Unconfirmed. PCA telemetry only shows Eraser executables were observed.

3. **Hypothesis:** KAPE was used to collect forensic data from the system.
   - **Validation required:** KAPE configuration, target modules selected, output directory contents, KAPE execution logs.
   - **Status:** Unconfirmed. PCA telemetry only shows gkape.exe was observed.

4. **Hypothesis:** The two KAPE paths represent separate installations.
   - **Validation required:** File system enumeration of both paths, file hashes, installation timestamps.
   - **Status:** Unconfirmed.

## Information that cannot be established from available evidence

- Whether any application executed successfully (PCA records observation, not execution outcome)
- Whether any installation completed (installer failure records exist for some, but success is not recorded for others)
- Whether rclone transferred any data, and to where
- Whether Eraser deleted any files, and which ones
- Whether KAPE collected any data, and what was collected
- Whether any malicious activity occurred on this system
- The user account under which applications ran (no user context in PCA records beyond path references)
- The timezone of the timestamps (no timezone indicator in the artefacts)

## Unresolved questions

1. What is the meaning of PCA flag values 0, 2, and 3? (Not documented in the artefacts; external documentation required.)
2. Why is PcaGeneralDb1.txt empty?
3. Why did MSIXPackagingTool installer fail twice?
4. What caused the abnormal process exits for 7-Zip and rclone?
5. Do the two KAPE paths represent separate installations or copies?
6. What additional artefacts (Amcache, UserAssist, Prefetch, Event Logs) are available for correlation?

## Negative results

- `PcaGeneralDb1.txt`: Empty (0 bytes). No records available from this artefact.
- Eraser does not appear in PcaGeneralDb0.txt (only in PcaAppLaunchDic.txt).
- No network, file system, or event log data was available for correlation.

## Attribution and confidence

Every observation is attributed to a specific artefact and record number. Confidence levels:

- **High:** Directly observed in the artefact, exact values preserved
- **Medium:** Corroborated across two artefacts with minor timestamp/path differences
- **Low:** Inferred from a single artefact with no corroboration
- **Pending validation:** Requires external documentation or additional artefacts

All findings in this report are High confidence for direct observation and Low/Unconfirmed for any interpretation beyond observation.
