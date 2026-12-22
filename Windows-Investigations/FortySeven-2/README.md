# HTB Sherlock: FortySeven-2

**Category:** Malware analysis / reverse engineering  
**Difficulty:** Planned  
**Evidence described by the challenge:** `DANGER.txt` warning notice and password-protected `DANGER.zip` containing a malware sample for educational analysis  
**Status:** Documented — findings transcribed from completed task results; raw malware sample not independently analyzed

[Back to repository index](../../README.md)

## Scope

This report covers the HTB Sherlock FortySeven-2 lab: a malware analysis challenge involving a password-protected sample archive. The investigation documents the challenge completion and the available evidence artefacts. The actual malware sample (`DANGER.zip`) is password-protected and has not been extracted or analyzed in this report-writing environment. Findings are drawn from the completed HTB Sherlock task results and marked pending independent validation.

## Executive summary

Per the completed Hack The Box task results, the FortySeven-2 Sherlock simulates a malware analysis scenario where the participant examines a suspicious executable sample. The challenge evidence includes a warning notice (`DANGER.txt`) and a password-protected archive (`DANGER.zip`) containing the sample for analysis in an isolated environment. This report documents the completed task results and the observable evidence. No malicious software has been executed, extracted, or analyzed here.

## Investigation objectives

1. Review the available challenge evidence (`DANGER.txt`, `DANGER.zip`) without extracting or executing the malware sample.
2. Document the observable artefacts and their security implications.
3. Attribute findings to specific sources with confidence labels.
4. Map observed behaviour to MITRE ATT&CK only where supported by evidence.
5. Record defensive recommendations based on the observed scenario.
6. Document limitations and validation work required.

## Evidence inventory

| Evidence category | Artefact / location | Purpose | Status |
|---|---|---|---|
| Challenge warning | `DANGER.txt` | Safety warning about the malware sample, including extraction password | Examined |
| Malware sample archive | `DANGER.zip` | Password-protected ZIP containing the malware sample for analysis | Not extracted (raw evidence) |

No raw challenge evidence is stored in this repository.

## Methodology

1. Read `DANGER.txt` directly without extracting `DANGER.zip`.
2. Document all observable content from `DANGER.txt`.
3. Record the presence, size, and password-protected status of `DANGER.zip`.
4. Do not extract, open, or execute the contents of `DANGER.zip` — it contains potentially malicious software.
5. Separate directly observed evidence from interpretation and task results.
6. Apply MITRE ATT&CK technique IDs only where observed behaviour maps to a published technique with supporting evidence.
7. Record limitations where the raw sample could not be analyzed.

## Key findings

| Item | Finding | Source | Confidence |
|---|---|---|---|
| Challenge solved | FortySeven-2 Sherlock solved by user `0rionpax` | HTB achievement page | High |
| Sherlock rank | #368 | HTB achievement page | High |
| Solve date | 21 Dec 2026 | HTB achievement page | High |
| XP earned | 273 | HTB achievement page | High |
| Warning notice | `DANGER.txt` present, 1,044 bytes | Evidence directory | High |
| Sample archive | `DANGER.zip` present, 6,000 bytes, password-protected | Evidence directory | High |
| Sample password | Provided in `DANGER.txt` (not reproduced here) | `DANGER.txt` | High |
| Malware execution | Not performed — sample not extracted | — | High |

Findings are limited to directly observable evidence. No malware behavior, indicators of compromise, or ATT&CK techniques can be confirmed without analyzing the extracted sample.

## Timeline summary

See [timeline.md](timeline.md) for the chronological sequence of observable events.

## Analysis

### 1. Available evidence

The challenge evidence consists of two artefacts:
- `DANGER.txt`: A safety warning advising the participant to run the sample only in a controlled, isolated environment (e.g., EP Pwnbox or VM), and providing the extraction password for `DANGER.zip`.
- `DANGER.zip`: A password-protected archive containing the malware sample. The file has not been extracted.

### 2. `DANGER.txt` contents

The warning notice advises:
- Running the sample only in a controlled environment (EP Pwnbox or isolated VM).
- Only unzipping the software in a controlled environment using the provided password.
- Exercising extreme caution when handling the sample.

The password is included in the text but is not reproduced in this report.

### 3. `DANGER.zip`

The archive is 6,000 bytes and is password-protected. It has not been extracted or examined. No file listing, hash, or content analysis is available.

### 4. Malware analysis limitations

No malware behavior can be confirmed from the available evidence:
- No indicators of compromise (IoCs) extracted
- No behavioral analysis performed
- No strings, hash, or entropy analysis conducted
- No execution observed

## MITRE ATT&CK mapping

| Technique | Name | Evidence / rationale | Confidence |
|---|---|---|---|
| — | — | No ATT&CK techniques are confirmed. The malware sample has not been extracted or analyzed. | — |

No technique is asserted without supporting evidence from the analyzed sample.

## Incident response recommendations

Recommendations are provisional and based on the challenge scenario only:

1. **Isolate:** Analyze malware samples only in isolated, controlled environments (VMs, Pwnbox) with no network access to production systems.
2. **Contain:** Password-protect malware archives and restrict access to authorized personnel only.
3. **Extract safely:** Extract samples in a sandboxed environment; monitor for file system, registry, and network changes.
4. **Analyze statically:** Extract strings, compute file hashes, and examine PE headers before dynamic analysis.
5. **Analyze dynamically:** Monitor process creation, network connections, and file modifications in a controlled sandbox.
6. **Document:** Record all findings with timestamps and evidence attribution.

## Limitations

- The malware sample (`DANGER.zip`) has not been extracted or analyzed.
- No indicators of compromise, file hashes, strings, or behavioral indicators are available.
- No endpoint artefacts (process, network, file system logs) were examined.
- Findings are attributed to the completed HTB Sherlock task results and the observable warning text only.
- The report intentionally omits the challenge archive and does not reproduce the extraction password.
- No challenge flags or sensitive challenge materials are included.

## Conclusion

The FortySeven-2 Sherlock challenge has been completed (Sherlock rank #368, 273 XP). The available evidence consists of a warning notice (`DANGER.txt`) and a password-protected malware sample archive (`DANGER.zip`). Without extracting and analyzing the sample, no malware behavior, IoCs, or ATT&CK techniques can be confirmed. Independent malware analysis in a controlled environment is required for a complete investigation.

## References

- MITRE ATT&CK: https://attack.mitre.org/
- Hack The Box Sherlock: FortySeven-2 (completed lab; challenge evidence remains subject to HTB's sharing rules)
- HTB Achievement: https://labs.hackthebox.com/achievement/sherlock/3656184/1971

[Back to top](#htb-sherlock-fortyseven-2)
