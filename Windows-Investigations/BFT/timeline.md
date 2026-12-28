# BFT – Event timeline

All times below are recorded exactly as they appear in the source evidence (UTC, as stored in the NTFS `$MFT`). No timezone normalization has been performed. Entries are derived from direct `$MFT` parsing (MFT entry number, offset, `$FILE_NAME` 0x30 and `$STANDARD_INFORMATION` 0x10 attributes, alternate data streams, and resident `$DATA`). No entries have been re-derived from evidence outside the `$MFT`.

| # | Time (UTC) | Event | Evidence | Confidence |
|---|------------|-------|----------|------------|
| 1 | 2024-02-13 16:34:40.587 | `Stage-20240213T093324Z-001.zip` created in `C:\Users\simon.stark\Downloads\` (initial download) | MFT entry 75191, offset `0x496DC00`, `$FILE_NAME` created | High |
| 2 | 2024-02-13 16:35:31.997 | `invoices.zip` created under `...\Stage\invoice\invoices\` (archive unpacked) | MFT entry 88576, `$FILE_NAME` created | High |
| 3 | 2024-02-13 16:38:39.934 | `invoice.bat` created under `...\Stage\invoice\invoices\invoices\` (stager on disk) | MFT entry 23436, offset `0x16E3000`, `$FILE_NAME` created | High |
| 4 | — | `invoice.bat` launches PowerShell cradle beacons to `43.204.110.203:6666` and self-deletes | MFT-resident `$DATA` of `invoice.bat` (entry 23436) | High |

## Important distinction

The timeline records only observable `$MFT` evidence and challenge completion. It does not confirm:

- That `invoice.bat` was executed (no process-execution or event-log evidence was available)
- That a live C2 connection to `43.204.110.203:6666` occurred (only the stager's resident content was recovered)
- The exact time the batch script ran (only its creation time, 16:38:39 UTC, is recorded)
- Any specific task answers or challenge flags beyond what the `$MFT` directly preserves

## Evidence attribution

All timeline entries are attributed to specific MFT records/attributes. Timestamps retain the UTC format recorded in the `$MFT` (`$FILE_NAME` 0x30 kernel-maintained values are used where both 0x10 and 0x30 exist, since 0x10 was found to be time-stomped). No raw challenge evidence is included in this repository.

[Back to top](#bft--event-timeline)
