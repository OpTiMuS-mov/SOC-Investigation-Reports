# SpookyPass – Event timeline

All times below are recorded exactly as they appear in the source evidence. Entries are drawn from the HTB achievement page and the public walkthrough only. No entries have been re-derived from independent analysis of the binary.

| # | Time | Timezone | Event | Evidence | Confidence |
|---|------|----------|-------|----------|------------|
| 1 | 21 Dec 2026 | Not specified | SpookyPass challenge pwned by user `0rionpax` | HTB achievement page | High |
| 2 | — | Not specified | Local binary `pass` present (15,912 bytes, ELF 64-bit) | Local filesystem | High |
| 3 | — | Not specified | Binary contains hardcoded plaintext password compared via `strcmp` | Public walkthrough (7Rocky) | High |
| 4 | — | Not specified | Binary prints "Welcome inside!" and flag upon correct password | Public walkthrough (7Rocky) | Medium |

## Important distinction

The timeline records only observable evidence and publicly documented challenge behavior. No independent analysis of the binary was performed in this report-writing environment. The password and flag are intentionally omitted.

The following cannot be established from available evidence:
- Exact execution time or sequence of commands used during the solve
- Whether the binary was executed in a sandbox or on a host
- Any runtime behavior beyond what the walkthrough describes

## Evidence attribution

All timeline entries are attributed to the HTB achievement page, the local filesystem (file metadata), or the public walkthrough by 7Rocky. No entries have been re-derived from independent analysis of the binary. The password and flag are not reproduced in this timeline.
