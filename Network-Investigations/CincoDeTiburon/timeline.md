# CincoDeTiburon – Event timeline

All times below are in UTC+05:30 (as recorded in the PCAPNG capture). Entries are derived from direct packet-level analysis of `CincoDeTiburon.pcapng`. No timestamps have been normalised or converted.

| # | Time (UTC+05:30) | Event | Evidence | Confidence |
|---|------------------|-------|----------|------------|
| 1 | 2026-12-07 07:31:57.847 | Packet capture begins | PCAPNG (capinfos) | High |
| 2 | 2026-12-07 07:32:08.138 | SSDP/UPnP M-SEARCH multicast (169.254.100.1 → 239.255.255.250) | Frame 1973 | High |
| 3 | 2026-12-07 07:32:11.298 | DNS query for doh.xfinity.com (10.0.0.34 → 75.75.75.75) | Frame 5315 | High |
| 4 | 2026-12-07 07:32:37.274 | DNS query for www.w3ch43t3rz.com (10.0.0.34 → 75.75.75.75) | Frame 23068 | High |
| 5 | 2026-12-07 07:32:37.300 | DNS response: www.w3ch43t3rz.com → 209.94.62.96 | Frame 23071 | High |
| 6 | 2026-12-07 07:32:39.337 | HTTP GET /download/RobRunAimBot.exe from www.w3ch43t3rz.com:1234 | Frame 23084 | High |
| 7 | 2026-12-07 07:32:39.366 | HTTP 200 response: RobRunAimBot.exe (7,680 bytes, application/x-msdos-program) served by Werkzeug/3.1.3 Python/3.13.5 | Frame 23094 | High |
| 8 | 2026-12-07 07:32:42.026 | DNS query for x1.c.lencr.org (Let's Encrypt CRL) | Frame 23178 | High |
| 9 | 2026-12-07 07:32:42.061 | HTTP GET x1.c.lencr.org / (CRL check) | Frame 23185 | High |
| 10 | 2026-12-07 07:32:42.075 | HTTP 304 response (Not Modified) | Frame 23187 | High |
| 11 | 2026-12-07 07:32:42.080 | DNS query for yr.c.lencr.org | Frame 23188 | High |
| 12 | 2026-12-07 07:32:42.111 | HTTP GET yr.c.lencr.org / | Frame 23195 | High |
| 13 | 2026-12-07 07:32:42.126 | HTTP 304 response (Not Modified) | Frame 23197 | High |
| 14 | 2026-12-07 07:32:47.791 | DNS query for checkappexec.microsoft.com | Frame 23308 | High |
| 15 | 2026-12-07 07:32:47.811 | DNS response: checkappexec.microsoft.com → 65.52.241.40 | Frame 23311 | High |
| 16 | 2026-12-07 07:32:52.846 | TLS conversation begins: 10.0.0.34 ↔ 10.0.0.6:9876 | Frame 23421 | High |
| 17 | 2026-12-07 07:37:16.370 | HTTP POST to 209.94.62.96:4321/stash (851 bytes, hex-encoded body) | Frame 73663 | High |
| 18 | 2026-12-07 07:37:16.389 | HTTP 200 response: "ok" (6f6b) | Frame 73667 | High |
| 19 | 2026-12-07 07:37:48.463 | Packet capture ends | PCAPNG (capinfos) | High |

## Important distinction

The timeline records network-level observations only. It does not confirm:
- That RobRunAimBot.exe was executed on the endpoint
- That the POST to /stash represents data exfiltration
- That the aim bot was used in any game
- That any malicious activity occurred beyond the observed network traffic

The download (07:32:39) and the POST (07:37:16) are separated by ~4.5 minutes. Whether these events are causally related is an interpretation, not a confirmed fact.

## Evidence attribution

All timeline entries are attributed to specific PCAPNG frame numbers and timestamps. No entries have been re-derived from evidence outside the capture file. Timestamps retain the UTC+05:30 timezone recorded in the PCAPNG capture metadata. No raw challenge evidence is included in this repository.
