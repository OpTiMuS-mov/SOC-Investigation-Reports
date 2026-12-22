# CincoDeTiburon – Investigation walkthrough

This document records a detailed, artefact-by-artefact examination of the network capture evidence. All observations are drawn directly from the PCAPNG file. No findings are invented.

## Evidence directory

`D:\vs code\HTB practices\CincoDeTiburon\`

## Artefacts examined

| File | Size | SHA-256 | Status |
|------|------|---------|--------|
| `CincoDeTiburon.pcapng` | 84,262,744 bytes | `471ea1db67da742457fa2f8fa5d50290bf5f3b927041033e270073d5eaf814c3` | Examined |

No other artefacts (endpoint logs, Amcache, UserAssist, Prefetch, Event Logs) were available.

## Capture metadata

| Property | Value |
|----------|-------|
| File type | Wireshark/PCAPNG |
| Encapsulation | Ethernet |
| Number of packets | 78,102 |
| Capture duration | 350.615562300 seconds |
| Earliest packet time | 2026-12-07 07:31:57.847491300 (UTC+05:30) |
| Latest packet time | 2026-12-07 07:37:48.463053600 (UTC+05:30) |
| Capture host OS | 64-bit Windows 10 (22H2), build 19045 |
| Capture application | Dumpcap (Wireshark) 5.0.0 |
| Capture hardware | AMD Ryzen 9 5900X 12-Core Processor |
| Interface | Intel(R) PRO/1000 MT Desktop Adapter |

## Protocol hierarchy

| Protocol | Packets | Bytes |
|----------|---------|-------|
| frame | 78,102 | 80,450,303 |
| eth | 78,102 | 80,450,303 |
| ipv6 | 73,487 | 77,994,093 |
| tcp | 11,500 | 9,657,696 |
| tls | 4,226 | 3,635,895 |
| http | 4 | 1,276 |
| data | 32 | 23,985 |
| icmpv6 | 620 | 96,960 |
| udp | 61,367 | 68,239,437 |
| quic | 61,358 | 68,238,105 |
| mdns | 9 | 1,332 |
| ip (IPv4) | 4,404 | 2,443,856 |
| udp | 956 | 553,006 |
| ssdp | 321 | 82,080 |
| quic | 536 | 454,311 |
| dns | 62 | 7,143 |
| mdns | 32 | 8,341 |
| dhcp | 2 | 918 |
| tcp | 3,432 | 1,889,890 |
| tls | 1,646 | 843,145 |
| http | 4 | 1,873 |
| media | 1 | 434 |
| igmp | 4 | 240 |
| icmp | 12 | 720 |
| arp | 211 | 12,354 |

## HTTP transactions (non-SSDP)

### Transaction 1: Suspicious file download

| Field | Value |
|-------|-------|
| Frame number | 23084 |
| Time | 2026-12-07 07:32:39.337935100 |
| Source IP | 10.0.0.34 |
| Destination IP | 209.94.62.96 |
| Method | GET |
| Host | www.w3ch43t3rz.com:1234 |
| URI | /download/RobRunAimBot.exe |
| User-Agent | Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0 |
| Referer | http://www.w3ch43t3rz.com:1234/ |

| Field | Value |
|-------|-------|
| Frame number | 23094 |
| Time | 2026-12-07 07:32:39.366902300 |
| Source IP | 209.94.62.96 |
| Destination IP | 10.0.0.34 |
| Response code | 200 |
| Content-Type | application/x-msdos-program |
| Content-Length | 7,680 bytes |
| Server | Werkzeug/3.1.3 Python/3.13.5 |

The response body begins with the MZ header (4d5a9000...), confirming a PE executable. The file was served by a Werkzeug development server on a non-standard port (1234).

### Transaction 2: Data stash (possible exfiltration)

| Field | Value |
|-------|-------|
| Frame number | 73663 |
| Time | 2026-12-07 07:37:16.370924900 |
| Source IP | 10.0.0.34 |
| Destination IP | 209.94.62.96 |
| Destination port | 4321 |
| Method | POST |
| URI | /stash |
| Content-Length | 851 bytes |
| Body | Hex-encoded data (851 bytes) |

| Field | Value |
|-------|-------|
| Frame number | 73667 |
| Time | 2026-12-07 07:37:16.389041100 |
| Source IP | 209.94.62.96 |
| Destination IP | 10.0.0.34 |
| Response code | 200 |
| Response body | "ok" (hex: 6f6b) |

The POST body contains hex-encoded data. The content has not been decoded or correlated with specific data loss in this analysis.

## DNS resolution

### Suspicious domain resolution

| Frame | Time | Query | Response |
|-------|------|-------|----------|
| 23068 | 2026-12-07 07:32:37.274469700 | 10.0.0.34 → 75.75.75.75: www.w3ch43t3rz.com | — |
| 23071 | 2026-12-07 07:32:37.300738500 | 75.75.75.75 → 10.0.0.34: www.w3ch43t3rz.com → 209.94.62.96 | 209.94.62.96 |

### Microsoft SmartScreen check

| Frame | Time | Query | Response |
|-------|------|-------|----------|
| 23308 | 2026-12-07 07:32:47.791540400 | 10.0.0.34 → 75.75.75.75: checkappexec.microsoft.com | — |
| 23311 | 2026-12-07 07:32:47.811473100 | 75.75.75.75 → 10.0.0.34: checkappexec.microsoft.com → 65.52.241.40 | 65.52.241.40 |

### All unique DNS queries observed

| Domain | Type | Notes |
|--------|------|-------|
| www.w3ch43t3rz.com | A | Suspicious domain (leetspeak) |
| checkappexec.microsoft.com | A | Microsoft App Execution check |
| doh.xfinity.com | A | DNS-over-HTTPS (Xfinity) |
| mozilla.cloudflare-dns.com | A | DNS-over-HTTPS (Mozilla/Cloudflare) |
| www.pexels.com | A | Image hosting site |
| x1.c.lencr.org | A | Let's Encrypt CRL |
| yr.c.lencr.org | A | Let's Encrypt CRL |
| Smart-TV-Pro-..._googlecast._tcp.local | mDNS | Google Cast discovery |

## Network endpoints (IPv4)

| IP | Packets | Bytes | Role |
|----|---------|-------|------|
| 10.0.0.34 | 4,036 | 2,352 kB | Source host (internal) |
| 10.0.0.6 | 2,386 | 1,472 kB | Local service (port 9876, TLS) |
| 209.94.62.96 | 29 | 11 kB | Suspicious server (download + stash) |
| 65.52.241.40 | 108 | 45 kB | Microsoft SmartScreen |
| 75.75.75.75 | 62 | 7,143 bytes | DNS resolver (Xfinity) |

## TCP conversation: 10.0.0.34 ↔ 10.0.0.6:9876

| Property | Value |
|----------|-------|
| Protocol | TLS (encrypted) |
| Packets | 1,468 |
| Bytes | 807 kB |
| Duration | ~206 seconds |
| Start time | 2026-12-07 07:32:52.846926900 |

This conversation appears to be a local TLS service. The traffic was not decrypted (no keys available). No suspicious activity was identified in this conversation based on metadata alone.

## Observations vs. hypotheses

### Directly observed

1. DNS resolution of `www.w3ch43t3rz.com` to `209.94.62.96` (frame 23068–23071).
2. HTTP GET download of `RobRunAimBot.exe` (7,680 bytes, PE) from `www.w3ch43t3rz.com:1234` (frame 23084–23094).
3. DNS query for `checkappexec.microsoft.com` → `65.52.241.40` (frames 23308–23311).
4. HTTP POST of 851 bytes (hex-encoded) to `209.94.62.96:4321/stash` with response "ok" (frames 73663–73667).

### Interpretation

1. The domain `www.w3ch43t3rz.com` uses leetspeak and serves on a non-standard port (1234) via a Werkzeug development server — unusual for legitimate software distribution.
2. The filename `RobRunAimBot.exe` indicates an aim bot (gaming cheat).
3. The POST to `/stash` on port 4321 from the same suspicious IP is consistent with data exfiltration or a check-in.
4. The Microsoft SmartScreen check suggests the downloaded file may have been interacted with on the endpoint.

### Hypotheses requiring validation

1. **Hypothesis:** The downloaded executable was executed on the endpoint.
   - **Validation required:** Endpoint artefacts (Amcache, UserAssist, Prefetch, Event Logs).
   - **Status:** Unconfirmed. PCAP only shows download, not execution.

2. **Hypothesis:** The POST to `/stash` represents data exfiltration.
   - **Validation required:** Decoding the hex-encoded POST body, correlating with endpoint data, identifying what data was sent.
   - **Status:** Unconfirmed. POST body not decoded.

3. **Hypothesis:** The aim bot was used to cheat in an online game.
   - **Validation required:** Game client logs, process execution evidence, user activity.
   - **Status:** Unconfirmed. Filename suggests purpose but does not confirm usage.

## Negative results

- No other HTTP downloads of executables were observed.
- No DNS queries for known malicious C2 domains (other than w3ch43t3rz.com) were observed.
- The TLS traffic to 10.0.0.6:9876 was not decrypted and no suspicious indicators were identified from metadata alone.

## Limitations

- Only a single PCAPNG file was available. No endpoint artefacts were examined.
- The downloaded executable was not extracted or analysed (hash, strings, behaviour unknown).
- The POST body (851 bytes, hex-encoded) was not decoded.
- The TLS conversation to 10.0.0.6:9876 was not decrypted.
- The capture covers only ~350 seconds; activity before or after this window is unknown.
- No reverse DNS lookup was performed for 209.94.62.96.

## Attribution and confidence

Every observation is attributed to a specific PCAPNG frame number and timestamp. Confidence levels:

- **High:** Directly observed in the capture (packet-level evidence)
- **Medium:** Inferred from observed traffic patterns with reasonable certainty
- **Low:** Hypothesis based on observed indicators, requiring additional evidence

All findings in this report are High confidence for direct observation. Interpretations and hypotheses are explicitly labelled as such.
