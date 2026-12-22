# HTB Sherlock: CincoDeTiburon

**Category:** Network traffic analysis / PCAPNG investigation  
**Difficulty:** Planned  
**Evidence described by the challenge:** `CincoDeTiburon.pcapng` (84,262,744 bytes, 78,102 packets, ~350 seconds capture duration)  
**Status:** Documented — findings derived from direct PCAPNG analysis; independent reproduction pending

[Back to repository index](../../README.md)

## Scope

This report covers the HTB Sherlock CincoDeTiburon lab: a network capture (PCAPNG) from a Windows endpoint. The investigation examines HTTP downloads of a suspicious executable, DNS resolution of a suspicious domain, a Microsoft SmartScreen/App Execution check, and a POST request to a `/stash` endpoint that may represent data exfiltration. Findings are drawn from direct analysis of the PCAPNG file using tshark and capinfos. No raw challenge evidence is included in this repository.

## Executive summary

The CincoDeTiburon PCAPNG capture spans 2026-12-07 07:31:57 to 07:37:48 (UTC+05:30). During this period, the internal host 10.0.0.34 performed the following observable actions:

1. **DNS resolution** of `www.w3ch43t3rz.com` to IP `209.94.62.96` at 07:32:37.
2. **Downloaded** `RobRunAimBot.exe` (7,680 bytes, PE executable) from `www.w3ch43t3rz.com:1234` at 07:32:39. The file was served by a Werkzeug/Python development server.
3. **Microsoft SmartScreen check** — DNS query for `checkappexec.microsoft.com` at 07:32:47, resolved to `65.52.241.40`.
4. **POST to `/stash`** — 851 bytes of data sent to `209.94.62.96:4321/stash` at 07:37:16, receiving an HTTP 200 "ok" response. The POST body contains hex-encoded data.

The domain `www.w3ch43t3rz.com` (leetspeak) and the filename `RobRunAimBot.exe` are suspicious. The POST to `/stash` on a non-standard port (4321) from the same suspicious IP is consistent with data exfiltration, but exfiltration is not confirmed — the POST body content has not been decoded or correlated with specific data loss.

## Investigation objectives

1. Identify the source host and its IP address.
2. Identify the suspicious domain and its resolved IP.
3. Document the downloaded file, its size, content type, and serving infrastructure.
4. Document the Microsoft SmartScreen / App Execution check.
5. Document the POST request to `/stash` and its response.
6. Correlate DNS, HTTP GET, and HTTP POST events chronologically.
7. Record indicators of compromise (IoCs) observed in the capture.
8. Map observed behaviour to MITRE ATT&CK where supported by evidence.
9. Document limitations and unresolved questions.

## Evidence inventory

| Evidence | File | Size | Hash (SHA-256) | Status |
|----------|------|------|-----------------|--------|
| Network capture | `CincoDeTiburon.pcapng` | 84,262,744 bytes | `471ea1db67da742457fa2f8fa5d50290bf5f3b927041033e270073d5eaf814c3` | Examined |

No raw challenge evidence is stored in this repository. The PCAPNG file is excluded by `.gitignore`.

## Methodology

1. Verified capture file integrity using `capinfos` (SHA-256 hash recorded above).
2. Examined protocol hierarchy to identify traffic types (HTTP, DNS, TLS, QUIC).
3. Extracted all HTTP requests and responses using tshark.
4. Extracted all DNS queries and responses using tshark.
5. Identified suspicious domains, downloads, and data transfers.
6. Correlated DNS resolution, HTTP GET, and HTTP POST events chronologically.
7. Examined the TCP conversation between 10.0.0.34 and 10.0.0.6:9876 (TLS traffic, local service).
8. Recorded all observable indicators without asserting malicious intent beyond what the evidence supports.

## Key findings

| Item | Finding | Source | Confidence |
|------|---------|--------|------------|
| Source host | `10.0.0.34` | PCAPNG (all HTTP/DNS) | High |
| Suspicious domain | `www.w3ch43t3rz.com` (port 1234) | DNS query (frame 23068) | High |
| Domain resolved IP | `209.94.62.96` | DNS response (frame 23071) | High |
| Downloaded file | `RobRunAimBot.exe` | HTTP GET (frame 23084) | High |
| Downloaded file size | 7,680 bytes | HTTP 200 response (frame 23094) | High |
| Downloaded file type | `application/x-msdos-program` (PE executable) | HTTP response header (frame 23094) | High |
| Serving infrastructure | Werkzeug/3.1.3 Python/3.13.5 | HTTP response header (frame 23094) | High |
| User-Agent | Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0 | HTTP request header (frame 23084) | High |
| Referer | `http://www.w3ch43t3rz.com:1234/` | HTTP request header (frame 23084) | High |
| Microsoft SmartScreen check | DNS query for `checkappexec.microsoft.com` → `65.52.241.40` | DNS (frames 23308, 23311) | High |
| Data stash/exfiltration | HTTP POST to `209.94.62.96:4321/stash`, 851 bytes, response "ok" | HTTP POST (frame 73663), HTTP 200 (frame 73667) | High |
| POST body content | Hex-encoded data (851 bytes) | HTTP POST body (frame 73663) | High |
| POST response | HTTP 200, body "ok" (`6f6b`) | HTTP response (frame 73667) | High |
| DNS resolver | `75.75.75.75` (Xfinity/Comcast) | DNS queries throughout capture | High |
| Capture duration | ~350 seconds (07:31:57 to 07:37:48, 2026-12-07) | capinfos | High |
| Capture host OS | 64-bit Windows 10 (22H2), build 19045 | capinfos | High |

No claim is made that the downloaded file was executed, that data was successfully exfiltrated, or that any malicious intent was confirmed. The POST to `/stash` is consistent with data exfiltration but is not confirmed as such.

## Event timeline

See [timeline.md](timeline.md) for the full chronological timeline with field-level detail.

## Analysis

### 1. Malicious download

At 07:32:37, the host 10.0.0.34 resolved `www.w3ch43t3rz.com` to `209.94.62.96`. Two seconds later, at 07:32:39, it downloaded `RobRunAimBot.exe` (7,680 bytes) from `www.w3ch43t3rz.com:1234`. The domain name uses leetspeak ("w3ch43t3rz" ≈ "watchers"), and the filename indicates an aim bot (a gaming cheat). The file was served by a Werkzeug/Python development server on a non-standard port (1234), which is unusual for legitimate software distribution.

The downloaded file is a PE executable (MZ header, content-type `application/x-msdos-program`). Whether it was executed on the endpoint cannot be determined from the PCAP alone — no process creation or execution artefacts are available in this capture.

### 2. Microsoft SmartScreen check

At 07:32:47, the host queried `checkappexec.microsoft.com` (resolved to `65.52.241.40`). This is consistent with Windows SmartScreen or Application Execution checking behaviour, which may occur when a new executable is encountered. This suggests the downloaded file may have been interacted with on the endpoint, but execution is not confirmed.

### 3. Data stash / possible exfiltration

At 07:37:16, approximately 4.5 minutes after the download, the host sent an HTTP POST to `209.94.62.96:4321/stash` with 851 bytes of hex-encoded data. The server responded with HTTP 200 and body "ok". The POST was directed to the same suspicious IP (209.94.62.96) but on a different port (4321) and a different endpoint (`/stash`).

The hex-encoded POST body has not been decoded or correlated with specific data in this analysis. Whether this represents exfiltration of stolen data, a check-in, or another purpose is not established.

### 4. Supporting network context

The capture also contains:
- Standard web traffic to `www.pexels.com` (image site)
- DNS-over-HTTPS queries to `mozilla.cloudflare-dns.com` and `doh.xfinity.com`
- Let's Encrypt CRL checks (`x1.c.lencr.org`, `yr.c.lencr.org`)
- mDNS/Google Cast discovery for a Smart TV
- SSDP/UPnP multicast traffic
- TLS traffic to various cloud providers (Google, Cloudflare, etc.)
- A TLS conversation between 10.0.0.34 and 10.0.0.6:9876 (local service, 1,468 packets, 807 kB)

None of the above are inherently suspicious in isolation.

## Indicators of compromise (IoCs)

| Type | Indicator | Context |
|------|-----------|---------|
| Domain | `www.w3ch43t3rz.com` | Suspicious domain serving malicious file |
| IP | `209.94.62.96` | Server hosting malicious file and receiving POST data |
| URL | `http://www.w3ch43t3rz.com:1234/download/RobRunAimBot.exe` | Downloaded executable |
| URL | `http://209.94.62.96:4321/stash` | Data stash/exfiltration endpoint |
| Filename | `RobRunAimBot.exe` | Aim bot (gaming cheat) executable |
| File hash (SHA-256) | Not computed (file not extracted) | — |
| User-Agent | `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0` | Browser used for download |

## MITRE ATT&CK mapping

| Technique | Name | Evidence / rationale | Confidence |
|-----------|------|----------------------|------------|
| T1105 | Ingress Tool Transfer | Download of `RobRunAimBot.exe` from external server | Medium — download observed; execution not confirmed |
| T1041 | Exfiltration Over C2 Channel | HTTP POST to `/stash` on same suspicious IP with hex-encoded data | Low — POST observed; exfiltration not confirmed; content not decoded |
| T1204.002 | User Execution: Malicious File | Download of executable via browser | Low — download observed; execution not confirmed |
| T1071.001 | Application Layer Protocol: Web Protocols | HTTP used for download and data transfer | Medium — HTTP traffic observed |

All mappings are tentative and based on observed network traffic only. No execution, exfiltration, or malicious intent is confirmed.

## Limitations

- Only a single PCAPNG file was available. No endpoint artefacts (Amcache, UserAssist, Prefetch, Event Logs) were examined.
- The downloaded executable was not extracted or analysed (file hash, strings, behaviour unknown).
- The POST body (851 bytes, hex-encoded) was not decoded or correlated with specific data.
- The TLS traffic between 10.0.0.34 and 10.0.0.6:9876 was not decrypted (no keys available).
- The 10.0.0.6:9876 conversation (1,468 packets, 807 kB) was not analysed in detail; it may be a local service unrelated to the incident.
- No DNS resolution for `209.94.62.96` reverse lookup was available.
- The capture covers only ~350 seconds; activity before or after this window is unknown.

## Conclusion

The CincoDeTiburon capture documents a sequence of network events on 2026-12-07 in which internal host 10.0.0.34 downloaded a suspicious executable (`RobRunAimBot.exe`) from a leetspeak domain (`www.w3ch43t3rz.com`) on a non-standard port, triggered a Microsoft SmartScreen check, and subsequently sent 851 bytes of hex-encoded data to a `/stash` endpoint on the same suspicious IP. These observations are consistent with a malicious download followed by possible data exfiltration, but execution, exfiltration, and malicious intent are not confirmed from the available network evidence alone.

## References

- Wireshark/tshark documentation: https://www.wireshark.org/docs/
- MITRE ATT&CK: https://attack.mitre.org/
- Hack The Box Sherlock: CincoDeTiburon (planned lab; challenge evidence remains subject to HTB's sharing rules)

[Back to top](#htb-sherlock-cincodetiburon)
