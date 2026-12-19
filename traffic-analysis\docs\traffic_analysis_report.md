# Traffic Analysis & Documentation Report
**Project:** Red — Exfiltration & Covert Channels  
**Role:** Traffic Analysis & Documentation (Team Member #6)  
**Test Environment:** Kali Linux (VirtualBox) — Loopback / Lab Simulation (`lo` & offline PCAP analysis), `tcpdump`, Python (`scapy`)

---

## 1. Executive Summary
This report documents traffic signatures, throughput rates (`bytes/hr` and `KB/hr`), and timing behavior across the three simulated covert/exfiltration channels (**DNS**, **HTTPS**, and **ICMP**) using verified synthetic test data (`SYNTHETIC-TEST-DATA-ONLY`). At the tested parameters, **DNS** achieved `1,014.33 KB/hr` synthetic throughput (`4,390.11 KB/hr` wire), **HTTPS** achieved `7,107.56 KB/hr` synthetic throughput (`56,928.45 KB/hr` wire), and **ICMP** achieved `8,966.53 KB/hr` synthetic throughput (`14,291.93 KB/hr` wire over a `2.61s` capture span at a `0.2s` request interval).

---

## 2. Encoding & Channel Specification Reference (v1)
All channels rely on reversible encoding only—**no encryption**, **no compression**, and **no integrity check (checksum/MAC)**:

| Channel | Encoding | Raw Chunk Size | Wire / Payload Format | Transport / Capture Details |
|---|---|---|---|---|
| **DNS** | Base32 (unpadded) | `30` bytes | `{seq}.{sid}.v1.{base32}.exfil.test` | Lab capture on `lo` (UDP/5353) |
| **HTTPS** | Base64url (unpadded) | `1024` bytes | JSON body: `{"v":1,"sid":"t01","seq":...,"tot":...,"data":"..."}` | TLS beacon capture on `lo` (TCP/8443) |
| **ICMP** | Base64url (unpadded) | `500` bytes | `{"v":1,"sid":"t01","seq":<n>,"tot":<N>}\|<base64url>` | ICMP Echo Request (`type=8`) + Reply (`type=0`, `ok`), `id=0x1337`, `0.2s` interval (`icmp_channel.pcap`) |

---

## 3. Quantitative Traffic Measurements

| Metric | DNS Baseline (`dns_sim_01s.pcap`) | HTTPS Beacon (`https_beacon_05s.pcap`) | ICMP Channel (`icmp_channel.pcap`) |
|---|---|---|---|
| **Capture / Active Span** | `22.47` s | `3.21` s | `2.61` s (`0.2s` request interval) |
| **Total Packets** | `217` | `109` | `28` (`14` Req + `14` Reply) |
| **Total Wire Bytes** | `28,059` B | `51,926` B | `10,590` B (`9,386` B encoded payload) |
| **Request / Query Rate** | `579.44` query/min (`217` queries) | `130.98` req/min (`7` beacons) | `322.46` req/min (`14` requests) |
| **Synthetic Data Throughput** | `1,038,674.55` B/hr (`1,014.33` KB/hr) | `7,278,141.08` B/hr (`7,107.56` KB/hr) | `9,181,727.38` B/hr (`8,966.53` KB/hr) |
| **Total Wire Throughput** | `4,495,475.74` B/hr (`4,390.11` KB/hr) | `58,294,732.92` B/hr (`56,928.45` KB/hr) | `14,634,932.71` B/hr (`14,291.93` KB/hr) |
| **Timing & Cadence** | Paced query bursts (`~9.66` queries/s avg) | Min `0.430s`, Mean `0.533s`, Max `0.598s`, Jitter/Std `0.065s` | Min `0.200s`, Mean `0.200s`, Max `0.200s`, Jitter/Std `0.000s` |

---

## 4. Traffic Signatures & Detectability Trade-offs

### DNS Channel
- **Observable Signature:** High query frequency over the capture window, small `30`-byte raw chunks split across many queries, and structured subdomain labels carrying Base32-encoded data under `.exfil.test`.
- **Detectability vs. Throughput:** Elevated query volume and label structure create clear telemetry in DNS logs; increasing query delays lowers rate spikes at the cost of longer transfer duration.

### HTTPS Channel
- **Observable Signature:** Periodic `POST` beaconing (`mean 0.533s`, `std 0.065s`) with consistent chunk sizes (`1,420` bytes for full `1,024`-byte raw chunks after JSON + Base64url framing, and `506` bytes for the final chunk).
- **Detectability vs. Throughput:** TLS conceals payload content on the wire, shifting detection toward **inter-arrival periodicity**, **uniform request sizes**, and **cumulative byte volume**. Adding larger jitter weakens periodicity signals while slowing transfer completion.

### ICMP Channel
- **Observable Signature:** `14` ICMP Echo Requests (`type=8`, `id=0x1337`) carrying JSON + Base64url chunks (`9,386` encoded payload bytes in the capture) paired with minimal `2`-byte (`ok`) Echo Replies (`type=0`) at a fixed `0.2s` interval.
- **Detectability vs. Throughput:** Oversized ICMP payloads (~710+ bytes vs. standard 32–56 byte ping payloads), asymmetric request/reply sizes, structured `{"v":1,...}|` headers, and zero-jitter `0.2s` spacing make detection straightforward via ICMP payload-length and rate rules (e.g., `icmp && icmp.type == 8 && data.len > 64`). Introducing random jitter or smaller chunks reduces regularity at the cost of lower throughput and longer duration.

### Security & Blue Team Considerations
- **No Payload Encryption:** Because encoding is reversible without encryption, decoded chunks expose underlying data structure (and HTTPS protects transit via TLS rather than end-to-end payload encryption).
- **No Integrity Verification:** Lack of checksums or MACs means modified or dropped chunks can alter decoded output without built-in authentication.

---

## 5. MITRE ATT&CK Mapping
- **T1048.003** — Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol (applicable to ICMP/DNS unencrypted payload transport).
- **T1071.001** — Application Layer Protocol: Web Protocols (HTTPS beaconing pattern).
- **T1095** — Command and Control: Non-Application Layer Protocol (ICMP tunneling/beaconing).

---

## 6. Artifacts & Reproducibility Checklist
- **Captures:** `dns_sim_01s.pcap`, `https_beacon_05s.pcap`, `icmp_channel.pcap`
- **Analysis & Test Scripts:** `analyze_dns.py`, `analyze_https.py`, `analyze_icmp.py`, `run_https_beacon.py`
- **Documentation Output:** `traffic_analysis_report.md`
