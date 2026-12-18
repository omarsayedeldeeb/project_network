# ICMP Covert Channel — Traffic Signature

## Overview
Part 2 — ICMP exfiltration channel (Abdelrahman). Moves only synthetic test data (`SYNTHETIC-TEST-DATA-ONLY`) in an isolated lab environment by embedding encoded data chunks inside ICMP Echo Request (`type=8`, `code=0`) payloads.

## Protocol Details
- **Transport:** ICMP (`IP proto 1`), Echo Request (`type=8`) carrying exfiltrated chunks; Echo Reply (`type=0`) with minimal `ok` payload.
- **Chunking:** Payload is split via `encode_icmp()` (Part 5 encoder, 500 raw bytes per chunk) into `{"v":1,"sid":"t01","seq":<n>,"tot":<N>}|<base64url>`.
- **Addressing (Offline Lab Capture):** `10.0.0.10` → `10.0.0.20`, fixed `icmp.id = 0x1337`, monotonically incrementing `icmp.seq` (`1..14`).

## Observed Metrics (`icmp_channel.pcap` on `data/synthetic_small.json`)
- **Raw Data Size:** 6,644 bytes
- **Chunks / Echo Requests:** 14 (`9,484` encoded payload bytes)
- **Total Packets:** 28 (14 Echo Requests + 14 Echo Replies)
- **Total Wire Bytes:** 10,688 bytes (`10,072` bytes in Echo Requests)
- **Beaconing Interval:** Fixed `0.2s` between Echo Requests (`2.60s` total span)

## Blue Team Detection Notes
- **Abnormal ICMP Payload Size:** Standard OS `ping` payloads are typically 32–56 bytes of fixed pattern; exfiltration Echo Requests carry ~710+ bytes of JSON + Base64url data.
- **Asymmetric Request/Reply Payload:** Echo Requests carry large payloads while Echo Replies carry only 2 bytes (`ok`), whereas normal `ping` echoes the exact request payload back.
- **Structured / High-Entropy Payload:** Presence of `{"v":1,"sid":...}|` JSON headers and Base64url strings inside `icmp.data`.
- **Fixed Timing:** Constant `0.2s` inter-packet interval.
- **Wireshark Filter:** `icmp && icmp.type == 8 && data.len > 64`

## MITRE ATT&CK Mapping
- **T1048.003** — Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol
- **T1095** — Command and Control: Non-Application Layer Protocol (ICMP)
