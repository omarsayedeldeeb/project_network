# HTTPS Covert Channel — Traffic Signature

## Overview
Member 3 — HTTPS exfiltration channel. Moves only synthetic/fake test data
generated for this lab. Simulates an HTTPS beaconing pattern disguised as
normal analytics/telemetry traffic.

## Protocol Details
- Transport: HTTP POST (lab test used plaintext HTTP over loopback;
  production use would run over TLS on port 443)
- Endpoint: single POST `/` endpoint
- Content-Type: application/json
- Chunking: payload is split via `encode_https()` (Part 5 encoder) into
  JSON chunks with fields: `v` (version), `sid` (session id), `seq`
  (chunk sequence), `total` (total chunks), `data` (base64 payload)

## Beaconing Pattern
- One POST request per chunk
- Fixed interval of 2 seconds between requests (configurable)
- Server responds 200 OK with `{"status": "ok"}` after each chunk,
  mimicking a typical analytics-ack response

## Observed Packet Sizes (from captured PCAP)
- POST request packet: 181 bytes (single-chunk test, 44-byte payload)
- Response packet: 44 bytes
- Full exchange (SYN → FIN): 15 packets

## Detection Notes
- Traffic blends in as ordinary JSON API calls — no unusual headers
- Fixed 2s interval is a potential detection signature (real
  telemetry apps usually jitter their intervals)
- Repeated POSTs to the same endpoint with monotonically increasing
  "seq" field is a clear tell once correlated

## Files
- `server.py` — receiver, listens on port 8443, stores received chunks
- `client.py` — sender, encodes data via `encode_https()`, POSTs each
  chunk with a delay
- `https_channel.pcap` — captured traffic sample
