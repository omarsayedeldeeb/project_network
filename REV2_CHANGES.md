# Revision 2 — Changes since 72/100 evaluation

## Addressed (from Blue Team recommendations)

| # | Recommendation | Implementation |
|---|---|---|
| 1 | Jitter, variable chunk sizes, rotating domains | DNS domain rotates per chunk (5 domains); variable chunk sizes DNS 20-30B / ICMP 300-600B / HTTPS 800-1200B; per-chunk 4-byte nonce |
| 2 | Real TLS + remove fixed JSON header | Real TLS already present in https_channel/server.py; ICMP header now encrypted via Fernet, invisible on wire |
| 3 | Checksum + retransmission + larger dataset | HMAC-SHA256 per chunk; decoders return (data, missing_seqs); fixtures expanded to 100 (36 KB) and 500 (471 KB) records |
| 4 | pytest + requirements.txt | pytest suite = 23 passed; requirements.txt updated with faker, cryptography, scapy, pytest, requests |
| 5 | Config instead of hardcoded loopback | config.py already in place (Part 7) |

## New in Revision 2 (above 85/100 baseline)

- **zlib compression (level 9)** for ICMP/HTTPS payloads: 53-85% reduction (large JSON 471 KB → 69 KB)
- **HMAC-SHA256** keyed integrity replacing unkeyed SHA-256
- **4-byte random nonce per chunk** — hides the Fernet `Z0FBQUFBQn` prefix on the wire
- **DNS domain rotation per chunk** — 5 domains + random filler labels (label counts 7–8)
- **Medium (100 rec) + Large (500 rec) fixtures** generated and tested
- **Tests updated** for `(data, missing)` API return and revision 2 spec
- **`encoding_spec.md` and `overhead_report.md`** updated with measured revision 2 numbers

## Verified results

- `python -m pytest -q` → 23 passed
- `python integration_test.py` → DNS PASS, ICMP PASS, HTTPS PASS
- `python test_dns.py` → 5 domains seen, label counts 7–8, 18,807 queries on 471 KB file
- `python test_icmp.py` → 85% compression, dropped/corrupt chunks detected
- `python test_https.py` → 85% compression, tamper detection works
- `red_vs_blue_result.json` shows **DNS detection 5× slower** (old: 10 queries/1 domain; new: 50 queries/5 domains)

## Known limits (unchanged)

- ICMP payload still > 64 B → icmp_tunnel.zeek still fires on first packet
- HTTPS beacon rule fires unless sender applies jitter (Part 3 side)