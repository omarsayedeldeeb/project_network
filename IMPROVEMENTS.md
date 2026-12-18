# Improvements applied after peer review (Project 1 → score 72/100)

This version acts on the Blue-team peer evaluation. Changes were made to the
**safe, defensive** recommendations only. The evasion-oriented change
(randomised jitter / rotating domains to make the channels harder to detect)
was intentionally **not** implemented; detection weaknesses are instead
documented and discussed, which is the honest, defensible position.

| # | Reviewer recommendation | Status | Where |
|---|---|---|---|
| 3 | Integrity check (checksum) | ✅ Done | `encoder.py` — CRC-32 per chunk on **all three channels** (DNS, ICMP, HTTPS), verified on decode (`IntegrityError`) |
| 3 | Retransmission support | ✅ Done | `encoder.py` `missing_seqs()`; server reports missing chunks |
| 3 | Larger dataset (hundreds of KB) | ✅ Done | `data/synthetic_large.json` (~460 KB), covered by a test |
| 2 | Real TLS instead of plain HTTP | ✅ Done | `https_channel/server.py` self-signed TLS; client posts over HTTPS |
| 4 | Convert tests to pytest | ✅ Done | `tests/test_encoder.py` (15 tests) |
| 4 | Declare dependencies | ✅ Done | `requirements.txt` (requests, cryptography, scapy, pytest) |
| 5 | Config instead of hard-coded loopback | ✅ Done | `config.py` — host/bind/port/IPs via env vars, used by **all three channels** (HTTPS, DNS, ICMP) |
| 1 | Jitter / rotating domains (evasion) | ⬜ Not implemented by design | documented as a known weakness in the traffic report |

## How to test

```bash
pip install -r requirements.txt     # once
pytest -q                           # 15 tests, all pass
python integration_test.py          # all 3 channels round-trip
```

Live HTTPS channel (now real TLS):

```bash
python https_channel/server.py      # terminal 1  -> https://0.0.0.0:8443
python https_channel/client.py      # terminal 2  -> posts 7 chunks, 200 OK
```

Run on a two-host lab instead of loopback (no code change):

```bash
set CC_HTTPS_HOST=10.0.0.20
set CC_HTTPS_BIND=0.0.0.0
python https_channel/client.py
```
