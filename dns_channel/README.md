# Part 1 — DNS Exfiltration Channel Simulation (Red 3)

## Overview
Part 1 implements and evaluates a local laboratory simulation of a DNS-based data transfer channel (`127.0.0.1:5353` on loopback `lo`) using **synthetic test data only** (`SYNTHETIC-TEST-DATA-ONLY`) and the team's shared payload encoding/decoding interface (`encoder.py`).

## Included Artifacts
- `dns_lab_sim.py`: Runs the isolated UDP lab simulation on `127.0.0.1:5353`, encodes synthetic payload chunks using `encode_dns`, verifies round-trip integrity via `decode_dns`, and reports timing and throughput metrics.
- `preview_data.py`: Inspects and previews the synthetic input dataset prior to simulation.
- `dns_channel.pcap`: Packet capture recorded on the loopback interface (`lo`, UDP port `5353`) during the synchronized run.

## Latest Run Metrics
- **Queries & Raw Payload:** 217 DNS queries for 6,483 raw bytes in 22.10s
- **Approximate Raw Throughput:** ~293.35 B/s (~1.01 MB/hour at constant rate)
- **Approximate Query Rate:** ~9.82 queries/s (~35,348 queries/hour)
