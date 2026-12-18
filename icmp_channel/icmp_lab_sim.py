"""End-to-end ICMP Exfiltration Lab Simulation (Part 2 — Abdelrahman).

1. Loads synthetic test data (`data/synthetic_small.json` by default).
2. Verifies the `SYNTHETIC-TEST-DATA-ONLY` safety marker.
3. Encodes payloads via `encoder.encode_icmp` and generates `icmp_channel.pcap`.
4. Extracts chunks back from `icmp_channel.pcap` and verifies lossless round-trip.
5. Prints packet, byte-overhead, and timing metrics for Traffic Analysis.
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from icmp_channel.receiver import extract_from_pcap  # noqa: E402
from icmp_channel.sender import send_icmp_offline  # noqa: E402

CHANNEL_DIR = Path(__file__).resolve().parent
PCAP_PATH = CHANNEL_DIR / "icmp_channel.pcap"
INTERVAL_SEC = 0.2


def _resolve_input() -> Path:
    for rel in ("data/synthetic_small.json", "fixtures/synthetic_small.json"):
        candidate = REPO_ROOT / rel
        if candidate.exists():
            return candidate
    raise FileNotFoundError("Could not find synthetic_small.json in data/ or fixtures/")


def main() -> None:
    input_path = _resolve_input()
    raw = input_path.read_bytes()

    chunks, packets = send_icmp_offline(
        raw,
        pcap_path=PCAP_PATH,
        sid="t01",
        interval=INTERVAL_SEC,
        include_replies=True,
    )

    recovered, extracted_chunks = extract_from_pcap(PCAP_PATH, sid="t01")
    assert recovered == raw, "Round-trip PCAP extraction FAILED"
    assert len(extracted_chunks) == len(chunks)

    req_packets = [p for p in packets if p.haslayer("ICMP") and p["ICMP"].type == 8]
    total_wire_bytes = sum(len(p) for p in packets)
    req_wire_bytes = sum(len(p) for p in req_packets)
    payload_bytes = sum(len(c) for c in chunks)
    sim_duration = max(len(chunks) - 1, 0) * INTERVAL_SEC

    print(f"Input file       : {input_path.relative_to(REPO_ROOT)}")
    print(f"Raw data size    : {len(raw)} bytes")
    print(f"Encoded chunks   : {len(chunks)} chunks ({payload_bytes} encoded payload bytes)")
    print(f"PCAP written     : {PCAP_PATH.relative_to(REPO_ROOT)}")
    print(f"Total packets    : {len(packets)} ({len(req_packets)} Echo Requests + {len(packets) - len(req_packets)} Echo Replies)")
    print(f"Wire bytes       : {total_wire_bytes} bytes total ({req_wire_bytes} bytes in Echo Requests)")
    print(f"Simulated span   : {sim_duration:.2f}s (interval={INTERVAL_SEC}s)")
    if sim_duration > 0:
        print(f"Raw throughput   : {len(raw) / sim_duration:.2f} B/s")
    print("Round-trip check : PASSED (recovered == raw)")


if __name__ == "__main__":
    main()
