"""
Integration test — Member 7 (Integration & Detection Testing)
Runs ONE shared synthetic dataset through all 3 exfil channel encoders
(DNS, ICMP, HTTPS) and verifies each round-trips losslessly.
"""

from pathlib import Path
from encoder import (
    encode_dns, decode_dns,
    encode_icmp, decode_icmp,
    encode_https, decode_https,
)

FIXTURE = Path("fixtures/synthetic_small.json")


def check_marker(raw: bytes):
    assert b"SYNTHETIC-TEST-DATA-ONLY" in raw, "Refusing non-synthetic input"


def run_dns(raw: bytes):
    names = encode_dns(raw)
    recovered = decode_dns(names)
    ok = recovered == raw
    print(f"[DNS]   chunks={len(names):<4} round_trip={'PASS' if ok else 'FAIL'}")
    return ok


def run_icmp(raw: bytes):
    chunks = encode_icmp(raw)
    recovered, missing = decode_icmp(chunks)   # rev 2 returns (bytes, list[int])
    ok = (recovered == raw) and (missing == [])
    print(f"[ICMP]  chunks={len(chunks):<4} missing={missing} "
          f"round_trip={'PASS' if ok else 'FAIL'}")
    return ok


def run_https(raw: bytes):
    bodies = encode_https(raw)
    recovered, missing = decode_https(bodies)  # rev 2 returns (bytes, list[int])
    ok = (recovered == raw) and (missing == [])
    print(f"[HTTPS] chunks={len(bodies):<4} missing={missing} "
          f"round_trip={'PASS' if ok else 'FAIL'}")
    return ok


def main():
    raw = FIXTURE.read_bytes()
    check_marker(raw)
    print(f"Shared dataset: {FIXTURE} ({len(raw)} bytes)\n")

    results = {
        "DNS": run_dns(raw),
        "ICMP": run_icmp(raw),
        "HTTPS": run_https(raw),
    }

    print("\n--- Integration Summary ---")
    all_pass = all(results.values())
    for channel, ok in results.items():
        print(f"{channel:<6}: {'PASS' if ok else 'FAIL'}")
    print(f"\nOverall: {'ALL CHANNELS PASS on shared dataset' if all_pass else 'FAILURE DETECTED'}")


if __name__ == "__main__":
    main()