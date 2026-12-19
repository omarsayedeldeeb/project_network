"""Automated self-tests for Part 2 — ICMP Exfiltration Channel."""

from __future__ import annotations

import random
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scapy.all import rdpcap, wrpcap  # noqa: E402
from icmp_channel.receiver import extract_from_pcap  # noqa: E402
from icmp_channel.sender import assert_synthetic_data, send_icmp_offline  # noqa: E402


def _data_dir() -> Path:
    for name in ("data", "fixtures"):
        d = REPO_ROOT / name
        if d.exists():
            return d
    raise FileNotFoundError("Neither data/ nor fixtures/ directory found")


def test_all_synthetic_datasets_pcap_roundtrip() -> None:
    data_dir = _data_dir()
    with tempfile.TemporaryDirectory() as tmpdir:
        for fname in ("synthetic_small.json", "synthetic_small.csv", "synthetic_small.txt"):
            raw = (data_dir / fname).read_bytes()
            pcap_path = Path(tmpdir) / f"{fname}.pcap"
            chunks, packets = send_icmp_offline(raw, pcap_path=pcap_path, sid="test")
            recovered, extracted = extract_from_pcap(pcap_path, sid="test")
            assert recovered == raw, f"PCAP round-trip failed for {fname}"
            assert len(extracted) == len(chunks)
            assert len(packets) == 2 * len(chunks)
            print(f"[PASS] {fname:24} raw={len(raw):5}B  chunks={len(chunks):2}  packets={len(packets):2}")


def test_out_of_order_pcap_extraction() -> None:
    data_dir = _data_dir()
    raw = (data_dir / "synthetic_small.json").read_bytes()
    with tempfile.TemporaryDirectory() as tmpdir:
        pcap_path = Path(tmpdir) / "ordered.pcap"
        shuffled_pcap = Path(tmpdir) / "shuffled.pcap"
        send_icmp_offline(raw, pcap_path=pcap_path, sid="ooo")

        pkts = list(rdpcap(str(pcap_path)))
        random.Random(42).shuffle(pkts)
        wrpcap(str(shuffled_pcap), pkts)

        recovered, _ = extract_from_pcap(shuffled_pcap, sid="ooo")
        assert recovered == raw, "Out-of-order PCAP extraction failed"
        print("[PASS] out-of-order PCAP extraction")


def test_safety_guard_rejects_non_synthetic() -> None:
    try:
        assert_synthetic_data(b"real secret data without marker")
    except ValueError:
        print("[PASS] safety guard rejects non-synthetic input")
        return
    raise AssertionError("Safety guard failed to reject non-synthetic input")


if __name__ == "__main__":
    test_all_synthetic_datasets_pcap_roundtrip()
    test_out_of_order_pcap_extraction()
    test_safety_guard_rejects_non_synthetic()
    print("All ICMP channel self-tests passed.")
