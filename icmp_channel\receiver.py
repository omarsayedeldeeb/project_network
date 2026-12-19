"""ICMP Channel Receiver — extracts and reassembles ICMP exfiltrated payloads.

Reads ICMP Echo Request (type=8) packets from either:
  1. A `.pcap` capture file (`rdpcap`), or
  2. Live network traffic (`sniff`, requires root/admin + Npcap/libpcap)

Filters for valid Part 5 ICMP chunks (`{json_header}|<base64url>`) and
reconstructs the original bytes using `encoder.decode_icmp`.
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scapy.all import ICMP, Raw, rdpcap, sniff  # noqa: E402
from encoder import decode_icmp  # noqa: E402


def _parse_chunk_payload(payload: bytes, sid: str | None = None) -> tuple[dict, bytes] | None:
    """Decode the Base64url envelope and return its header and original chunk.

    The encoder prefixes four random bytes, then Base64url-encodes a JSON
    header, integrity value, and compressed data. The header is not visible
    directly in the ICMP payload.
    """
    try:
        encoded = payload.decode("ascii")
        padding = "=" * (-len(encoded) % 4)
        decoded = base64.urlsafe_b64decode(encoded + padding)
        blob = decoded[4:]  # strip the encoder's four-byte random prefix
        header_bytes, separator, _ = blob.partition(b"|")
        if not separator:
            return None
        header = json.loads(header_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError):
        return None

    if not isinstance(header, dict):
        return None
    if not {"v", "sid", "seq", "tot"}.issubset(header.keys()):
        return None
    if sid is not None and header["sid"] != sid:
        return None
    return header, payload

def extract_chunks_from_packets(packets, sid: str | None = None) -> list[bytes]:
    """Extract unique ICMP Echo Request (type=8) chunks from an iterable of Scapy packets."""
    seen_seqs: dict[int, bytes] = {}
    for pkt in packets:
        if not (pkt.haslayer(ICMP) and pkt.haslayer(Raw)):
            continue
        if pkt[ICMP].type != 8:
            continue
        parsed = _parse_chunk_payload(bytes(pkt[Raw].load), sid=sid)
        if parsed is None:
            continue
        header, chunk = parsed
        seq = int(header["seq"])
        if seq not in seen_seqs:
            seen_seqs[seq] = chunk
    return [seen_seqs[seq] for seq in sorted(seen_seqs)]


def extract_from_pcap(pcap_path: Path | str, sid: str | None = None) -> tuple[bytes, list[bytes]]:
    """Read a PCAP file and decode the reassembled ICMP payload."""
    packets = rdpcap(str(pcap_path))
    chunks = extract_chunks_from_packets(packets, sid=sid)
    if not chunks:
        raise ValueError(f"No valid ICMP exfiltration chunks found in {pcap_path}")
    recovered, missing = decode_icmp(chunks)
    if missing:
        raise ValueError(f"Missing or invalid ICMP chunks: {missing}")
    return recovered, chunks


def sniff_icmp_live(
    iface: str | None = None,
    count: int = 0,
    timeout: int = 30,
    sid: str | None = None,
) -> tuple[bytes, list[bytes]]:
    """Sniff live ICMP Echo Requests and decode the reassembled payload."""
    packets = sniff(filter="icmp", iface=iface, count=count, timeout=timeout)
    chunks = extract_chunks_from_packets(packets, sid=sid)
    if not chunks:
        raise ValueError("No valid ICMP exfiltration chunks captured during live sniff")
    recovered, missing = decode_icmp(chunks)
    if missing:
        raise ValueError(f"Missing or invalid ICMP chunks: {missing}")
    return recovered, chunks


def main() -> None:
    parser = argparse.ArgumentParser(description="ICMP Exfiltration Channel Receiver")
    parser.add_argument(
        "--pcap",
        type=Path,
        default=Path(__file__).resolve().parent / "icmp_channel.pcap",
        help="PCAP file to extract payload from",
    )
    parser.add_argument("--sid", default=None, help="Filter by session ID (optional)")
    parser.add_argument("--output", type=Path, default=None, help="Optional file to save recovered bytes")
    parser.add_argument("--live", action="store_true", help="Sniff live ICMP traffic instead of reading PCAP")
    parser.add_argument("--iface", default=None, help="Network interface for live sniff")
    parser.add_argument("--timeout", type=int, default=30, help="Live sniff timeout in seconds")
    args = parser.parse_args()

    if args.live:
        recovered, chunks = sniff_icmp_live(iface=args.iface, timeout=args.timeout, sid=args.sid)
    else:
        recovered, chunks = extract_from_pcap(args.pcap, sid=args.sid)

    if args.output is not None:
        args.output.write_bytes(recovered)
        print(f"Saved recovered payload ({len(recovered)} bytes) to {args.output}")
    else:
        print(f"Recovered {len(recovered)} bytes across {len(chunks)} ICMP chunks")


if __name__ == "__main__":
    main()
