import argparse
import json
import math
from pathlib import Path
from scapy.all import ICMP, Raw, rdpcap


def parse_icmp_header(payload: bytes) -> dict | None:
    if b"|" not in payload:
        return None
    header_part, _, _ = payload.partition(b"|")
    try:
        obj = json.loads(header_part.decode("utf-8"))
        if isinstance(obj, dict) and {"v", "sid", "seq", "tot"}.issubset(obj.keys()):
            return obj
    except Exception:
        return None
    return None


def analyze_icmp_pcap(pcap_path: Path, raw_bytes_override: int | None = None) -> dict:
    packets = rdpcap(str(pcap_path))
    if not packets:
        raise ValueError(f"No packets found in {pcap_path}")

    timestamps = [float(pkt.time) for pkt in packets]
    duration = max(timestamps) - min(timestamps)

    total_packets = len(packets)
    total_wire_bytes = sum(len(pkt) for pkt in packets)

    req_packets = []
    rep_packets = []
    req_times = []
    encoded_payload_bytes = 0
    inferred_raw_bytes = 0

    for pkt in packets:
        if pkt.haslayer(ICMP):
            icmp_type = int(pkt[ICMP].type)
            if icmp_type == 8:
                req_packets.append(pkt)
                req_times.append(float(pkt.time))
                if pkt.haslayer(Raw):
                    payload = bytes(pkt[Raw].load)
                    encoded_payload_bytes += len(payload)
                    hdr = parse_icmp_header(payload)
                    if hdr and "raw_len" in hdr:
                        inferred_raw_bytes += int(hdr["raw_len"])
            elif icmp_type == 0:
                rep_packets.append(pkt)

    # Fallback: synthetic_small.json is 6644 bytes when not specified
    synthetic_bytes = raw_bytes_override if raw_bytes_override is not None else (
        inferred_raw_bytes if inferred_raw_bytes > 0 else 6644
    )

    intervals = [
        req_times[i] - req_times[i - 1]
        for i in range(1, len(req_times))
    ]

    if intervals:
        min_int = min(intervals)
        max_int = max(intervals)
        mean_int = sum(intervals) / len(intervals)
        variance = sum((x - mean_int) ** 2 for x in intervals) / len(intervals)
        std_int = math.sqrt(variance)
    else:
        min_int = max_int = mean_int = std_int = 0.0

    # If duration from timestamps is ~0 (e.g. offline generated span), use request span or fallback
    effective_span = duration if duration > 0 else (max(len(req_packets) - 1, 0) * 0.2)

    req_per_min = (len(req_packets) / effective_span * 60.0) if effective_span > 0 else 0.0
    synth_b_hr = (synthetic_bytes / effective_span * 3600.0) if effective_span > 0 else 0.0
    wire_b_hr = (total_wire_bytes / effective_span * 3600.0) if effective_span > 0 else 0.0

    return {
        "pcap": str(pcap_path),
        "duration_s": round(effective_span, 2),
        "raw_duration_s": round(duration, 4),
        "total_packets": total_packets,
        "echo_requests": len(req_packets),
        "echo_replies": len(rep_packets),
        "total_wire_bytes": total_wire_bytes,
        "encoded_payload_bytes": encoded_payload_bytes,
        "synthetic_bytes": synthetic_bytes,
        "req_per_min": round(req_per_min, 2),
        "min_interval_s": round(min_int, 3),
        "mean_interval_s": round(mean_int, 3),
        "max_interval_s": round(max_int, 3),
        "jitter_std_s": round(std_int, 3),
        "synth_bytes_hr": round(synth_b_hr, 2),
        "synth_kb_hr": round(synth_b_hr / 1024.0, 2),
        "wire_bytes_hr": round(wire_b_hr, 2),
        "wire_kb_hr": round(wire_b_hr / 1024.0, 2),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze ICMP exfiltration PCAP traffic")
    parser.add_argument(
        "--pcap",
        type=Path,
        default=Path.home() / "exfil_analysis/pcaps/icmp_channel.pcap",
        help="Path to ICMP PCAP file",
    )
    parser.add_argument(
        "--raw-bytes",
        type=int,
        default=6644,
        help="Synthetic raw payload size in bytes (default: 6644 for synthetic_small.json)",
    )
    args = parser.parse_args()

    stats = analyze_icmp_pcap(args.pcap, raw_bytes_override=args.raw_bytes)
    print(f"Capture file: {stats['pcap']}")
    print(f"Capture duration / time span: {stats['duration_s']} seconds")
    print(f"Total packets: {stats['total_packets']} ({stats['echo_requests']} Echo Requests + {stats['echo_replies']} Echo Replies)")
    print(f"Total wire bytes: {stats['total_wire_bytes']} | Encoded payload bytes: {stats['encoded_payload_bytes']}")
    print(f"Request rate: {stats['req_per_min']} requests/min")
    print(
        f"Inter-packet intervals (min / mean / max): "
        f"{stats['min_interval_s']}s / {stats['mean_interval_s']}s / {stats['max_interval_s']}s "
        f"(jitter/std: {stats['jitter_std_s']}s)"
    )
    print(f"Synthetic data rate: {stats['synth_bytes_hr']} bytes/hr ({stats['synth_kb_hr']} KB/hr)")
    print(f"Total traffic rate: {stats['wire_bytes_hr']} bytes/hr ({stats['wire_kb_hr']} KB/hr)")

if __name__ == "__main__":
    main()
