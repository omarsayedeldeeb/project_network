"""Detection dashboard — Blue-team view of our own channels.

Reads a channel PCAP and reports the statistical signals a flow-level
monitor (Zeek / Suricata) uses to flag the channel:

  * timing regularity   (low jitter = automated beacon, not a human)
  * payload-size uniformity (constant sizes = chunked exfil)
  * request volume / rate

It prints a per-capture table and a plain-language verdict. This is the
defensive half of the project: we attack, then we show exactly how the
attack is caught.

Usage:
    python traffic-analysis/scripts/detector.py <pcap> [--port 8443]

Needs scapy (see requirements.txt). Works on .pcap and .pcapng.
"""

import argparse
import statistics
import sys


def _load(pcap_path):
    try:
        from scapy.all import rdpcap
    except ImportError:
        sys.exit("scapy is required: pip install -r requirements.txt")
    return rdpcap(pcap_path)


def analyse(pcap_path, port=None):
    from scapy.all import IP, TCP

    pkts = _load(pcap_path)
    if not pkts:
        print("empty capture")
        return

    # Packets that carry an application payload (the beacons / data units).
    data_times, data_sizes = [], []
    for p in pkts:
        if p.haslayer(IP):
            payload = bytes(p[TCP].payload) if p.haslayer(TCP) else b""
            if payload:
                if port and p.haslayer(TCP) and port not in (p[TCP].sport, p[TCP].dport):
                    continue
                data_times.append(float(p.time))
                data_sizes.append(len(payload))

    if len(data_times) < 2:
        print("not enough data packets to analyse")
        return

    # Collapse packets into beacons: a new beacon starts after a > 50 ms gap.
    beacons = [data_times[0]]
    for t in data_times[1:]:
        if t - beacons[-1] > 0.05:
            beacons.append(t)
    intervals = [beacons[i] - beacons[i - 1] for i in range(1, len(beacons))]

    span = data_times[-1] - data_times[0]
    size_std = statistics.pstdev(data_sizes) if len(data_sizes) > 1 else 0.0
    iv_mean = statistics.mean(intervals) if intervals else 0.0
    iv_std = statistics.pstdev(intervals) if len(intervals) > 1 else 0.0

    print(f"\n=== Detection report: {pcap_path} ===")
    print(f"packets                : {len(pkts)}")
    print(f"data/beacon packets    : {len(data_times)}")
    print(f"capture span           : {span:.2f} s")
    print(f"beacons                : {len(beacons)} "
          f"({len(beacons)/(span/60):.1f} per min)" if span else "")
    if intervals:
        print(f"interval  min/mean/max : {min(intervals):.3f} / "
              f"{iv_mean:.3f} / {max(intervals):.3f} s")
        print(f"interval jitter (std)  : {iv_std:.4f} s")
    print(f"payload size mean/std  : {statistics.mean(data_sizes):.0f} / {size_std:.1f} B")

    # ── Verdict ──
    flags = []
    if intervals and iv_std < 0.25 * max(iv_mean, 1e-6):
        flags.append("near-constant interval (automated beacon, not human)")
    if size_std < 0.10 * max(statistics.mean(data_sizes), 1e-6):
        flags.append("uniform payload sizes (fixed-size chunked data)")
    if span and len(beacons) / (span / 60) > 20:
        flags.append("high request rate to one endpoint")

    print("\nVerdict:")
    if flags:
        print("  DETECTED - signals that give the channel away:")
        for f in flags:
            print(f"    * {f}")
    else:
        print("  no strong flow-level signal in this capture")
    print()


def main():
    ap = argparse.ArgumentParser(description="Covert-channel detection dashboard")
    ap.add_argument("pcap", help="path to a channel .pcap / .pcapng")
    ap.add_argument("--port", type=int, default=None,
                    help="only count packets on this TCP port (e.g. 8443)")
    args = ap.parse_args()
    analyse(args.pcap, port=args.port)


if __name__ == "__main__":
    main()
