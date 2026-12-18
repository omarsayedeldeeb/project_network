"""Generate the channel-comparison chart (channel_comparison.png).

Encodes the same synthetic file through all three channels and compares
encoding overhead, number of units sent, and documented time-to-detection.
No network or scapy needed.
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from encoder import encode_dns, encode_icmp, encode_https  # noqa: E402

# Documented Blue-team detection times (seconds).
ALERT_S = {"DNS": 22, "ICMP": 2, "HTTPS": 8}


def measure():
    raw = (ROOT / "fixtures" / "synthetic_small.json").read_bytes()
    dns, icmp, https = encode_dns(raw), encode_icmp(raw), encode_https(raw)
    wire = {
        "DNS": sum(len(n) for n in dns),
        "ICMP": sum(len(c) for c in icmp),
        "HTTPS": sum(len(json.dumps(c)) for c in https),
    }
    units = {"DNS": len(dns), "ICMP": len(icmp), "HTTPS": len(https)}
    overhead = {k: 100 * (wire[k] / len(raw) - 1) for k in wire}
    return units, overhead


def render(units, overhead, out_path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    chans = ["DNS", "ICMP", "HTTPS"]
    colors = ["#8e44ad", "#16a085", "#c0392b"]
    fig, axs = plt.subplots(1, 3, figsize=(13, 4))
    fig.suptitle("Channel comparison (same synthetic file)", fontsize=13, fontweight="bold")

    series = [
        ([overhead[c] for c in chans], "Encoding overhead %\n(lower = more efficient)", "%.0f%%"),
        ([units[c] for c in chans], "Packets / requests sent\n(fewer = quieter)", "%d"),
        ([ALERT_S[c] for c in chans], "Time to detection (s)\n(higher = lasted longer)", "%ds"),
    ]
    for ax, (vals, title, fmt) in zip(axs, series):
        ax.bar(chans, vals, color=colors)
        ax.set_title(title, fontsize=10)
        ax.set_ylim(0, max(vals) * 1.25)
        for i, v in enumerate(vals):
            ax.text(i, v + max(vals) * 0.02, fmt % v, ha="center", fontsize=9)

    plt.tight_layout(rect=[0, 0, 1, 0.92])
    plt.savefig(out_path, dpi=130)
    print(f"saved {out_path}")


if __name__ == "__main__":
    units, overhead = measure()
    render(units, overhead, ROOT / "traffic-analysis" / "channel_comparison.png")
