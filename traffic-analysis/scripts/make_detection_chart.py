"""Reproducible detection chart (no pcap needed).

Runs the real TLS HTTPS beacon locally, records each POST's send time and
body size, and renders traffic-analysis/detection_signals.png showing the
two signals that give the channel away: near-constant interval and uniform
request size.

Usage:
    python traffic-analysis/scripts/make_detection_chart.py
Needs: requests, cryptography, matplotlib (see requirements.txt).
"""

import json
import statistics
import subprocess
import sys
import time
from pathlib import Path

import requests
import urllib3

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import config  # noqa: E402
from encoder import encode_https  # noqa: E402

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
INTERVAL = 2.0


def capture():
    srv = subprocess.Popen(
        [sys.executable, str(ROOT / "https_channel" / "server.py")],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    time.sleep(2)
    try:
        raw = (ROOT / "fixtures" / "synthetic_small.json").read_bytes()
        chunks = encode_https(raw)
        url = f"https://{config.HTTPS_HOST}:{config.HTTPS_PORT}"
        times, sizes = [], []
        t0 = time.time()
        for c in chunks:
            sizes.append(len(json.dumps(c).encode()))
            requests.post(url, json=c, verify=False, timeout=5)
            times.append(time.time() - t0)
            time.sleep(INTERVAL)
        return times, sizes
    finally:
        srv.terminate()


def render(times, sizes, out_path):
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    intervals = [times[i] - times[i - 1] for i in range(1, len(times))]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.2))
    fig.suptitle("HTTPS Beacon - Detection Signals (why the Blue Team catches it)",
                 fontsize=13, fontweight="bold")

    x = range(1, len(intervals) + 1)
    ax1.bar(x, intervals, color="#c0392b", width=0.55)
    ax1.axhline(INTERVAL, color="#2c3e50", ls="--", lw=1, label=f"target {INTERVAL}s")
    ax1.set_title(f"Inter-beacon interval (std={statistics.pstdev(intervals):.4f}s)\n"
                  "near-constant = machine, not human", fontsize=10)
    ax1.set_xlabel("beacon #"); ax1.set_ylabel("seconds")
    ax1.set_ylim(0, INTERVAL + 0.6); ax1.legend(fontsize=8)

    xs = range(1, len(sizes) + 1)
    ax2.bar(xs, sizes, color="#2980b9", width=0.55)
    ax2.set_title(f"POST body size (std={statistics.pstdev(sizes):.0f}B)\n"
                  "uniform sizes = chunked payload", fontsize=10)
    ax2.set_xlabel("request #"); ax2.set_ylabel("bytes")

    plt.tight_layout(rect=[0, 0, 1, 0.93])
    plt.savefig(out_path, dpi=130)
    print(f"saved {out_path}")


if __name__ == "__main__":
    times, sizes = capture()
    render(times, sizes, ROOT / "traffic-analysis" / "detection_signals.png")
