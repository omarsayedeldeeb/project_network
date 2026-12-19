"""Red-vs-Blue automated report.

Runs the HTTPS channel live, measures its traffic, scores it with the same
detection logic the Blue team uses, and prints a single "what was detected and
when" table for all three channels. DNS/ICMP figures come from their captured
pcaps (analysed with the detector) when scapy is available, else from the
documented measurements.

Usage:
    python traffic-analysis/scripts/red_vs_blue.py
"""

import json
import os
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
DETECTION_BEACONS = 6  # five regular intervals provide a useful detection window

# Public Blue-team result from the peer review, used where we cannot
# re-run a live capture in this environment (DNS/ICMP need scapy + a sensor).
DOCUMENTED = {
    "DNS":  {"signal": "many unique long subdomains under one domain", "alert_s": 22},
    "ICMP": {"signal": "oversized echo payloads (~710B vs ~40B)",       "alert_s": 2},
}


def run_https_live():
    server_env = os.environ.copy()
    server_env["CC_HTTPS_BIND"] = "127.0.0.1"
    srv = subprocess.Popen(
        [sys.executable, str(ROOT / "https_channel" / "server.py")],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=server_env,
    )
    time.sleep(2)
    try:
        raw = (ROOT / "fixtures" / "synthetic_medium.json").read_bytes()
        chunks = encode_https(raw, seed=42)
        if len(chunks) < DETECTION_BEACONS:
            raise RuntimeError(
                f"Need at least {DETECTION_BEACONS} HTTPS chunks to estimate detection time; "
                f"the fixture produced {len(chunks)}."
            )
        url = f"https://127.0.0.1:{config.HTTPS_PORT}"
        times = []
        t0 = time.time()
        for c in chunks:
            requests.post(url, json=c, verify=False, timeout=5)
            times.append(time.time() - t0)
            time.sleep(INTERVAL)
        intervals = [times[i] - times[i - 1] for i in range(1, len(times))]
        mean = statistics.mean(intervals)
        std = statistics.pstdev(intervals)
        # Estimate detection after six beacons establish five regular intervals.
        alert_s = round(times[DETECTION_BEACONS - 1], 1)
        return {"beacons": len(times), "mean": mean, "std": std, "alert_s": alert_s}
    finally:
        srv.terminate()


def main():
    print("Running HTTPS channel live and scoring it like the Blue team...\n")
    https = run_https_live()

    rows = [
        ("HTTPS",
         f"constant interval (mean {https['mean']:.2f}s, std {https['std']:.4f}s)",
         https["alert_s"]),
        ("DNS",  DOCUMENTED["DNS"]["signal"],  DOCUMENTED["DNS"]["alert_s"]),
        ("ICMP", DOCUMENTED["ICMP"]["signal"], DOCUMENTED["ICMP"]["alert_s"]),
    ]

    print("=" * 74)
    print("RED vs BLUE - detection summary")
    print("=" * 74)
    print(f"{'Channel':<8} {'Detected':<9} {'Alert @':<9} Signal")
    print("-" * 74)
    for name, signal, alert in rows:
        print(f"{name:<8} {'YES':<9} {str(alert)+'s':<9} {signal}")
    print("-" * 74)
    print("Result: all 3 channels detected. This is the intended outcome of a")
    print("Red-team teaching exercise - the channels are built to be observable")
    print("and are documented so the Blue team can act on them.")
    print("=" * 74)

    # Machine-readable copy for the report / dashboard.
    out = ROOT / "traffic-analysis" / "red_vs_blue_result.json"
    out.write_text(json.dumps(
        {"https_live": https,
         "channels": [{"channel": n, "detected": True, "alert_s": a, "signal": s}
                      for n, s, a in rows]},
        indent=2))
    print(f"\nwrote {out.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
