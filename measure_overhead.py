import json
from pathlib import Path
from encoder import encode_dns, encode_icmp, encode_https

FIXTURES = [
    "synthetic_small.json",
    "synthetic_small.csv",
    "synthetic_small.txt",
]

# Collect all numbers first
rows = []
for fname in FIXTURES:
    raw = Path(f"fixtures/{fname}").read_bytes()

    dns   = encode_dns(raw)
    icmp  = encode_icmp(raw)
    https = encode_https(raw)

    # Size on the wire (per channel, before protocol headers)
    dns_chars   = sum(len(n) for n in dns)           # each FQDN is a str → chars
    icmp_bytes  = sum(len(c) for c in icmp)          # each chunk is bytes
    https_bytes = sum(len(json.dumps(c)) for c in https)  # JSON body length in chars ≈ bytes (ASCII)

    rows.append({
        "fname":       fname,
        "raw":         len(raw),
        "dns_n":       len(dns),
        "dns_bytes":   dns_chars,
        "icmp_n":      len(icmp),
        "icmp_bytes":  icmp_bytes,
        "https_n":     len(https),
        "https_bytes": https_bytes,
    })

# ── Table 1: chunk counts ──
print("## Chunk counts\n")
print("| File | Raw bytes | DNS queries | ICMP packets | HTTPS requests |")
print("|---|---|---|---|---|")
for r in rows:
    print(f"| {r['fname']} | {r['raw']} | {r['dns_n']} | {r['icmp_n']} | {r['https_n']} |")

# ── Table 2: encoded sizes ──
print("\n## Encoded size\n")
print("| File | DNS (chars) | ICMP (bytes) | HTTPS (bytes) |")
print("|---|---|---|---|")
for r in rows:
    print(f"| {r['fname']} | {r['dns_bytes']} | {r['icmp_bytes']} | {r['https_bytes']} |")

# ── Table 3: overhead % ──
print("\n## Overhead vs raw\n")
print("| File | DNS | ICMP | HTTPS |")
print("|---|---|---|---|")
for r in rows:
    dns_pct   = 100 * (r["dns_bytes"]   / r["raw"] - 1)
    icmp_pct  = 100 * (r["icmp_bytes"]  / r["raw"] - 1)
    https_pct = 100 * (r["https_bytes"] / r["raw"] - 1)
    print(f"| {r['fname']} | {dns_pct:.0f}% | {icmp_pct:.0f}% | {https_pct:.0f}% |")