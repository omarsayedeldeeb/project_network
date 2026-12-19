from pathlib import Path
from encoder import encode_dns, decode_dns, DNS_DOMAINS

for fname in [
    "synthetic_small.json",
    "synthetic_small.csv",
    "synthetic_small.txt",
    "synthetic_medium.json",
    "synthetic_large.json",
]:
    raw = Path(f"fixtures/{fname}").read_bytes()
    names = encode_dns(raw, seed=42)

    recovered = decode_dns(names)
    assert recovered == raw, f"round-trip FAILED for {fname}"

    # domain suffix must be one of the allowed domains
    domains = {n.split(".")[-2] + "." + n.split(".")[-1] for n in names}
    assert len(domains) >= 1                          # CHANGED: was == 1
    assert domains.issubset(set(DNS_DOMAINS))
    print(f"  domains seen: {sorted(domains)}")

    # label count must vary (some names split into 2 payload labels)
    label_counts = {len(n.split(".")) for n in names}
    assert len(label_counts) > 1, "label count did not vary"

    for n in names:
        for label in n.split("."):
            assert len(label) <= 63, f"label too long: {label}"

    print(f"{fname:24}  raw={len(raw):5}B  queries={len(names):3}  "
      f"domains={sorted(domains)}  label-counts={sorted(label_counts)}")

print("DNS round-trip OK with rotating domain + variable label count")