import json
from pathlib import Path
from encoder import encode_icmp, decode_icmp

for fname in ["synthetic_small.json", "synthetic_small.csv", "synthetic_small.txt"]:
    raw = Path(f"fixtures/{fname}").read_bytes()
    chunks = encode_icmp(raw)

    # Round-trip
    recovered = decode_icmp(chunks)
    assert recovered == raw, f"round-trip FAILED for {fname}"

    # Inspect the first header
    first_header = json.loads(chunks[0].split(b"|", 1)[0])
    print(f"{fname:24}  raw={len(raw):5}B  chunks={len(chunks):3}  header={first_header}")

# Shuffle to prove order-independence
raw = Path("fixtures/synthetic_small.json").read_bytes()
chunks = encode_icmp(raw)
recovered = decode_icmp(list(reversed(chunks)))
assert recovered == raw, "reversed-order decode FAILED"
print("reversed-order round-trip OK")