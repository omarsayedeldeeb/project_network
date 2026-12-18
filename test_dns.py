from pathlib import Path
from encoder import encode_dns, decode_dns

raw = Path("fixtures/synthetic_small.json").read_bytes()

names = encode_dns(raw)
print(f"raw bytes    : {len(raw)}")
print(f"query names  : {len(names)}")
print(f"first name   : {names[0]}")
print(f"last name    : {names[-1]}")

# Round-trip check
recovered = decode_dns(names)
assert recovered == raw, "DECODED OUTPUT DOES NOT MATCH ORIGINAL"
print("round-trip OK: decoded == original")

# Sanity: every label ≤ 63
for n in names:
    for label in n.split("."):
        assert len(label) <= 63, f"label too long: {label}"
print("all labels ≤ 63 OK")