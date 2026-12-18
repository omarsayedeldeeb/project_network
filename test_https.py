import json
from pathlib import Path
from encoder import encode_https, decode_https

for fname in ["synthetic_small.json", "synthetic_small.csv", "synthetic_small.txt"]:
    raw = Path(f"fixtures/{fname}").read_bytes()
    chunks = encode_https(raw)

    # 1. Round-trip bytes
    assert decode_https(chunks) == raw, f"byte round-trip FAILED for {fname}"

    # 2. Simulate HTTPS body serialization
    for c in chunks:
        body = json.dumps(c).encode("utf-8")
        parsed = json.loads(body)
        assert parsed == c, f"JSON round-trip FAILED for {fname}"

    # 3. Report
    total_body_bytes = sum(len(json.dumps(c)) for c in chunks)
    print(
        f"{fname:24}  raw={len(raw):5}B  chunks={len(chunks):2}"
        f"  total_body={total_body_bytes:5}B  overhead={100*(total_body_bytes/len(raw)-1):.0f}%"
    )

# Out-of-order check
raw = Path("fixtures/synthetic_small.json").read_bytes()
chunks = encode_https(raw)
assert decode_https(list(reversed(chunks))) == raw, "reversed-order FAILED"
print("reversed-order round-trip OK")

# Show one chunk so you can see its shape
print()
print("sample chunk:")
print(json.dumps(encode_https(b"HELLO")[0]))