import json
from pathlib import Path
from encoder import encode_https, decode_https, generate_key, compress

KEY = generate_key()

for fname in [
    "synthetic_small.json",
    "synthetic_small.csv",
    "synthetic_small.txt",
    "synthetic_medium.json",
    "synthetic_large.json",
]:
    raw = Path(f"fixtures/{fname}").read_bytes()
    chunks = encode_https(raw, seed=42, key=KEY)
    data, missing = decode_https(chunks, key=KEY)
    assert data == raw, f"round-trip FAILED for {fname}"
    compressed_len = len(compress(raw))
    assert compressed_len < len(raw), "compression did not shrink the data"
    print(f"  compression: {len(raw)}B → {compressed_len}B ({100*(1-compressed_len/len(raw)):.0f}% smaller)")
    assert missing == []

    for c in chunks:
        assert json.loads(json.dumps(c)) == c

    print(f"{fname:24}  raw={len(raw):5}B  chunks={len(chunks):3}  missing=0  OK")

raw = Path("fixtures/synthetic_small.json").read_bytes()
chunks = encode_https(raw, seed=42, key=KEY)
data, missing = decode_https(chunks[:-1], key=KEY)
assert len(missing) == 1
print(f"HTTPS dropped last chunk → missing={missing}")

# tamper data field → checksum must reject
bad = dict(chunks[0])
bad["data"] = bad["data"][:-1] + ("A" if bad["data"][-1] != "A" else "B")
data, missing = decode_https([bad] + chunks[1:], key=KEY)
assert 1 in missing, f"tampered chunk not caught: missing={missing}"
print(f"HTTPS tampered chunk 1 → missing={missing}")