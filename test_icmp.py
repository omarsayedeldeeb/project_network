import json
from pathlib import Path
from encoder import encode_icmp, decode_icmp, generate_key, compress

KEY = generate_key()

for fname in [
    "synthetic_small.json",
    "synthetic_small.csv",
    "synthetic_small.txt",
    "synthetic_medium.json",
    "synthetic_large.json",
]:
    raw = Path(f"fixtures/{fname}").read_bytes()

    chunks = encode_icmp(raw, seed=42, key=KEY)
    data, missing = decode_icmp(chunks, key=KEY)
    assert data == raw, f"round-trip FAILED for {fname}"
    compressed_len = len(compress(raw))
    assert compressed_len < len(raw), "compression did not shrink the data"
    print(f"  compression: {len(raw)}B → {compressed_len}B ({100*(1-compressed_len/len(raw)):.0f}% smaller)")
    assert missing == [], f"unexpected missing {missing}"

    for c in chunks:
        assert b'{"v"' not in c

    print(f"{fname:24}  raw={len(raw):5}B  chunks={len(chunks):3}  missing=0  OK")

# Drop one chunk → it must appear in missing
raw = Path("fixtures/synthetic_small.json").read_bytes()
chunks = encode_icmp(raw, seed=42, key=KEY)
data, missing = decode_icmp(chunks[:-1], key=KEY)
assert len(missing) == 1, f"expected 1 missing, got {missing}"
print(f"ICMP dropped last chunk → missing={missing} (retransmit this seq)")

# Corrupt one chunk → checksum catches it
corrupt = bytearray(chunks[0])
corrupt[-5] = (corrupt[-5] + 1) % 256
data, missing = decode_icmp([bytes(corrupt)] + chunks[1:], key=KEY)
assert missing == [1], f"expected missing [1], got {missing}"
print(f"ICMP corrupted chunk 1 → missing={missing} (checksum caught it)")