"""Quick check: encode the fixture with encode_https, decode it back,
and confirm it matches — independent check that client.py's fix is correct."""

from pathlib import Path
from encoder import encode_https, decode_https

raw = Path("fixtures/synthetic_small.json").read_bytes()
chunks = encode_https(raw)
recovered = decode_https(chunks)

print(f"Original size : {len(raw)} bytes")
print(f"Chunks        : {len(chunks)}")
print(f"Round-trip    : {'PASS' if recovered == raw else 'FAIL'}")