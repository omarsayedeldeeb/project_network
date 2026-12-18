import json
import time
import requests
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))  # repo root, regardless of where this is run from

from encoder import encode_https

SERVER_URL = "http://127.0.0.1:8443"

def main():
    raw = Path("fixtures/synthetic_small.json").read_bytes()
    assert b"SYNTHETIC-TEST-DATA-ONLY" in raw, "Refusing non-synthetic input"

    chunks = encode_https(raw)
    print(f"[*] هنبعت {len(chunks)} chunk")

    for i, chunk in enumerate(chunks):
        response = requests.post(SERVER_URL, json=chunk)
        print(f"[+] اتبعتت chunk {i+1}/{len(chunks)} - الرد: {response.json()}")
        time.sleep(2)

    print("[*] خلصنا نبعت كل الـ chunks")

if __name__ == "__main__":
    main()
