"""pytest suite for the shared encoder (revision 2).

Updated for the revision 2 API:
  - decode_icmp / decode_https return (bytes, missing_seq_list)
  - integrity is HMAC-SHA256 keyed with the Fernet key
  - zlib compression before chunking (ICMP/HTTPS)
  - per-chunk 4-byte nonce + random chunk sizes + rotating DNS domains

Run with:
    python -m pytest tests/test_encoder.py -q
"""

from pathlib import Path

import pytest

from encoder import (
    encode_dns, decode_dns,
    encode_icmp, decode_icmp,
    encode_https, decode_https,
    generate_key,
    compress,
)

ROOT = Path(__file__).resolve().parent.parent
FIXTURE_DIR = ROOT / "fixtures"
SMALL_FIXTURES = ["synthetic_small.json", "synthetic_small.csv", "synthetic_small.txt"]

KEY = generate_key()


def _load(name):
    return (FIXTURE_DIR / name).read_bytes()


# ── DNS ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("name", SMALL_FIXTURES)
def test_dns_round_trip(name):
    raw = _load(name)
    names = encode_dns(raw, seed=42)
    assert decode_dns(names) == raw


def test_dns_order_independent():
    raw = _load("synthetic_small.json")
    names = encode_dns(raw, seed=42)
    assert decode_dns(list(reversed(names))) == raw


def test_dns_label_limit():
    raw = _load("synthetic_small.json")
    for n in encode_dns(raw, seed=42):
        for label in n.split("."):
            assert len(label) <= 63


# ── ICMP ────────────────────────────────────────────────────────────

@pytest.mark.parametrize("name", SMALL_FIXTURES)
def test_icmp_round_trip(name):
    raw = _load(name)
    chunks = encode_icmp(raw, seed=42, key=KEY)
    data, missing = decode_icmp(chunks, key=KEY)
    assert data == raw
    assert missing == []


def test_icmp_order_independent():
    raw = _load("synthetic_small.json")
    chunks = encode_icmp(raw, seed=42, key=KEY)
    data, missing = decode_icmp(list(reversed(chunks)), key=KEY)
    assert data == raw
    assert missing == []


def test_icmp_header_not_visible_on_wire():
    raw = _load("synthetic_small.json")
    for c in encode_icmp(raw, seed=42, key=KEY):
        assert b'{"v"' not in c


def test_icmp_missing_chunk_detected():
    raw = _load("synthetic_small.json")
    chunks = encode_icmp(raw, seed=42, key=KEY)
    assert len(chunks) > 1
    data, missing = decode_icmp(chunks[:-1], key=KEY)
    assert missing == [len(chunks)]
    assert len(data) < len(raw)          # partial data only


def test_icmp_corrupt_chunk_caught():
    raw = _load("synthetic_small.json")
    chunks = encode_icmp(raw, seed=42, key=KEY)
    bad = bytearray(chunks[0])
    bad[-5] = (bad[-5] + 1) % 256
    data, missing = decode_icmp([bytes(bad)] + chunks[1:], key=KEY)
    assert missing == [1]


# ── HTTPS ───────────────────────────────────────────────────────────

@pytest.mark.parametrize("name", SMALL_FIXTURES)
def test_https_round_trip(name):
    raw = _load(name)
    chunks = encode_https(raw, seed=42, key=KEY)
    data, missing = decode_https(chunks, key=KEY)
    assert data == raw
    assert missing == []


def test_https_order_independent():
    raw = _load("synthetic_small.json")
    chunks = encode_https(raw, seed=42, key=KEY)
    data, missing = decode_https(list(reversed(chunks)), key=KEY)
    assert data == raw
    assert missing == []


def test_https_crc_present_and_valid():
    """Revision 2 uses 'ck' (HMAC hex) instead of the old 'crc' field."""
    chunks = encode_https(b"SYNTHETIC-TEST-DATA-ONLY payload", key=KEY)
    assert all("ck" in c for c in chunks)
    assert all(len(c["ck"]) == 16 for c in chunks)   # 8-byte HMAC as hex


def test_https_tamper_caught():
    chunks = encode_https(b"hello world, this is a test chunk", key=KEY)
    bad = dict(chunks[0])
    bad["data"] = bad["data"][:-1] + ("A" if bad["data"][-1] != "A" else "B")
    data, missing = decode_https([bad] + chunks[1:], key=KEY)
    assert 1 in missing


def test_https_missing_chunk_detected():
    raw = _load("synthetic_small.json")
    chunks = encode_https(raw, seed=42, key=KEY)
    assert len(chunks) > 1
    data, missing = decode_https(chunks[:-1], key=KEY)
    assert missing == [len(chunks)]


def test_https_multi_chunk_input():
    # Random bytes won't compress to one chunk, so chunk count > 1 is guaranteed.
    import os
    raw = os.urandom(5000)
    chunks = encode_https(raw, key=KEY)
    assert len(chunks) > 1
    data, missing = decode_https(chunks, key=KEY)
    assert data == raw
    assert missing == []


# ── Empty and large ─────────────────────────────────────────────────

def test_empty_input_round_trips():
    for enc, dec in [(encode_dns, decode_dns)]:
        assert dec(enc(b"")) == b""
    d, m = decode_icmp(encode_icmp(b"", key=KEY), key=KEY)
    assert d == b"" and m == []
    d, m = decode_https(encode_https(b"", key=KEY), key=KEY)
    assert d == b"" and m == []


def test_large_dataset_round_trip():
    large = FIXTURE_DIR / "synthetic_large.json"
    if not large.exists():
        pytest.skip("large fixture not generated")
    raw = large.read_bytes()
    chunks = encode_https(raw, seed=42, key=KEY)
    data, missing = decode_https(chunks, key=KEY)
    assert data == raw
    assert missing == []


# ── Compression ─────────────────────────────────────────────────────

def test_compression_actually_shrinks():
    raw = _load("synthetic_small.json")
    assert len(compress(raw)) < len(raw)