"""pytest suite for the shared encoder (reviewer rec #4).

Replaces the old print-only scripts with real assertions. Run with:
    pytest -q
Tests that need an optional dependency (scapy) are skipped automatically
when it is not installed, so the core suite always runs.
"""

from pathlib import Path

import pytest

from encoder import (
    encode_dns, decode_dns,
    encode_icmp, decode_icmp,
    encode_https, decode_https,
    missing_seqs, IntegrityError,
)

ROOT = Path(__file__).resolve().parent.parent
FIXTURE_DIR = ROOT / "fixtures"
FIXTURES = ["synthetic_small.json", "synthetic_small.csv", "synthetic_small.txt"]


def _load(name):
    return (FIXTURE_DIR / name).read_bytes()


@pytest.mark.parametrize("name", FIXTURES)
def test_dns_round_trip(name):
    raw = _load(name)
    assert decode_dns(encode_dns(raw)) == raw


@pytest.mark.parametrize("name", FIXTURES)
def test_icmp_round_trip(name):
    raw = _load(name)
    assert decode_icmp(encode_icmp(raw)) == raw


@pytest.mark.parametrize("name", FIXTURES)
def test_https_round_trip(name):
    raw = _load(name)
    assert decode_https(encode_https(raw)) == raw


def test_https_order_independent():
    raw = _load("synthetic_small.json")
    chunks = encode_https(raw)
    assert decode_https(list(reversed(chunks))) == raw


def test_https_crc_present_and_valid():
    chunks = encode_https(b"SYNTHETIC-TEST-DATA-ONLY payload")
    assert all("crc" in c for c in chunks)
    assert decode_https(chunks) == b"SYNTHETIC-TEST-DATA-ONLY payload"


def test_https_integrity_catches_corruption():
    chunks = encode_https(b"hello world, this is a test chunk")
    chunks[0]["data"] = encode_https(b"TAMPERED")[0]["data"]  # swap in wrong bytes
    with pytest.raises(IntegrityError):
        decode_https(chunks)


def test_missing_seqs_detects_loss():
    chunks = encode_https(b"x" * 5000)       # several chunks
    assert len(chunks) > 1
    dropped = chunks[:-1]                     # lose the last chunk
    assert missing_seqs(dropped) == [chunks[-1]["seq"]]


def test_empty_input_round_trips():
    assert decode_https(encode_https(b"")) == b""


def test_large_dataset_round_trip():
    large = FIXTURE_DIR / "synthetic_large.json"
    if not large.exists():
        pytest.skip("large fixture not generated")
    raw = large.read_bytes()
    assert decode_https(encode_https(raw)) == raw
