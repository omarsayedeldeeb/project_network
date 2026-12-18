import base64
import binascii
import json
from pathlib import Path

# ── DNS parameters ──
DNS_CHUNK = 30               # raw bytes per chunk -> 48 base32 chars
DNS_DOMAIN = "exfil.test"    # static suffix (never resolved)


def _crc(chunk: bytes) -> str:
    """CRC-32 of a chunk, as 8 lowercase hex chars (integrity check)."""
    return f"{binascii.crc32(chunk) & 0xFFFFFFFF:08x}"


class IntegrityError(ValueError):
    """Raised when a chunk's stored checksum does not match its data."""


def encode_dns(data: bytes, sid: str = "t01") -> list[str]:
    """Split bytes into chunks, return one FQDN per chunk."""
    # 1. Slice into 30-byte pieces
    chunks = [data[i:i + DNS_CHUNK] for i in range(0, len(data), DNS_CHUNK)]
    if not chunks:
        chunks = [b""]       # handle empty input -> one empty chunk

    # 2. Build one FQDN per chunk. Layout: {seq}.{sid}.v1.{crc8}.{b32}.{domain}
    #    The crc8 label lets the receiver detect a corrupted chunk
    #    (reviewer recommendation #3: integrity check).
    names = []
    for seq, chunk in enumerate(chunks, start=1):
        b32 = base64.b32encode(chunk).decode("ascii").rstrip("=")
        names.append(f"{seq}.{sid}.v1.{_crc(chunk)}.{b32}.{DNS_DOMAIN}")
    return names


def decode_dns(names: list[str], verify: bool = True) -> bytes:
    """Reverse of encode_dns. Order-independent: sorts by seq label.

    If a chunk carries a crc label and ``verify`` is True, a mismatch raises
    :class:`IntegrityError` instead of returning corrupted bytes.
    """
    # 1. Sort so chunks are concatenated in original order
    ordered = sorted(names, key=lambda n: int(n.split(".")[0]))

    # 2. Extract crc (index 3) and base32 (index 4), verify, concatenate
    parts = []
    for name in ordered:
        labels = name.split(".")
        crc_label, b32 = labels[3], labels[4]
        padding = "=" * (-len(b32) % 8)      # re-add stripped padding
        raw = base64.b32decode(b32 + padding)
        if verify and _crc(raw) != crc_label:
            raise IntegrityError(
                f"DNS chunk seq={labels[0]} checksum mismatch "
                f"(expected {crc_label}, got {_crc(raw)})"
            )
        parts.append(raw)
    return b"".join(parts)

# ── ICMP parameters ──
ICMP_CHUNK = 500


def encode_icmp(data: bytes, sid: str = "t01") -> list[bytes]:
    """Split bytes into chunks, prepend a small header, Base64url the data."""
    chunks = [data[i:i + ICMP_CHUNK] for i in range(0, len(data), ICMP_CHUNK)]
    if not chunks:
        chunks = [b""]

    total = len(chunks)
    out = []
    for seq, chunk in enumerate(chunks, start=1):
        # crc in the header lets the receiver detect a corrupted chunk
        # (reviewer recommendation #3: integrity check).
        header = {"v": 2, "sid": sid, "seq": seq, "tot": total, "crc": _crc(chunk)}
        header_bytes = json.dumps(header).encode("utf-8")
        b64u = base64.urlsafe_b64encode(chunk).decode("ascii").rstrip("=")
        out.append(header_bytes + b"|" + b64u.encode("ascii"))
    return out


def decode_icmp(chunks: list[bytes], verify: bool = True) -> bytes:
    """Reverse of encode_icmp. Order-independent: sorts by header seq.

    Verifies each chunk's crc when present; a mismatch raises
    :class:`IntegrityError`.
    """
    def header_of(chunk: bytes) -> dict:
        return json.loads(chunk.split(b"|", 1)[0])

    ordered = sorted(chunks, key=lambda c: header_of(c)["seq"])

    parts = []
    for chunk in ordered:
        header = header_of(chunk)
        _, _, b64u_bytes = chunk.partition(b"|")
        b64u = b64u_bytes.decode("ascii")
        padding = "=" * (-len(b64u) % 4)
        raw = base64.urlsafe_b64decode(b64u + padding)
        if verify and "crc" in header and _crc(raw) != header["crc"]:
            raise IntegrityError(
                f"ICMP chunk seq={header['seq']} checksum mismatch "
                f"(expected {header['crc']}, got {_crc(raw)})"
            )
        parts.append(raw)
    return b"".join(parts)

# ── HTTPS parameters ──
HTTPS_CHUNK = 1024


def encode_https(data: bytes, sid: str = "t01", add_crc: bool = True) -> list[dict]:
    """Split bytes into chunks, return one JSON body per chunk.

    When ``add_crc`` is True (default) each chunk carries a CRC-32 of its raw
    bytes in a ``crc`` field, so the receiver can detect a corrupted or
    truncated chunk instead of silently decoding wrong bytes
    (reviewer recommendation #3: integrity check).
    """
    chunks = [data[i:i + HTTPS_CHUNK] for i in range(0, len(data), HTTPS_CHUNK)]
    if not chunks:
        chunks = [b""]

    total = len(chunks)
    bodies = []
    for seq, c in enumerate(chunks, start=1):
        body = {
            "v": 2 if add_crc else 1,
            "sid": sid,
            "seq": seq,
            "tot": total,
            "data": base64.urlsafe_b64encode(c).decode("ascii").rstrip("="),
        }
        if add_crc:
            body["crc"] = _crc(c)
        bodies.append(body)
    return bodies


def decode_https(chunks: list[dict], verify: bool = True) -> bytes:
    """Reverse of encode_https. Sorts by seq, decodes each data field.

    If ``verify`` is True and a chunk carries a ``crc`` field, the checksum is
    re-computed and an :class:`IntegrityError` is raised on mismatch, so a lost
    or tampered chunk is caught instead of corrupting the output silently.
    """
    parts = []
    for item in sorted(chunks, key=lambda d: d["seq"]):
        b64u = item["data"]
        padding = "=" * (-len(b64u) % 4)
        raw = base64.urlsafe_b64decode(b64u + padding)
        if verify and "crc" in item:
            expected = item["crc"]
            actual = _crc(raw)
            if actual != expected:
                raise IntegrityError(
                    f"chunk seq={item['seq']} checksum mismatch "
                    f"(expected {expected}, got {actual})"
                )
        parts.append(raw)
    return b"".join(parts)


def missing_seqs(chunks: list[dict]) -> list[int]:
    """Return the sequence numbers that are absent from a received set.

    Lets a receiver ask the sender to retransmit only the lost chunks
    (reviewer recommendation #3: retransmission) instead of failing the
    whole transfer.
    """
    if not chunks:
        return []
    total = chunks[0]["tot"]
    present = {c["seq"] for c in chunks}
    return [s for s in range(1, total + 1) if s not in present]
