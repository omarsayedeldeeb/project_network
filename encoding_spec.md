# Payload Encoding Specification

Version 1 (header field `"v": 1`).

## Purpose

Take arbitrary bytes from Part 4 (synthetic data file) and convert them
into a form each of the three exfiltration channels (DNS, ICMP, HTTPS) can
carry, without loss. Encoding is **reversible representation only** — no
encryption, no compression.

## Common header

Every chunk carries session identity and ordering:

| Field | Meaning |
|---|---|
| `v`   | Encoder version (currently `1`) |
| `sid` | Session id (default `"t01"`) |
| `seq` | 1-based sequence number of this chunk |
| `tot` | Total number of chunks in the session |

DNS encodes `seq`/`sid`/`v` into labels; ICMP and HTTPS carry them as JSON.

## Channel 1 — DNS

| Parameter | Value | Reason |
|---|---|---|
| Encoding  | Base32 (no padding) | DNS labels allow only `A-Z 0-9 -`; Base32 alphabet is `A-Z 2-7` → valid |
| Chunk size | 30 raw bytes | 30 → 48 Base32 chars, safely under the 63-char label limit |
| Layout | `{seq}.{sid}.v{v}.{base32}.exfil.test` | Sequence in a label, data in a label, static suffix |
| Label safety | Every label ≤ 48 chars | Well under the 63-char DNS limit |

Decoding sorts by the numeric `seq` label, so out-of-order arrival is fine.

## Channel 2 — ICMP

| Parameter | Value | Reason |
|---|---|---|
| Encoding  | Base64url (no padding) | More compact than Base32 (3 bytes → 4 chars) |
| Chunk size | 500 raw bytes | Safe default; keeps captures small, well under MTU |
| Layout | `{json_header}\|{base64url_data}` | One byte-string per chunk, header first |
| Separator | `\|` (0x7C) | Not in Base64url alphabet, so safe split point |

Decoding parses the header, sorts by `seq`, concatenates in order.

## Channel 3 — HTTPS

| Parameter | Value | Reason |
|---|---|---|
| Encoding  | Base64url (no padding) | JSON strings are UTF-8; binary must be Base64url-encoded first |
| Chunk size | 1024 raw bytes | One request per chunk; large enough to be realistic, small enough for a single TCP capture |
| Layout | `{"v":1,"sid":"t01","seq":1,"tot":N,"data":"<base64url>"}` | One JSON object per HTTP request body |

Decoding sorts by `seq` field, decodes each `data`, concatenates.

## Guarantees

For any input `bytes b`:

decode_dns(encode_dns(b)) == b
decode_icmp(encode_icmp(b)) == b
decode_https(encode_https(b)) == b

Verified by `test_dns.py`, `test_icmp.py`, `test_https.py` against all
three fixture formats.

## What this spec does NOT do

- No encryption — do not use for real exfiltration.
- No compression — file sizes are preserved plus encoding overhead.
- No integrity check (no checksum, no MAC) — a tampered chunk decodes to
  corrupted bytes silently. Out of scope for the assignment; noted for
  the Blue Team report.