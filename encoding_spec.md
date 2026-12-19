# Payload Encoding Specification

## Revision 2 (post-Blue-Team review)

Applied in response to the 72/100 evaluation.

### 1. Stealth
- **Variable chunk sizes per channel** (`CHUNK_RANGES`):
  DNS 20–30 B, ICMP 300–600 B, HTTPS 800–1200 B, chosen per chunk.
- **Random 4-hex-char session id** per run (`secrets.token_hex(2)`).
- **DNS domain rotation per chunk** across five `.test` domains
  (`exfil.test`, `cdn-sync.test`, `update-check.test`,
  `metrics-collect.test`, `telemetry.test`).
- **DNS filler label** with random 3–10 char alphanumeric content,
  and payload split into 1–2 labels with ~50% probability, so
  label count varies between 7 and 8.
- **Per-chunk 4-byte random nonce** prepended before Base64url on
  ICMP and HTTPS, so no fixed ciphertext prefix is visible on the wire.
- **Sender-side jitter** (implemented in Parts 1–3) uses the
  `jitter_delay(base, spread, rng)` helper exposed by `encoder.py`.

### 2. Realism and integrity
- **zlib compression (level 9)** applied to the whole payload before
  chunking (ICMP and HTTPS). Measured reduction on the small fixtures:
  JSON 71%, CSV 53%, TXT 68%. Fewer chunks → fewer packets.
- **Fernet (AES-128-CBC + HMAC) encryption** of the ICMP blob and the
  HTTPS data field when a key is supplied. The visible `{"v":1}|`
  header is gone from the ICMP wire.
- **Per-chunk HMAC-SHA256 (8-byte prefix)** keyed with the shared
  Fernet key. Falls back to unkeyed SHA-256 prefix only when no key
  is supplied (backward compatibility).
- **Checksum and retransmission:** the decoder returns
  `(data, missing_seqs)`. Corrupt or missing chunks are excluded
  from the output and listed by sequence number, so the sender can
  resend only those chunks.

### 3. Known limitations (still)
- Fernet token header remains inside the encrypted payload; the
  outer Base64url is now randomised by the 4-byte nonce, so no
  fixed wire signature is visible, but traffic volume and packet
  count are still the primary detection signals.
- Compression enables CRIME/BREACH-style length correlation if an
  active attacker can inject chosen plaintext; out of scope here.
- DNS remains Base32 and unencrypted (label constraints and
  entropy-driven detection make encryption counter-productive).

---

# Payload Encoding Specification — Details

Version 2 (header field `"v": 2`).

## Purpose

Take arbitrary bytes from Part 4 (synthetic data file) and convert them
into a form each of the three exfiltration channels (DNS, ICMP, HTTPS) can
carry, without loss. Encoding is reversible representation, with optional
compression and authenticated encryption for ICMP and HTTPS.

## Common header

Every chunk carries session identity and ordering:

| Field | Meaning |
|---|---|
| `v`   | Encoder version (currently `2`) |
| `sid` | Session id (random 4 hex chars by default) |
| `seq` | 1-based sequence number of this chunk |
| `tot` | Total number of chunks in the session |

DNS encodes `seq`/`filler`/`sid`/`v` into labels; ICMP and HTTPS carry
`v`/`sid`/`seq`/`tot` as JSON.

## Channel 1 — DNS

| Parameter | Value | Reason |
|---|---|---|
| Encoding  | Base32 (no padding) | DNS labels allow only `A-Z 0-9 -`; Base32 alphabet is `A-Z 2-7` → valid |
| Chunk size | 20–30 raw bytes (random per chunk) | 30 → 48 Base32 chars, safely under the 63-char label limit |
| Layout | `{seq}.{filler}.{sid}.v{v}.{base32}.{domain}` | Sequence in a label, random filler label, data in 1–2 labels, rotating domain |
| Domain | Rotates per chunk from 5 `.test` domains | Breaks the single-domain signature |
| Label safety | Every label ≤ 48 chars | Well under the 63-char DNS limit |

Decoding sorts by the numeric `seq` label, joins payload labels between
`v{v}` and the domain suffix, and is therefore insensitive to filler
length and to whether the payload was split into 1 or 2 labels.

## Channel 2 — ICMP

| Parameter | Value | Reason |
|---|---|---|
| Encoding  | Base64url (no padding) | More compact than Base32 (3 bytes → 4 chars) |
| Chunk size | 300–600 raw bytes (random per chunk) | Safe default; keeps captures small, well under MTU |
| Layout | `{4-byte nonce}{optional Fernet blob}` where blob = `{json_header}\|{hmac8}\|{chunk}` | Nonce randomises the outer Base64url; HMAC gives keyed integrity |
| Separator | `\|` (0x7C) | Not in Base64url alphabet, so safe split point |
| Compression | zlib level 9 before chunking | JSON 71%, CSV 53%, TXT 68% reduction |
| Integrity | HMAC-SHA256 (8-byte prefix) keyed with the Fernet key; falls back to SHA-256 prefix when no key | Keyed integrity prevents forgery; unkeyed fallback preserves backward compatibility |

Decoding strips the 4-byte nonce, decrypts if a key is supplied, parses
the header, verifies the HMAC, sorts by `seq`, concatenates, and
decompresses only when no chunks are missing. Returns `(data, missing)`.

## Channel 3 — HTTPS

| Parameter | Value | Reason |
|---|---|---|
| Encoding  | Base64url (no padding) | JSON strings are UTF-8; binary must be Base64url-encoded first |
| Chunk size | 800–1200 raw bytes (random per chunk) | One request per chunk; large enough to be realistic, small enough for a single TCP capture |
| Layout | `{"v":2,"sid":"...","seq":1,"tot":N,"ck":"...","n":"...","data":"<base64url>"}` | `ck` = HMAC hex, `n` = 4-byte nonce hex, `data` = Base64url(nonce ‖ optional Fernet of chunk) |
| Compression | zlib level 9 before chunking | Same reduction as ICMP |
| Integrity | HMAC-SHA256 (8-byte prefix) in `ck` | Keyed integrity; falls back to SHA-256 hex when no key |

Decoding strips the 4-byte nonce from `data`, decrypts if a key is
supplied, verifies `ck`, sorts by `seq`, concatenates, and decompresses
only when no chunks are missing. Returns `(data, missing)`.

## Guarantees

For any input `bytes b` and any Fernet `key`:

decode_dns(encode_dns(b)) == b
decode_icmp(encode_icmp(b, key=k), key=k) == (b, [])
decode_https(encode_https(b, key=k), key=k) == (b, [])


When a chunk is dropped or corrupted, decoders return
`(partial_bytes, [seq, ...])` listing only the affected sequence numbers,
so the sender can resend just those chunks. `decode_dns` raises
`IntegrityError` on a checksum mismatch (DNS has no separate missing-seq
path; the sender retries the whole query set for the affected seq).

Verified by `test_dns.py`, `test_icmp.py`, `test_https.py` against all
fixture formats, including a dropped-chunk test and a corrupted-chunk test
for ICMP and HTTPS.

## What this spec does NOT do

- Encryption is optional (`key=None` disables it) and uses a single
  shared Fernet key per session. No key exchange protocol is implemented —
  the key is assumed to be shared out-of-band.
- Compression enables length-correlation attacks (CRIME/BREACH) if an
  active attacker can inject chosen plaintext; out of scope here.
- DNS remains Base32 and unencrypted; label constraints and
  entropy-driven detection make encryption counter-productive.
- No full TCP-style retransmission protocol — the decoder reports
  missing sequences and the sender is expected to resend them.