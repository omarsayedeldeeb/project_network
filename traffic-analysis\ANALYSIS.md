# Channel comparison and detection analysis

Academic analysis of the three channels on the same 6.5 KB synthetic file.
This is the "understand it" half of the project — measurement and reasoning,
not evasion tooling.

![comparison](channel_comparison.png)

## 1. Measured comparison

| Channel | Units sent | Encoding overhead | Time to detection | Primary signal |
|---|---|---|---|---|
| DNS   | 217 queries | ~162 % | ~22 s | many unique long subdomains under one domain |
| ICMP  | 13 packets  | ~46 %  | ~2 s  | echo payloads far larger than a normal ping |
| HTTPS | 7 requests  | ~41 %  | ~8-10 s | near-constant interval + uniform request size |

Read it as a trade-off triangle: **throughput vs. noise vs. detectability**.
- **DNS** is the least efficient (Base32 + label limits) and the noisiest (217
  queries), but each query looks individually small.
- **ICMP** is efficient and quiet (13 packets) but the oversized payload is a
  dead giveaway, so it is caught almost immediately.
- **HTTPS** (our channel) is the most efficient and the quietest in request
  count; its weakness is purely behavioural — timing regularity — not content.

## 2. What makes a channel easier or harder to detect (theory)

These are the factors a detector keys on. We document them to show
understanding; we did **not** implement evasion.

1. **Timing regularity.** A fixed interval has near-zero jitter, which no human
   or real app produces. This is the single strongest flow-level signal and is
   why our HTTPS beacon is caught in seconds — even though the payload is
   TLS-encrypted, because detection works on *metadata* (when/how much), not
   content.
2. **Size uniformity.** Fixed-size chunks produce identical request sizes.
   Varied, content-dependent sizes are normal; constant sizes are not.
3. **Volume and rate.** A burst of many requests to one destination in a short
   window stands out from background traffic.
4. **Protocol plausibility.** Oversized ICMP payloads or very long DNS labels
   violate what the protocol normally carries, so a simple length rule flags
   them regardless of timing.
5. **Correlation handles.** A single static session id and a single domain let
   a monitor group all the traffic into one session trivially.

## 3. Why encryption does not hide the channel

TLS hides *what* is sent, not *when* or *how much*. Our Zeek beacon rule scores
inter-arrival regularity at the connection level and fires without ever reading
the payload. The lesson: confidentiality (encryption) and covertness
(blending in) are different problems — our channels solve the first and
deliberately fail the second so the Blue team has something to detect.

## 4. Future work (not implemented)

A production-grade covert channel would attack the factors in section 2
(introduce timing jitter, vary chunk sizes, rotate identifiers). We list these
for completeness only; building anti-detection tooling is out of scope for this
educational, detection-focused project.

## Reproduce

```bash
python traffic-analysis/scripts/red_vs_blue.py          # detection summary table
python traffic-analysis/scripts/make_detection_chart.py # HTTPS signal chart
# channel_comparison.png is generated from encoder measurements
```
