# Detection Findings — Blue-team view of our own channels

This is the defensive half of the project. We built three covert channels;
here we show, with numbers from our own captures, exactly how a flow-level
monitor detects each one. Owning the detection story is stronger than hiding
the channel: anyone can hide traffic, but understanding *why* it is caught is
what the exercise is about.

## How to reproduce

```bash
pip install -r requirements.txt
# analyse any channel capture
python traffic-analysis/scripts/detector.py https_channel/https_channel.pcapng --port 8443
python traffic-analysis/scripts/detector.py dns_channel.pcap
python traffic-analysis/scripts/detector.py icmp_channel/icmp_channel.pcap
# regenerate the HTTPS signal chart from a live run
python traffic-analysis/scripts/make_detection_chart.py
```

## HTTPS channel — measured signals

![detection signals](detection_signals.png)

From a live TLS run of our own client/server (7 chunks):

| Signal | Measured | Why it flags |
|---|---|---|
| Inter-beacon interval | mean 2.009 s, **std 0.0009 s** | A human or a real app jitters; a std this low means an automated beacon. |
| POST body size | 1439 B for every full chunk | Uniform request sizes reveal fixed-size chunked data, not varied user activity. |
| Requests to one endpoint | 7 POSTs to a single path | Repeated POSTs with a rising `seq` correlate into one exfil session. |

**Verdict:** DETECTED. A Zeek/Suricata periodicity rule flags the near-constant
interval within the first few beacons (~10 s), matching the public Blue-team
result in the peer review.

## Detection signatures per channel (summary)

| Channel | Primary signal | Example rule idea |
|---|---|---|
| DNS | many long, high-entropy subdomains under one domain | alert on >N unique long labels/min per domain |
| HTTPS | constant interval + uniform POST size | periodicity + size-uniformity score over a window |
| ICMP | echo payloads far larger than normal pings | `icmp.type==8 && data.len > 64` |

## Why we did not add evasion

The channels are intentionally detectable and fully documented. Adding
anti-detection techniques (randomised jitter, rotating look-alike domains)
was out of scope for us; the value here is a clear, measurable detection
story that the Blue team can act on.
