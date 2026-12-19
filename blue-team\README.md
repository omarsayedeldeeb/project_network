# Blue-team detection rules

Detection logic for our own three covert channels, written as Zeek scripts.
This is the defensive counterpart to the Red-team channels: for every signal
we documented in the traffic analysis, there is a rule here that fires on it.

| Rule | Channel | Signal it fires on |
|---|---|---|
| `zeek/https_beacon.zeek` | HTTPS (Member 3) | near-constant request interval to one dest/port (low jitter) |
| `zeek/dns_tunnel.zeek` | DNS (Member 1) | many unique long subdomains under one parent domain |
| `zeek/icmp_tunnel.zeek` | ICMP (Member 2) | ICMP echo payloads larger than a normal ping |

## How to run

Install Zeek (https://zeek.org), then run a rule against a capture:

```bash
# HTTPS beacon
zeek -r https_channel/https_channel.pcapng blue-team/zeek/https_beacon.zeek

# DNS tunnel
zeek -r dns_channel.pcap blue-team/zeek/dns_tunnel.zeek

# ICMP tunnel
zeek -r icmp_channel/icmp_channel.pcap blue-team/zeek/icmp_tunnel.zeek
```

Alerts appear in `notice.log` (and on stdout). Live monitoring on a real
two-host lab is the same with `-i <iface>` instead of `-r <pcap>`.

## Tunables

Each script exposes `&redef` constants at the top (interval jitter threshold,
subdomain length, ICMP payload size) so the thresholds can be tuned to the
lab without editing the detection logic.

## MITRE ATT&CK layer

`attack_navigator_layer.json` maps the project to ATT&CK techniques
(T1048.003, T1071.001, T1095, T1132.001). Open it at
https://mitre-attack.github.io/attack-navigator/ → *Open Existing Layer* →
*Upload from local* to show our tactics on the official matrix.

## Why this matters

The project is a Red-team exercise, but owning the *detection* side shows we
understand the attack from both directions. Each rule here maps 1:1 to a
weakness we documented ourselves in `traffic-analysis/` — the honest, complete
picture a reviewer is looking for.
