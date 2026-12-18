"""
Central configuration for the covert-channels lab.

Addresses reviewer recommendation #5: bind address, ports and IPs are no
longer hard-coded to loopback. Every value can be overridden with an
environment variable so the same code runs on loopback for a quick test
or on a real two-host lab network without editing source.

Example (two-host lab):
    set CC_HTTPS_HOST=10.0.0.20
    set CC_HTTPS_PORT=8443
    python https_channel/client.py
"""

import os


def _get(name: str, default: str) -> str:
    return os.environ.get(name, default)


def _get_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


# ── HTTPS channel ──
HTTPS_HOST = _get("CC_HTTPS_HOST", "127.0.0.1")   # client target / server bind
HTTPS_BIND = _get("CC_HTTPS_BIND", "0.0.0.0")     # server listen address
HTTPS_PORT = _get_int("CC_HTTPS_PORT", 8443)
HTTPS_USE_TLS = _get("CC_HTTPS_TLS", "1") == "1"  # real TLS on by default

# ── DNS channel ──
DNS_HOST = _get("CC_DNS_HOST", "127.0.0.1")
DNS_PORT = _get_int("CC_DNS_PORT", 5353)

# ── ICMP channel ──
ICMP_SRC_IP = _get("CC_ICMP_SRC", "10.0.0.10")
ICMP_DST_IP = _get("CC_ICMP_DST", "10.0.0.20")

# ── Safety marker (shared) ──
SAFETY_MARKER = b"SYNTHETIC-TEST-DATA-ONLY"
