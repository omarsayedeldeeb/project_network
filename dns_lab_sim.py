from pathlib import Path
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import config
from encoder import encode_dns, decode_dns

# Configurable via config.py / env vars (reviewer recommendation #5).
LISTEN_IP = config.DNS_HOST
LISTEN_PORT = config.DNS_PORT


def build_dns_query(fqdn: str, tx_id: int) -> bytes:
    labels = fqdn.strip(".").split(".")
    header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(lbl)]) + lbl.encode("ascii") for lbl in labels) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN
    return header + question


def local_dns_sink(stop_event: threading.Event):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((LISTEN_IP, LISTEN_PORT))
    sock.settimeout(0.5)
    while not stop_event.is_set():
        try:
            data, addr = sock.recvfrom(2048)
            if len(data) >= 12:
                tx_id = data[:2]
                resp = tx_id + b"\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00" + data[12:]
                sock.sendto(resp, addr)
        except socket.timeout:
            continue
    sock.close()


def main():
    raw = Path("fixtures/synthetic_small.json").read_bytes()
    assert b"SYNTHETIC-TEST-DATA-ONLY" in raw, "Refusing non-synthetic input"

    names = encode_dns(raw)
    assert decode_dns(names) == raw, "Round-trip verification failed"

    stop_event = threading.Event()
    server_thread = threading.Thread(target=local_dns_sink, args=(stop_event,), daemon=True)
    server_thread.start()
    time.sleep(0.2)

    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    start_time = time.time()

    for idx, fqdn in enumerate(names, start=1):
        pkt = build_dns_query(fqdn, tx_id=(1000 + idx) & 0xFFFF)
        client.sendto(pkt, (LISTEN_IP, LISTEN_PORT))
        print(f"[{idx:03d}/{len(names)}] Sent DNS query: {fqdn[:55]}... (len={len(fqdn)})")
        time.sleep(0.1)

    elapsed = time.time() - start_time
    client.close()
    stop_event.set()
    server_thread.join()

    print(f"\nDone: {len(names)} DNS queries | {len(raw)} raw bytes in {elapsed:.2f}s")


if __name__ == "__main__":
    main()
