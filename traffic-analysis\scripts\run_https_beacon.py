import argparse
import http.server
import json
import random
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, "/home/rawan/exfil_analysis/inputs")
from encoder import encode_https, decode_https  # noqa: E402


class QuietHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, format, *args):
        return


def generate_self_signed_cert(cert_file: Path, key_file: Path):
    cmd = [
        "openssl", "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", str(key_file), "-out", str(cert_file),
        "-days", "1", "-nodes", "-subj", "/CN=127.0.0.1"
    ]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    parser = argparse.ArgumentParser(description="Local HTTPS beacon exfiltration test")
    parser.add_argument("--input", default="/home/rawan/exfil_analysis/inputs/synthetic_small.json")
    parser.add_argument("--interval", type=float, default=0.5, help="Base sleep seconds between beacons")
    parser.add_argument("--jitter", type=float, default=0.1, help="Random jitter +/- seconds")
    parser.add_argument("--port", type=int, default=8443)
    args = parser.parse_args()

    raw = Path(args.input).read_bytes()
    assert b"SYNTHETIC-TEST-DATA-ONLY" in raw, "Refusing non-synthetic input"

    chunks = encode_https(raw)
    assert decode_https(chunks) == raw, "Round-trip verification failed"

    with tempfile.TemporaryDirectory() as tmpdir:
        cert_path = Path(tmpdir) / "cert.pem"
        key_path = Path(tmpdir) / "key.pem"
        generate_self_signed_cert(cert_path, key_path)

        server = socketserver.TCPServer(("127.0.0.1", args.port), QuietHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)

        srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
        srv_thread.start()
        time.sleep(0.2)

        client_ctx = ssl._create_unverified_context()
        url = f"https://127.0.0.1:{args.port}/beacon"

        start_t = time.time()
        for idx, chunk in enumerate(chunks, start=1):
            payload = json.dumps(chunk).encode("utf-8")
            req = urllib.request.Request(
                url,
                data=payload,
                headers={"Content-Type": "application/json", "Content-Length": str(len(payload))},
                method="POST",
            )
            with urllib.request.urlopen(req, context=client_ctx, timeout=5) as resp:
                resp.read()

            print(f"[{idx:02d}/{len(chunks)}] POST {len(payload)} bytes")
            if idx < len(chunks):
                sleep_for = max(0.01, args.interval + random.uniform(-args.jitter, args.jitter))
                time.sleep(sleep_for)

        elapsed = time.time() - start_t
        server.shutdown()
        server.server_close()

    print(f"\nDone: {len(chunks)} HTTPS beacons | {len(raw)} raw bytes in {elapsed:.2f}s")


if __name__ == "__main__":
    main()
