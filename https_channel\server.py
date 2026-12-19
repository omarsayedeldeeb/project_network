"""HTTPS covert-channel receiver (Member 3).

Upgrades over the first version:
  * Real TLS (reviewer rec #2): generates a self-signed certificate and wraps
    the socket, so the channel is genuine HTTPS, not plain HTTP. Disable with
    CC_HTTPS_TLS=0 for a plaintext capture.
  * Integrity check (reviewer rec #3): verifies each chunk's CRC-32 and reports
    which sequence numbers are still missing.
  * Configurable bind address / port (reviewer rec #5) via config.py.

Lab use only. Moves synthetic test data exclusively.
"""

from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import datetime
import json
import ssl
import sys
import tempfile

sys.path.append(str(Path(__file__).resolve().parent.parent))  # repo root
import config  # noqa: E402
from encoder import decode_https, missing_seqs, IntegrityError  # noqa: E402

received_chunks: list[dict] = []


def make_self_signed_cert(cert_path: Path, key_path: Path) -> None:
    """Create a throwaway self-signed cert for the lab (no OpenSSL CLI needed)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab-exfil-local")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )


class BeaconHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length)
        chunk = json.loads(body)
        received_chunks.append(chunk)

        response_body = json.dumps({"status": "ok"}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response_body)))
        self.end_headers()
        self.wfile.write(response_body)

        print(f"[+] received chunk {chunk.get('seq')}/{chunk.get('tot')} "
              f"(total stored: {len(received_chunks)})")

        # When the full set has arrived, verify integrity and report.
        if chunk.get("tot") and len(received_chunks) >= chunk["tot"]:
            missing = missing_seqs(received_chunks)
            if missing:
                print(f"[!] missing chunks, need retransmit: {missing}")
            else:
                try:
                    data, missing = decode_https(received_chunks)
                    print(f"[OK] all {chunk['tot']} chunks received, "
                          f"integrity verified, {len(data)} bytes reassembled")
                except IntegrityError as e:
                    print(f"[!] integrity check FAILED: {e}")

    def log_message(self, *args):
        return  # silence default access log


def main():
    bind = (config.HTTPS_BIND, config.HTTPS_PORT)
    server = HTTPServer(bind, BeaconHandler)

    scheme = "http"
    if config.HTTPS_USE_TLS:
        tmp = Path(tempfile.mkdtemp())
        cert_path, key_path = Path("https_channel/cert.pem"), Path("https_channel/key.pem")
        make_self_signed_cert(cert_path, key_path)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        scheme = "https"

    print(f"server listening on {scheme}://{config.HTTPS_BIND}:{config.HTTPS_PORT} ...")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nserver stopped")


if __name__ == "__main__":
    main()
