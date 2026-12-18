from http.server import BaseHTTPRequestHandler, HTTPServer
import json

received_chunks = []

class BeaconHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers['Content-Length'])
        body = self.rfile.read(length)
        chunk = json.loads(body)
        received_chunks.append(chunk)

        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps({"status": "ok"}).encode())

        print(f"[+] استلمت chunk رقم {len(received_chunks)}")

if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", 8443), BeaconHandler)
    print("السيرفر شغال على بورت 8443...")
    server.serve_forever()
