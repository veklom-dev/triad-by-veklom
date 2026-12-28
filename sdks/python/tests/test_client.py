import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from triad_sdk import TriadApiError, TriadClient


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        return

    def do_GET(self) -> None:
        if self.path == "/api/health":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"status": "ok"}).encode("utf-8"))
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}
        if self.path == "/api/auth/login":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"token": "tok-123", "operatorId": body["operatorId"]}).encode("utf-8"))
            return
        if self.path == "/api/mcp":
            if self.headers.get("Authorization") != "Bearer tok-123":
                self.send_response(401)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": {"ok": True}}).encode("utf-8"))
            return
        self.send_response(404)
        self.end_headers()


class TriadClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = HTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_health_login_and_mcp(self) -> None:
        client = TriadClient(base_url=f"http://127.0.0.1:{self.port}")
        self.assertEqual(client.health()["status"], "ok")

        with self.assertRaises(TriadApiError) as ctx:
            client.mcp_call("triad_acquire_lock", {"resource_id": "x"})
        self.assertEqual(ctx.exception.status, 401)

        client.auth_login("op-1", "StrongPasscode!2026")
        self.assertEqual(client.token, "tok-123")
        res = client.mcp_call("triad_acquire_lock", {"resource_id": "x"})
        self.assertTrue(res["result"]["ok"])


if __name__ == "__main__":
    unittest.main()
