import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from sovereign_api_provider import SovereignAPIProvider


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        self.server.last_body = json.loads(self.rfile.read(length))
        body = json.dumps({"response": "local response"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.endswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", "http://example.invalid/redirect-target")
            self.end_headers()
            return
        body = b'{"status":"healthy"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class SovereignAPIProviderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}/api/v1"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join()
        cls.server.server_close()

    def test_chat_uses_expected_contract(self):
        provider = SovereignAPIProvider(api_url=self.base_url)
        result = provider.chat([{"role": "user", "content": "hello"}], max_tokens=256)
        self.assertEqual(result, "local response")
        self.assertEqual(self.server.last_body["max_tokens"], 256)
        self.assertFalse(self.server.last_body["stream"])

    def test_health(self):
        self.assertTrue(SovereignAPIProvider(api_url=self.base_url).health())

    def test_rejects_non_loopback_endpoint(self):
        with self.assertRaises(ValueError):
            SovereignAPIProvider(api_url="https://example.invalid/api")

    def test_rejects_streaming(self):
        provider = SovereignAPIProvider(api_url=self.base_url)
        with self.assertRaises(ValueError):
            provider.chat([{"role": "user", "content": "hello"}], stream=True)

    def test_rejects_invalid_messages(self):
        provider = SovereignAPIProvider(api_url=self.base_url)
        with self.assertRaises(ValueError):
            provider.chat([], max_tokens=100)

    def test_rejects_credentialed_loopback_url(self):
        with self.assertRaises(ValueError):
            SovereignAPIProvider(api_url="http://user:pass@127.0.0.1:9897/api/v1")

    def test_does_not_follow_redirects(self):
        provider = SovereignAPIProvider(api_url=self.base_url)
        with self.assertRaises(RuntimeError):
            provider._request("/redirect")

    def test_rejects_credentialed_loopback_url(self):
        with self.assertRaises(ValueError):
            SovereignAPIProvider(api_url="http://user:pass@127.0.0.1:9897/api/v1")


if __name__ == "__main__":
    unittest.main()
