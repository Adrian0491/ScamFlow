import json
import threading
import time
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from scamFlow.core.lookups import http_client


class Handler(BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *args):
        pass

    def _reply(self, status, body=b"{}", content_type="application/json"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        Handler.seen.append({"method": "GET", "path": self.path, "headers": dict(self.headers)})
        if self.path.startswith("/missing"):
            self._reply(404, json.dumps({"error": "nope"}).encode())
        elif self.path.startswith("/slow"):
            time.sleep(2)
            self._reply(200)
        elif self.path.startswith("/not-json"):
            self._reply(200, b"<html>not json</html>", "text/html")
        else:
            self._reply(200, json.dumps({"ok": True}).encode())

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        Handler.seen.append(
            {"method": "POST", "path": self.path, "headers": dict(self.headers), "body": json.loads(body)}
        )
        self._reply(200, json.dumps({"received": True}).encode())


@pytest.fixture
def server(monkeypatch):
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    Handler.seen = []
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def test_get_returns_status_and_parsed_json(server):
    response = http_client.get(f"{server}/ok")

    assert response.status_code == 200
    assert response.json() == {"ok": True}


def test_params_are_added_to_a_bare_url_and_to_an_existing_query(server):
    http_client.get(f"{server}/a", params={"ipAddress": "8.8.8.8", "maxAgeInDays": 90})
    http_client.get(f"{server}/b?token=t", params={"x": "a b"})

    assert Handler.seen[0]["path"] == "/a?ipAddress=8.8.8.8&maxAgeInDays=90"
    assert Handler.seen[1]["path"] == "/b?token=t&x=a+b"


def test_sends_a_user_agent_and_custom_headers(server):
    http_client.get(f"{server}/ok", headers={"Key": "secret", "Accept": "application/json"})
    http_client.get(f"{server}/ok")

    assert Handler.seen[0]["headers"]["Key"] == "secret"
    assert Handler.seen[0]["headers"]["Accept"] == "application/json"
    assert Handler.seen[0]["headers"]["User-Agent"] == "ScamFlow"
    assert Handler.seen[1]["headers"]["User-Agent"] == "ScamFlow"


def test_error_statuses_are_returned_not_raised(server):
    response = http_client.get(f"{server}/missing")

    assert response.status_code == 404
    assert response.json() == {"error": "nope"}


def test_raise_for_status_only_raises_on_error_statuses(server):
    http_client.get(f"{server}/ok").raise_for_status()

    with pytest.raises(http_client.HttpError, match="404"):
        http_client.get(f"{server}/missing").raise_for_status()


def test_post_sends_a_json_body_with_a_content_type(server):
    response = http_client.post(f"{server}/submit", json_body={"threatInfo": {"urls": ["https://a.example"]}})

    assert response.json() == {"received": True}
    sent = Handler.seen[0]
    assert sent["method"] == "POST"
    assert sent["headers"]["Content-Type"] == "application/json"
    assert sent["body"] == {"threatInfo": {"urls": ["https://a.example"]}}


def test_non_json_bodies_raise_a_value_error_when_parsed(server):
    response = http_client.get(f"{server}/not-json")

    assert response.status_code == 200
    with pytest.raises(ValueError):
        response.json()


def test_a_slow_server_hits_the_timeout(server):
    with pytest.raises((TimeoutError, urllib.error.URLError)):
        http_client.get(f"{server}/slow", timeout=0.3)


def test_an_unreachable_host_raises_instead_of_returning():
    with pytest.raises(urllib.error.URLError):
        http_client.get("http://127.0.0.1:1/", timeout=2)


def test_every_call_gets_a_default_timeout(monkeypatch):
    seen = {}

    class FakeResponse:
        status = 200

        def read(self):
            return b"{}"

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_urlopen(req, timeout=None):
        seen["timeout"] = timeout
        return FakeResponse()

    monkeypatch.setattr(http_client.urllib.request, "urlopen", fake_urlopen)

    http_client.get("http://example.invalid/x")

    assert seen["timeout"] == http_client.DEFAULT_TIMEOUT


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://example.invalid/x", "javascript:alert(1)", "//no-scheme"])
def test_only_http_and_https_urls_are_allowed(url):
    with pytest.raises(ValueError, match="Unsupported URL scheme"):
        http_client.get(url)
