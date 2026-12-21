"""The real HTTP transport, exercised against a local server (never the real metadata addresses)."""
from __future__ import annotations

import http.server
import socket
import threading
import time

import pytest

from bigtechdetector import FakeEnvironment, detect
from bigtechdetector._active import dns_resolver, http_transport, run_dns_probe, run_probe

from conftest import FakeTransport


class Handler(http.server.BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a):
        pass

    def _reply(self):
        Handler.seen.append((self.command, self.path, dict(self.headers)))
        if self.path.startswith("/slow"):
            time.sleep(2)
        if self.path.startswith("/huge"):
            body = b"i-" + b"a" * (1024 * 1024)
        else:
            body = b"i-0123456789abcdef0"
        self.send_response(200 if not self.path.startswith("/missing") else 404)
        self.send_header("Metadata-Flavor", "Google")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    do_GET = _reply


@pytest.fixture(scope="module")
def server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    srv.daemon_threads = True
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def test_transport_basic(server):
    r = http_transport("GET", server + "/x?y=1", {"Metadata-Flavor": "Google"}, 2.0)
    assert r is not None and r.status == 200
    assert r.headers["metadata-flavor"] == "Google"
    assert r.body == "i-0123456789abcdef0"
    assert Handler.seen[-1][1] == "/x?y=1"
    assert Handler.seen[-1][2]["Metadata-Flavor"] == "Google"


def test_transport_caps_body(server):
    r = http_transport("GET", server + "/huge", {}, 5.0)
    assert r is not None and len(r.body) == 64 * 1024


def test_transport_timeout(server):
    t0 = time.monotonic()
    assert http_transport("GET", server + "/slow", {}, 0.2) is None
    assert time.monotonic() - t0 < 1.5


def test_transport_refused():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    assert http_transport("GET", f"http://127.0.0.1:{port}/", {}, 1.0) is None


@pytest.mark.parametrize("url", ["https://169.254.169.254/", "ftp://x/", "not a url", "http:///nohost"])
def test_transport_rejects_non_http(url):
    assert http_transport("GET", url, {}, 0.1) is None


def test_transport_ignores_proxy_environment(server, monkeypatch):
    # A proxy would forward the probe off the machine; it must never be used.
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    r = http_transport("GET", server + "/direct", {}, 2.0)
    assert r is not None and r.status == 200


def test_get_probe_against_real_server(server):
    spec = {"method": "GET", "url": server + "/latest/meta-data/instance-id", "headers": {},
            "expect_status": 200, "expect_body_prefix": "i-"}
    assert run_probe(spec, http_transport, 2.0) == f"GET {server}/latest/meta-data/instance-id -> 200"
    assert Handler.seen[-1][0] == "GET"


def test_probe_status_mismatch(server):
    spec = {"method": "GET", "url": server + "/missing", "expect_status": 200,
            "expect_header": {"name": "metadata-flavor", "value": "Google"}}
    assert run_probe(spec, http_transport, 2.0) is None


def test_active_probes_run_concurrently():
    def slow(method, url, headers, timeout):
        time.sleep(0.3)
        return None

    t0 = time.monotonic()
    detect(public_cloud=True, active=True, environment=FakeEnvironment(), transport=slow, resolver=lambda n, t: None)
    # 7 HTTP probe rules: sequential would take >= 2.1 s.
    assert time.monotonic() - t0 < 1.0


def test_active_probe_requests_are_exactly_the_specified_ones():
    t = FakeTransport([])
    detect(public_cloud=True, active=True, environment=FakeEnvironment(), transport=t, resolver=lambda n, t: None)
    plain = {url.split("/")[2] for _, url, _ in t.calls if url.startswith("http://")}
    assert plain <= {"169.254.169.254", "100.100.100.200"}  # plain HTTP only ever goes to link-local IPs
    assert all(url.startswith(("http://", "https://")) for _, url, _ in t.calls)
    assert {method for method, _, _ in t.calls} == {"GET"}
    assert ("GET", "http://169.254.169.254/computeMetadata/v1/", {"Metadata-Flavor": "Google"}) in t.calls


def test_failing_transport_or_resolver_is_a_non_match():
    def broken(*a):
        raise RuntimeError("bug in a custom transport")

    r = detect(public_cloud=True, active=True, environment=FakeEnvironment(), transport=broken, resolver=broken)
    assert not r


# --------------------------------------------------------------------------- HTTPS and DNS


def test_https_verifies_certificates(monkeypatch):
    import http.client
    import ssl

    seen = {}

    class Capture(http.client.HTTPSConnection):
        def __init__(self, host, port=None, **kw):
            seen.update(kw, host=host, port=port)
            raise OSError("stop before connecting")

    monkeypatch.setattr(http.client, "HTTPSConnection", Capture)
    assert http_transport("GET", "https://example.invalid/x", {}, 0.1) is None
    ctx = seen["context"]
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname is True
    assert seen["host"] == "example.invalid" and seen["port"] == 443


def test_https_rejects_untrusted_certificate(server):
    # A plain-HTTP server speaking to a TLS client: the handshake fails, which must be a non-match.
    assert http_transport("GET", server.replace("http://", "https://") + "/", {}, 2.0) is None


def test_dns_resolver_real_lookups():
    assert dns_resolver("localhost", 2.0)
    assert dns_resolver("bigtechdetector-test.invalid", 2.0) is None  # .invalid never resolves (RFC 2606)
    assert dns_resolver("bad name with spaces..", 2.0) is None


def test_dns_probe_semantics():
    spec = {"names": ["a.corp.example", "b.corp.example"], "control": "control.corp.example"}

    def table(**t):
        return lambda n, timeout: t.get(n.replace(".", "_"))

    assert run_dns_probe(spec, table(b_corp_example=["10.0.0.1"]), 1.0) == "DNS b.corp.example resolves"
    assert run_dns_probe(spec, table(), 1.0) is None
    hijacked = table(a_corp_example=["1.2.3.4"], control_corp_example=["1.2.3.4"])
    assert run_dns_probe(spec, hijacked, 1.0) is None


def test_hung_resolver_is_bounded_by_the_deadline():
    def hang(name, timeout):
        time.sleep(30)

    t0 = time.monotonic()
    r = detect(active=True, timeout=0.2, environment=FakeEnvironment(), transport=lambda *a: None, resolver=hang)
    assert not r
    assert time.monotonic() - t0 < 1.5
