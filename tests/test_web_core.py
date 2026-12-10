"""Tests for the shared web layer (URLs, fetching, soft 404, secret masking, target loading). Generated from net/core."""
import gzip
import http.server
import json
import threading

import pytest

from subdomainhunt import _web as web


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/gz")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if self.path == "/gz":
            b = gzip.compress(b"<html><title> Hello  World </title>compressed</html>")
            self.send_response(200)
            self.send_header("Content-Encoding", "gzip")
        elif self.path == "/known":
            b = b"known page"
            self.send_response(200)
        else:  # soft 404: 200 for everything
            b = b"<html><title>Home</title>catch all page</html>"
            self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


@pytest.fixture(scope="module")
def site():
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % s.server_address[1]
    s.shutdown()


def test_parse_url_and_join():
    u = web.parse_url("Example.COM:8443/a b?x=1")
    assert (u.scheme, u.host, u.port) == ("https", "example.com", 8443)
    assert u.path == "/a%20b?x=1"
    assert u.origin == "https://example.com:8443"
    assert str(u.join("../c")) == "https://example.com:8443/c"
    assert web.parse_url("http://h/").origin == "http://h"
    with pytest.raises(ValueError):
        web.parse_url("ftp://h/")


def test_fetch_redirect_gzip_title(site):
    r = web.fetch(site + "/redirect", follow=2)
    assert r.status == 200 and b"compressed" in r.body
    assert r.history and r.history[0][0] == 302
    assert web.title_of(r.body) == "Hello World"
    assert web.try_fetch("http://127.0.0.1:1/") is None


def test_baseline_soft_404(site):
    bl = web.Baseline(web.parse_url(site + "/"), timeout=5)
    assert bl.is_miss(web.fetch(site + "/nothing-here"), "/nothing-here")
    assert not bl.is_miss(web.fetch(site + "/known"), "/known")


def test_secrets_masked():
    aws = "AKIA" + "QX7ZLABTESTKEY42"
    text = "x = 1\naws_access_key_id = %s\npassword=Winter2026Lab!\nurl=postgres://app:S3cretPw@db:5432/x" % aws
    hits = web.find_secrets(text)
    ids = {h[0] for h in hits}
    assert {"aws-access-key", "config-secret"} <= ids
    blob = json.dumps(hits)
    assert aws not in blob and "Winter2026Lab!" not in blob and "S3cretPw" not in blob
    masked = web.mask_text(text)
    assert aws not in masked and "Winter2026Lab!" not in masked
    assert web.mask("abcdefghijkl").startswith("abcd") and "*" in web.mask("abcdefghijkl")


def test_placeholders_ignored():
    assert not [h for h in web.find_secrets('password = "${DB_PASSWORD}"\napi_key: changeme') if h[0] in web._WEAK]


def test_load_urls_and_domains(tmp_path):
    rep = tmp_path / "r.json"
    rep.write_text(json.dumps({"results": [{"subdomain": "a.example.test", "web": ["https://a.example.test"]},
                                           {"host": "10.0.0.5", "port": 8080, "service": "http"},
                                           {"url": "https://b.example.test/app"}]}))

    class A:
        targets = ["c.example.test"]
        input_list = []
        from_results = [str(rep)]
        exclude = ["b.example.test"]
    urls = [str(u) for u in web.load_urls(A)]
    assert "https://c.example.test/" in urls and "https://a.example.test/" in urls and "http://10.0.0.5:8080/" in urls
    assert not any("b.example.test" in u for u in urls)
    doms = web.load_domains(A)
    assert "a.example.test" in doms and "c.example.test" in doms


def test_rate_limit():
    import time

    class A:
        rate = 20
        resolver = None
    web.setup(A)
    t = time.monotonic()
    for _ in range(5):
        web._throttle()
    assert time.monotonic() - t >= 0.15
    A.rate = 0
    web.setup(A)
