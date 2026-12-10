"""SubdomainHunt against a fake DNS world (no network)."""
import json

from fake_recon import FakeResolver

from subdomainhunt import _recon as recon
from subdomainhunt import cli

ZONE = {
    "example.test": {"A": ["45.33.70.10"], "NS": ["ns1.example.test"]},
    "ns1.example.test": {"A": ["45.33.70.53"]},
    "www.example.test": {"A": ["45.33.70.10"]},
    "dev.example.test": {"A": ["45.33.70.20"]},
    "intranet.example.test": {"A": ["10.1.2.3"]},
    "old.example.test": {"CNAME": "gone-app.herokuapp.test"},
    "api.example.test": {"A": ["45.33.70.30"]},
    "api-dev.example.test": {"A": ["45.33.70.31"]},
}


def run(monkeypatch, tmp_path, extra=(), axfr=None, wild=None):
    res = FakeResolver(ZONE, wildcards=wild or {})
    monkeypatch.setattr(recon, "Resolver", lambda *a, **k: res)
    monkeypatch.setattr(recon, "axfr", lambda ip, zone, timeout=8.0, limit=50000: axfr or [])
    monkeypatch.setattr(recon, "nsec_walk", lambda *a, **k: [])
    words = tmp_path / "w.txt"
    words.write_text("www\ndev\napi\nnothere\nintranet\n")
    out = tmp_path / "o.json"
    rc = cli.main(["example.test", "--no-passive", "--no-probe", "-w", str(words), "-q", "-o", str(out), "--format", "json"] + list(extra))
    assert rc == 0
    return json.loads(out.read_text())


def test_permutations():
    p = cli.permutations(["api.example.test"], "example.test", ["dev", "v2"], 100)
    assert "api-dev.example.test" in p and "dev-api.example.test" in p and "dev.api.example.test" in p


def test_brute_and_permutation(monkeypatch, tmp_path):
    doc = run(monkeypatch, tmp_path)
    names = {r["subdomain"]: r for r in doc["results"]}
    assert {"www.example.test", "dev.example.test", "api.example.test", "intranet.example.test"} <= set(names)
    assert "nothere.example.test" not in names
    assert "permutation" in names["api-dev.example.test"]["sources"]
    checks = {f["check"] for f in doc["findings"]}
    assert "subdomain-internal-ip" in checks and "subdomain-sensitive-exposed" in checks
    assert "subdomain-axfr" not in checks


def test_axfr_and_dangling(monkeypatch, tmp_path):
    recs = [("example.test", "SOA", ""), ("old.example.test", "CNAME", "gone-app.herokuapp.test"), ("*.wild.example.test", "A", "1.2.3.4"),
            ("example.test", "SOA", "")]
    doc = run(monkeypatch, tmp_path, ["--no-permutations"], axfr=recs)
    f = {x["check"]: x for x in doc["findings"]}
    assert f["subdomain-axfr"]["severity"] == "high"
    assert "subdomain-dangling-cname" in f
    assert "subdomain-wildcard" in f
    old = [r for r in doc["results"] if r["subdomain"] == "old.example.test"][0]
    assert old["status"] == "dangling CNAME" and "axfr" in old["sources"]


def test_wildcard_filtered(monkeypatch, tmp_path):
    doc = run(monkeypatch, tmp_path, ["--no-permutations"], wild={"example.test": ["45.33.71.99"]})
    names = {r["subdomain"] for r in doc["results"]}
    assert "nothere.example.test" not in names      # wildcard answer, filtered
    assert "www.example.test" in names               # real record differs from the wildcard
