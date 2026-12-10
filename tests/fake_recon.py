"""A fake DNS world for tests: a Resolver stand-in that answers from a dict, so DNS tools are tested without the network.

ZONE = {"www.example.test": {"A": ["192.0.2.10"]}, "old.example.test": {"CNAME": "gone.herokuapp.com"},
        "example.test": {"NS": ["ns1.example.test"], "MX": [(10, "mail.example.test")], "TXT": [["v=spf1 -all"]]}}
SERVES = {"192.0.2.53": {"example.test"}}   # which zones each name server IP is authoritative for
"""
import random


class RR:
    def __init__(self, name, rtype, data):
        self.name, self.type, self.data, self.raw = name, rtype, data, b""

    @property
    def type_name(self):
        return {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 15: "MX", 16: "TXT", 28: "AAAA"}.get(self.type, str(self.type))


class Msg:
    def __init__(self, rcode=0, answers=None, authority=None, aa=False):
        self.rcode = rcode
        self.rcode_name = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}.get(rcode, str(rcode))
        self.answers, self.authority = answers or [], authority or []
        self.flags = 0x0400 if aa else 0


TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 15: "MX", 16: "TXT", 28: "AAAA"}


class FakeResolver:
    def __init__(self, zone: dict, serves: dict = None, wildcards: dict = None):
        self.zone = {k.lower(): v for k, v in zone.items()}
        self.serves = serves or {}
        self.wildcards = wildcards or {}   # parent -> A list: any name under parent resolves
        self.servers = ["fake"]
        self.queries = []

    def _lookup(self, name):
        name = name.lower().rstrip(".")
        if name in self.zone:
            return self.zone[name]
        for parent, ips in self.wildcards.items():
            if name.endswith("." + parent):
                return {"A": ips}
        return None

    def query(self, name, qtype=1, server="", rd=True, do=False):
        self.queries.append((name, qtype, server))
        name = name.lower().rstrip(".")
        if server and server in self.serves:
            zones = self.serves[server]
            if not any(name == z or name.endswith("." + z) for z in zones):
                return Msg(5)
            if qtype == 6:
                return Msg(0, [RR(name, 6, "soa")], aa=True)
        elif server:
            return None
        rec = self._lookup(name)
        if rec is None:
            return Msg(3)
        if "CNAME" in rec and qtype != 5:
            return Msg(0, [RR(name, 5, rec["CNAME"])])
        t = TYPES.get(qtype)
        vals = rec.get(t, [])
        if t == "NS" and not vals:
            return Msg(0)
        return Msg(0, [RR(name, qtype, v) for v in vals])

    def chain(self, name):
        out = {"name": name, "rcode": "NOERROR", "cnames": [], "a": [], "aaaa": []}
        cur = name.lower().rstrip(".")
        for _ in range(10):
            rec = self._lookup(cur)
            if rec is None:
                out["rcode"] = "NXDOMAIN"
                break
            if "CNAME" in rec:
                cur = rec["CNAME"].lower().rstrip(".")
                out["cnames"].append(cur)
                continue
            out["a"] = sorted(rec.get("A", []))
            out["aaaa"] = rec.get("AAAA", [])
            break
        return out

    def records(self, name, qtype):
        rec = self._lookup(name) or {}
        return list(rec.get(TYPES.get(qtype), []))

    def nameservers(self, zone):
        return [(ns, self.chain(ns)["a"]) for ns in self.records(zone, 2)]


def rand_label():
    return "".join(random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(14))


class FakeResp:
    """Stand-in for an HTTP response (status, body, headers)."""

    def __init__(self, status=200, body=b"", headers=None, url="", history=None):
        self.status, self.body, self.url, self.history = status, body if isinstance(body, bytes) else body.encode(), url, history or []
        self._h = [(k.lower(), v) for k, v in (headers or {}).items()]

    def header(self, name):
        for k, v in self._h:
            if k == name.lower():
                return v
        return ""

    def all(self, name):
        return [v for k, v in self._h if k == name.lower()]

    @property
    def text(self):
        return self.body.decode("utf-8", "replace")
