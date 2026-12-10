"""Recon helpers: passive sources that need no API key (certificate transparency, web archives, passive DNS), a DNS
resolver over chosen servers with CNAME chains and wildcard detection, zone transfer, NSEC walking, registrable
domains and RDAP registration status."""
from __future__ import annotations

import json
import os
import random
import re
import socket
import struct
from typing import Optional
from urllib.parse import quote, urlsplit

from . import _dns as dns
from . import _web as web

PUBLIC_RESOLVERS = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
NAME_RX = re.compile(r"^(?:\*\.)?(?:[a-z0-9_](?:[a-z0-9_\-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9\-]{0,62}$")

# multi-label public suffixes that matter in practice (a full PSL would be a dependency)
MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "me.uk", "net.uk", "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "org.nz", "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "co.kr", "or.kr", "com.br", "net.br", "org.br", "gov.br",
    "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr", "k12.tr", "av.tr", "bel.tr", "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.hk", "com.sg", "com.my", "com.mx", "com.ar", "com.co", "com.pe", "com.ve", "co.za", "org.za", "co.in", "net.in",
    "org.in", "gov.in", "ac.in", "co.id", "or.id", "go.id", "co.il", "org.il", "ac.il", "com.ua", "com.pl", "com.ru",
    "com.sa", "com.eg", "com.pk", "com.ng", "co.th", "in.th", "com.tw", "com.vn", "co.at", "or.at", "gv.at", "com.es",
    "github.io", "herokuapp.com", "azurewebsites.net", "cloudfront.net", "s3.amazonaws.com", "appspot.com", "netlify.app",
    "vercel.app", "pages.dev", "web.app", "firebaseapp.com", "blogspot.com", "wordpress.com", "myshopify.com",
}


def registrable(name: str) -> str:
    labels = name.lower().strip(".").split(".")
    for n in (3, 2):
        if len(labels) > n and ".".join(labels[-n:]) in MULTI_SUFFIXES:
            return ".".join(labels[-(n + 1):])
    return ".".join(labels[-2:]) if len(labels) >= 2 else name


def clean(name: str, domain: str) -> str:
    n = name.strip().lower().rstrip(".").lstrip("*.")
    if not n or "@" in n or " " in n:
        return ""
    if n != domain and not n.endswith("." + domain):
        return ""
    return n if NAME_RX.match(n) else ""


# --------------------------------------------------------------------------- passive sources (subdomains)

def _txt(url, timeout=40.0, headers=None):
    r = web.try_fetch(url, headers=headers or {}, timeout=timeout, follow=3, limit=128 << 20)
    if not r or r.status != 200:
        raise OSError("HTTP %s" % (r.status if r else "error"))
    return r.body.decode("utf-8", "replace")


def src_crtsh(domain, timeout):
    data = json.loads(_txt("https://crt.sh/?q=%25." + quote(domain) + "&output=json", timeout))
    out = set()
    for row in data:
        for n in str(row.get("name_value", "")).split("\n"):
            out.add(n)
        out.add(str(row.get("common_name", "")))
    return out


def src_certspotter(domain, timeout, pages=5):
    out, after = set(), ""
    for _ in range(pages):
        data = json.loads(_txt("https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names%s"
                               % (quote(domain), "&after=" + after if after else ""), timeout))
        if not data:
            break
        for row in data:
            out.update(row.get("dns_names", []))
        after = str(data[-1].get("id", ""))
        if len(data) < 100:
            break
    return out


def src_wayback(domain, timeout):
    data = json.loads(_txt("https://web.archive.org/cdx/search/cdx?url=*.%s&output=json&fl=original&collapse=urlkey&limit=100000"
                           % quote(domain), timeout) or "[]")
    return {urlsplit(r[0] if "://" in r[0] else "http://" + r[0]).hostname or "" for r in data[1:]}


def _cc_index(timeout):
    data = json.loads(_txt("https://index.commoncrawl.org/collinfo.json", timeout))
    return data[0]["cdx-api"]


def src_commoncrawl(domain, timeout):
    api = _cc_index(timeout)
    body = _txt(api + "?url=*.%s&output=json&fl=url&limit=50000" % quote(domain), timeout)
    out = set()
    for line in body.splitlines():
        try:
            out.add(urlsplit(json.loads(line)["url"]).hostname or "")
        except (ValueError, KeyError):
            pass
    return out


def src_otx(domain, timeout):
    data = json.loads(_txt("https://otx.alienvault.com/api/v1/indicators/domain/%s/passive_dns" % quote(domain), timeout))
    return {r.get("hostname", "") for r in data.get("passive_dns", [])}


def src_urlscan(domain, timeout):
    data = json.loads(_txt("https://urlscan.io/api/v1/search/?q=domain:%s&size=1000" % quote(domain), timeout))
    out = set()
    for r in data.get("results", []):
        out.add(r.get("page", {}).get("domain", ""))
        out.add(r.get("task", {}).get("domain", ""))
    return out


def src_anubis(domain, timeout):
    return set(json.loads(_txt("https://jldc.me/anubis/subdomains/" + quote(domain), timeout)))


def src_hackertarget(domain, timeout):
    body = _txt("https://api.hackertarget.com/hostsearch/?q=" + quote(domain), timeout)
    if "API count exceeded" in body or "error" in body[:40].lower():
        raise OSError(body.strip()[:80])
    return {ln.split(",")[0] for ln in body.splitlines() if "," in ln}


SUBDOMAIN_SOURCES = {"crtsh": src_crtsh, "certspotter": src_certspotter, "wayback": src_wayback, "commoncrawl": src_commoncrawl,
                     "otx": src_otx, "urlscan": src_urlscan, "anubis": src_anubis, "hackertarget": src_hackertarget}


def passive_subdomains(domain: str, sources: list, timeout: float = 40.0, log=None) -> tuple:
    """({name: [sources]}, {source: error})"""
    found, errors = {}, {}
    for s in sources:
        try:
            names = SUBDOMAIN_SOURCES[s](domain, timeout)
        except (OSError, ValueError, KeyError, IndexError, TypeError) as e:
            errors[s] = str(e)[:120] or type(e).__name__
            if log:
                log("%s: %s" % (s, errors[s]))
            continue
        for n in names:
            c = clean(str(n), domain)
            if c:
                found.setdefault(c, []).append(s)
    return found, errors


# --------------------------------------------------------------------------- passive sources (URLs)

def urls_wayback(domain, timeout, limit=100000, subs=True):
    data = json.loads(_txt("https://web.archive.org/cdx/search/cdx?url=%s%s/*&output=json&fl=original,statuscode,mimetype,timestamp"
                           "&collapse=urlkey&limit=%d" % ("*." if subs else "", quote(domain), limit), timeout) or "[]")
    return [{"url": r[0], "status": r[1], "mime": r[2], "seen": r[3][:8]} for r in data[1:]]


def urls_commoncrawl(domain, timeout, limit=50000, subs=True):
    api = _cc_index(timeout)
    body = _txt(api + "?url=%s%s/*&output=json&fl=url,status,mime,timestamp&limit=%d" % ("*." if subs else "", quote(domain), limit), timeout)
    out = []
    for line in body.splitlines():
        try:
            d = json.loads(line)
            out.append({"url": d["url"], "status": d.get("status", ""), "mime": d.get("mime", ""), "seen": d.get("timestamp", "")[:8]})
        except (ValueError, KeyError):
            pass
    return out


def urls_otx(domain, timeout, pages=10):
    out = []
    for page in range(1, pages + 1):
        data = json.loads(_txt("https://otx.alienvault.com/api/v1/indicators/domain/%s/url_list?limit=500&page=%d" % (quote(domain), page), timeout))
        for r in data.get("url_list", []):
            out.append({"url": r.get("url", ""), "status": str(r.get("httpcode", "") or ""), "mime": "", "seen": str(r.get("date", ""))[:10]})
        if not data.get("has_next"):
            break
    return out


def urls_urlscan(domain, timeout):
    data = json.loads(_txt("https://urlscan.io/api/v1/search/?q=domain:%s&size=1000" % quote(domain), timeout))
    return [{"url": r.get("page", {}).get("url", ""), "status": str(r.get("page", {}).get("status", "") or ""), "mime": "",
             "seen": str(r.get("task", {}).get("time", ""))[:10]} for r in data.get("results", [])]


URL_SOURCES = {"wayback": urls_wayback, "commoncrawl": urls_commoncrawl, "otx": urls_otx, "urlscan": urls_urlscan}


# --------------------------------------------------------------------------- DNS

class Resolver:
    def __init__(self, servers: Optional[list] = None, timeout: float = 3.0, retries: int = 2):
        self.servers = list(servers or PUBLIC_RESOLVERS)
        self.timeout, self.retries = timeout, retries

    def query(self, name: str, qtype: int = dns.A, server: str = "", rd: bool = True, do: bool = False):
        servers = [server] if server else random.sample(self.servers, len(self.servers))
        for attempt in range(self.retries):
            for srv in servers:
                q = dns.query(name, qtype, rd=rd, edns=1232 if do else 0)
                if do:  # set the DNSSEC OK bit in the OPT TTL
                    q = q[:-4] + struct.pack(">HH", 0x8000, 0)
                r = dns.udp(srv, q, 53, self.timeout)
                if r is None:
                    continue
                try:
                    m = dns.parse(r)
                except dns.DNSError:
                    continue
                if m.flags & 0x0200:  # truncated: retry over TCP
                    try:
                        for body in dns.tcp_messages(srv, dns.query(name, qtype, rd=rd), timeout=self.timeout):
                            return dns.parse(body)
                    except (OSError, dns.DNSError):
                        pass
                if m.rcode == 2 and len(servers) > 1:  # SERVFAIL: try another server
                    continue
                return m
        return None

    def chain(self, name: str) -> dict:
        """{'name', 'rcode', 'cnames': [...], 'a': [...], 'aaaa': [...]} — CNAMEs followed across answers."""
        out = {"name": name, "rcode": "TIMEOUT", "cnames": [], "a": [], "aaaa": []}
        cur, seen = name, {name}
        for _ in range(10):
            m = self.query(cur, dns.A)
            if m is None:
                return out
            out["rcode"] = m.rcode_name
            target = cur
            progressed = False
            for rr in m.answers:
                if rr.type == dns.CNAME and rr.name.lower().rstrip(".") == target.lower().rstrip("."):
                    target = str(rr.data).lower().rstrip(".")
                    out["cnames"].append(target)
                    progressed = True
                elif rr.type == dns.A:
                    out["a"].append(rr.data)
            if out["a"] or m.rcode != 0:
                break
            if not progressed or target in seen:
                break
            seen.add(target)
            cur = target
        if out["a"] and out["rcode"] == "NOERROR":
            m6 = self.query(name, dns.AAAA)
            if m6:
                out["aaaa"] = [rr.data for rr in m6.answers if rr.type == dns.AAAA]
        out["a"] = sorted(set(out["a"]))
        return out

    def records(self, name: str, qtype: int) -> list:
        m = self.query(name, qtype)
        if not m:
            return []
        return [rr.data for rr in m.answers if rr.type == qtype]

    def nameservers(self, zone: str) -> list:
        """[(ns name, [ips])] of the zone."""
        out = []
        for ns in self.records(zone, dns.NS):
            ns = str(ns).rstrip(".").lower()
            out.append((ns, self.chain(ns)["a"]))
        return out


def wildcard_signature(res: Resolver, parent: str, probes: int = 3) -> set:
    """Answers a random name under parent gets: a set of IPs / CNAME targets (empty = no wildcard)."""
    sig = set()
    for _ in range(probes):
        c = res.chain("%s.%s" % (web.rand_token(14), parent))
        if c["rcode"] == "NOERROR" and (c["a"] or c["cnames"]):
            sig.update(c["a"])
            sig.update(c["cnames"][-1:])
    return sig


def is_wildcard_hit(c: dict, sig: set) -> bool:
    if not sig:
        return False
    vals = set(c["a"]) | set(c["cnames"][-1:])
    return bool(vals) and vals <= sig


def axfr(ns_ip: str, zone: str, timeout: float = 8.0, limit: int = 50000) -> list:
    """Every record name of the zone if the server allows a transfer; [] otherwise."""
    names = []
    try:
        msgs = 0
        for body in dns.tcp_messages(ns_ip, dns.query(zone, dns.AXFR, rd=False), timeout=timeout):
            m = dns.parse(body)
            if m.rcode != 0:
                return []
            for rr in m.answers:
                names.append((rr.name.lower().rstrip("."), rr.type_name, rr.data if not isinstance(rr.data, bytes) else ""))
            msgs += 1
            soa = sum(1 for rr in m.answers if rr.type == dns.SOA)
            if (msgs > 1 or len(m.answers) > 1) and soa and len([n for n in names if n[1] == "SOA"]) >= 2:
                break
            if len(names) > limit:
                break
    except (OSError, dns.DNSError):
        return names
    return names


def nsec_walk(res: Resolver, zone: str, ns_ip: str, limit: int = 2000) -> list:
    """Zone names from the NSEC chain (DNSSEC zones signed without NSEC3)."""
    names, cur = [], zone
    for _ in range(limit):
        m = res.query(cur, 47, server=ns_ip, rd=False, do=True)  # NSEC
        if not m:
            break
        nxt = ""
        for rr in m.answers + m.authority:
            if rr.type == 47 and isinstance(rr.raw, (bytes, bytearray)) and rr.name.lower().rstrip(".") == cur:
                try:
                    nxt = dns.read_name(rr.raw, 0)[0].lower().rstrip(".")
                except dns.DNSError:
                    nxt = ""
        if not nxt or nxt == zone or nxt in names:
            break
        names.append(nxt)
        cur = nxt
    return names


# --------------------------------------------------------------------------- RDAP

def rdap_domain(name: str, timeout: float = 15.0) -> dict:
    """{'registered': True/False/None, 'expires': date or '', 'registrar': ''}"""
    r = web.try_fetch("https://rdap.org/domain/" + quote(name), headers={"Accept": "application/rdap+json"}, timeout=timeout, follow=4)
    if r is None:
        return {"registered": None, "expires": "", "registrar": ""}
    if r.status == 404:
        return {"registered": False, "expires": "", "registrar": ""}
    if r.status != 200:
        return {"registered": None, "expires": "", "registrar": ""}
    try:
        d = json.loads(r.body.decode("utf-8", "replace"))
    except ValueError:
        return {"registered": True, "expires": "", "registrar": ""}
    exp = next((e.get("eventDate", "")[:10] for e in d.get("events", []) if e.get("eventAction") == "expiration"), "")
    reg = ""
    for ent in d.get("entities", []):
        if "registrar" in ent.get("roles", []):
            for v in (ent.get("vcardArray") or [None, []])[1]:
                if v and v[0] == "fn":
                    reg = v[3]
    return {"registered": True, "expires": exp, "registrar": reg}
