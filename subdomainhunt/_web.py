"""Web layer shared by the web / recon tools: URL handling, an HTTP client on top of _http that follows redirects,
decodes gzip / deflate and can resolve names through chosen DNS servers (so a lab resolver keeps every request in
the lab), target loading for URLs and domains (arguments, -iL, --from JSON), soft-404 calibration and secret
patterns with masking."""
from __future__ import annotations

import gzip
import hashlib
import ipaddress
import json
import os
import random
import re
import string
import threading
import zlib
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urljoin, urlsplit, urlunsplit, quote

from . import _http as http
from . import _dns as dns

RESOLVERS: list = []          # DNS servers for host names; empty = the system resolver
_CACHE: dict = {}
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"


# --------------------------------------------------------------------------- URLs

def is_ip(h: str) -> bool:
    try:
        ipaddress.ip_address(h.strip("[]"))
        return True
    except ValueError:
        return False


@dataclass(frozen=True)
class URL:
    scheme: str
    host: str
    port: int
    path: str = "/"

    @property
    def tls(self) -> bool:
        return self.scheme == "https"

    @property
    def origin(self) -> str:
        default = 443 if self.tls else 80
        return "%s://%s%s" % (self.scheme, self.host, "" if self.port == default else ":%d" % self.port)

    def __str__(self) -> str:
        return self.origin + self.path

    def join(self, ref: str) -> "URL":
        return parse_url(urljoin(str(self), ref))


def parse_url(s: str, default_scheme: str = "https") -> URL:
    s = s.strip()
    if "://" not in s:
        s = default_scheme + "://" + s
    u = urlsplit(s)
    scheme = (u.scheme or default_scheme).lower()
    if scheme not in ("http", "https"):
        raise ValueError("not an http(s) URL: " + s)
    host = (u.hostname or "").lower()
    if not host:
        raise ValueError("no host in " + s)
    port = u.port or (443 if scheme == "https" else 80)
    path = quote(u.path or "/", safe="/%:@!$&'()*+,;=-._~")
    if u.query:
        path += "?" + u.query
    return URL(scheme, host, port, path)


def path_only(u: URL) -> str:
    return u.path.split("?", 1)[0]


def same_site(a: URL, b: URL) -> bool:
    return a.host == b.host or a.host.endswith("." + b.host) or b.host.endswith("." + a.host)


# --------------------------------------------------------------------------- DNS through chosen servers

def resolve_host(name: str, timeout: float = 3.0) -> list:
    """IPv4 addresses of name (CNAMEs followed). With RESOLVERS empty the system resolver is used."""
    if is_ip(name):
        return [name.strip("[]")]
    if name in _CACHE:
        return _CACHE[name]
    ips: list = []
    if RESOLVERS:
        cur, seen = name, set()
        for _ in range(8):
            m = None
            for srv in RESOLVERS:
                m = dns.resolve(srv, cur, dns.A, timeout)
                if m:
                    break
            if not m:
                break
            ips = [a.data for a in m.answers if a.type == dns.A]
            if ips:
                break
            cn = [a.data for a in m.answers if a.type == dns.CNAME]
            if not cn or cn[-1] in seen:
                break
            seen.add(cn[-1])
            cur = cn[-1]
    else:
        import socket
        try:
            ips = sorted({ai[4][0] for ai in socket.getaddrinfo(name, None, socket.AF_INET)})
        except OSError:
            ips = []
    _CACHE[name] = ips
    return ips


# --------------------------------------------------------------------------- HTTP

def _decode(r: http.Response) -> None:
    enc = r.header("content-encoding").lower()
    try:
        if "gzip" in enc:
            r.body = gzip.decompress(r.body)
        elif "deflate" in enc:
            try:
                r.body = zlib.decompress(r.body)
            except zlib.error:
                r.body = zlib.decompress(r.body, -zlib.MAX_WBITS)
    except (OSError, EOFError, zlib.error):
        pass


_RATE = {"per_sec": 0.0, "next": 0.0}
_RATE_LOCK = threading.Lock()


def _throttle() -> None:
    """--rate: at most that many requests a second across every thread of the tool."""
    import time
    if _RATE["per_sec"] <= 0:
        return
    with _RATE_LOCK:
        now = time.monotonic()
        at = max(now, _RATE["next"])
        _RATE["next"] = at + 1.0 / _RATE["per_sec"]
    if at > now:
        time.sleep(at - now)


def fetch(url, method: str = "GET", headers: Optional[dict] = None, body: bytes = b"", timeout: float = 8.0,
          follow: int = 0, limit: int = 2 << 20, connect: str = ""):
    """One request (plus up to ``follow`` redirects, same method only for 307/308). Returns http.Response with extra
    attributes url, history [(status, url)], or raises OSError / ValueError. ``connect`` forces the IP to connect to."""
    import time
    u = url if isinstance(url, URL) else parse_url(url)
    history = []
    t0 = time.monotonic()
    for hop in range(follow + 1):
        _throttle()
        ip = connect or (resolve_host(u.host)[:1] or [None])[0]
        if not ip:
            raise OSError("cannot resolve " + u.host)
        h = {"User-Agent": UA, "Accept": "*/*", "Accept-Encoding": "gzip, deflate"}
        if u.port not in (80, 443):
            h["Host"] = "%s:%d" % (u.host, u.port)
        h.update(headers or {})
        r = http.request(ip, u.port, u.path, method, h, body, u.tls, timeout, limit, vhost=u.host)
        _decode(r)
        r.url = str(u)
        r.history = history
        r.elapsed = time.monotonic() - t0
        loc = r.header("location")
        if hop < follow and r.status in (301, 302, 303, 307, 308) and loc:
            history.append((r.status, str(u)))
            u = u.join(loc)
            connect = ""
            if r.status in (301, 302, 303):
                method, body = ("GET" if method != "HEAD" else "HEAD"), b""
            continue
        return r
    return r


def try_fetch(*a, **kw):
    try:
        return fetch(*a, **kw)
    except (OSError, ValueError) as e:  # ssl.SSLError is an OSError
        return None


def get_json(url, headers: Optional[dict] = None, timeout: float = 20.0, follow: int = 3, limit: int = 64 << 20):
    r = try_fetch(url, headers=dict({"Accept": "application/json"}, **(headers or {})), timeout=timeout, follow=follow, limit=limit)
    if not r or r.status != 200:
        return None
    try:
        return json.loads(r.body.decode("utf-8", "replace"))
    except ValueError:
        return None


def title_of(body: bytes) -> str:
    m = re.search(rb"<title[^>]*>(.*?)</title>", body[:65536], re.I | re.S)
    if not m:
        return ""
    import html
    return re.sub(r"\s+", " ", html.unescape(m.group(1).decode("utf-8", "replace"))).strip()[:120]


# --------------------------------------------------------------------------- soft 404

def rand_token(n: int = 12) -> str:
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def _shape(r) -> tuple:
    body = r.body or b""
    words = len(re.findall(rb"\w+", body))
    loc = re.sub(r"[a-z0-9]{12}", "X", r.header("location"))
    return (r.status, words // 10, loc, title_of(body))


class Baseline:
    """What this site answers for paths that do not exist (per extension kind), so that a 200 / 302 / 403 catch-all
    is not reported as a find."""

    def __init__(self, base: URL, timeout: float = 8.0, headers: Optional[dict] = None):
        self.base, self.shapes, self.hashes = base, set(), set()
        for probe in ("/%s" % rand_token(), "/%s.php" % rand_token(), "/%s/" % rand_token(), "/.%s" % rand_token(),
                      "/%s.bak" % rand_token(), "/%s.json" % rand_token()):
            r = try_fetch(base.join(probe), headers=headers, timeout=timeout)
            if r is not None:
                self.shapes.add(_shape(r))
                self.hashes.add(hashlib.sha1(r.body.replace(probe.encode(), b"")).hexdigest())

    def is_miss(self, r, path: str = "") -> bool:
        if r is None or r.status == 404 or r.status >= 500 and r.status != 501:
            return True
        if _shape(r) in self.shapes:
            return True
        if path and hashlib.sha1(r.body.replace(path.encode(), b"")).hexdigest() in self.hashes:
            return True
        return False


# --------------------------------------------------------------------------- secrets

SECRETS = [  # (id, severity, regex, what)
    ("aws-access-key", "high", r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b", "AWS access key id"),
    ("aws-secret-key", "critical", r"(?i)aws.{0,20}?(?:secret|key).{0,5}?['\"]([A-Za-z0-9/+=]{40})['\"]", "AWS secret access key"),
    ("google-api-key", "medium", r"\b(AIza[0-9A-Za-z_\-]{35})\b", "Google API key"),
    ("gcp-service-account", "critical", r"\"type\":\s*\"(service_account)\"", "Google service account key file"),
    ("github-token", "critical", r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,90})\b", "GitHub token"),
    ("gitlab-token", "critical", r"\b(glpat-[A-Za-z0-9_\-]{20})\b", "GitLab personal access token"),
    ("slack-token", "high", r"\b(xox[baprs]-[A-Za-z0-9-]{10,72})\b", "Slack token"),
    ("slack-webhook", "medium", r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+)", "Slack webhook"),
    ("stripe-secret", "critical", r"\b((?:sk|rk)_live_[0-9a-zA-Z]{24,99})\b", "Stripe live secret key"),
    ("twilio-key", "high", r"\b(SK[0-9a-fA-F]{32})\b", "Twilio API key"),
    ("sendgrid-key", "high", r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b", "SendGrid API key"),
    ("mailgun-key", "high", r"\b(key-[0-9a-zA-Z]{32})\b", "Mailgun API key"),
    ("openai-key", "high", r"\b(sk-(?:proj-)?[A-Za-z0-9_\-]{40,})\b", "OpenAI-style API key"),
    ("azure-storage-key", "critical", r"AccountKey=([A-Za-z0-9+/=]{86,88})", "Azure storage account key"),
    ("azure-sas", "high", r"[?&](sig=[A-Za-z0-9%+/=]{40,})", "Azure SAS signature"),
    ("private-key", "critical", r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----)", "private key"),
    ("jwt", "medium", r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b", "JSON Web Token"),
    ("basic-auth-url", "high", r"\b[a-z][a-z0-9+.\-]*://([^/\s:@'\"]{1,64}:[^/\s@'\"]{1,128})@[a-z0-9.\-]+", "credentials in a URL"),
    ("db-connection", "high", r"(?i)\b((?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp)://[^\s'\"<>]{6,200})", "database connection string"),
    ("generic-secret", "medium", r"(?i)\b(?:api[_-]?key|apikey|secret|client[_-]?secret|access[_-]?token|auth[_-]?token|password|passwd)"
                                 r"['\"]?\s*[:=]\s*['\"]([^'\"\s]{8,128})['\"]", "secret-looking assignment"),
    ("config-secret", "high", r"(?im)^[ \t]*(?:export[ \t]+)?[\w.\-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|token)[\w.\-]*"
                              r"[ \t]*[:=][ \t]*([^\s'\"#;,]{6,128})[ \t]*$", "credential in a configuration line"),
]
_WEAK = {"generic-secret", "config-secret"}
_SECRET_RX = [(i, s, re.compile(rx), w) for i, s, rx, w in SECRETS]
PLACEHOLDER = re.compile(r"(?i)^(?:x+|\*+|\.+|<[^>]*>|\$\{?[A-Z_]+\}?|%[a-z_]+%|\{\{.*\}\}|your[_-]?.*|changeme|example|test|dummy|"
                         r"null|undefined|true|false|password|secret|placeholder|xxx.*|redacted|none)$")


def mask(s: str) -> str:
    s = str(s)
    if len(s) <= 8:
        return s[:2] + "*" * (len(s) - 2)
    return s[:4] + "*" * min(len(s) - 8, 24) + s[-4:]


def _edges(ctx: str, values: list) -> str:
    """A context window may cut a secret in half: star out a partial secret at either edge."""
    for v in values:
        for k in range(len(v) - 1, 2, -1):
            if ctx.endswith(v[:k]):
                ctx = ctx[:-k] + "*" * k
                break
        for k in range(len(v) - 1, 2, -1):
            if ctx.startswith(v[-k:]):
                ctx = "*" * k + ctx[k:]
                break
    return ctx


def find_secrets(text: str, limit: int = 50) -> list:
    """[(id, severity, what, masked value, context)] — never a clear value, in the value or in the context."""
    hits, seen = [], set()
    for sid, sev, rx, what in _SECRET_RX:
        for m in rx.finditer(text):
            val = m.group(1)
            if sid in _WEAK and (PLACEHOLDER.match(val) or len(set(val)) < 5 or val.startswith(("${", "$(", "{{", "%("))):
                continue
            if sid == "jwt" and val.count(".") != 2:
                continue
            if (sid, val) in seen or any(val in h[4] or h[4] in val for h in hits if h[0] != sid and h[1] == m.start(1)):
                continue
            seen.add((sid, val))
            hits.append((sid, m.start(1), sev, what, val, m.start(), m.end()))
            if len(hits) >= limit:
                break
    values = sorted({h[4] for h in hits}, key=len, reverse=True)
    out = []
    for sid, _, sev, what, val, a, b in hits:
        ctx = text[max(0, a - 40):min(len(text), b + 20)]
        for v in values:
            ctx = ctx.replace(v, mask(v))
        out.append((sid, sev, what, mask(val), _edges(ctx, values).replace("\n", " ")[:160]))
    return out


def secret_values(text: str) -> list:
    """The clear values find_secrets would report, longest first — for masking a whole text."""
    vals = set()
    for sid, sev, rx, what in _SECRET_RX:
        for m in rx.finditer(text):
            v = m.group(1)
            if sid in _WEAK and (PLACEHOLDER.match(v) or len(set(v)) < 5 or v.startswith(("${", "$(", "{{", "%("))):
                continue
            vals.add(v)
    return sorted(vals, key=len, reverse=True)


def mask_text(text: str, extra=()) -> str:
    """text with every detectable secret (and the extra values) masked."""
    for v in sorted(set(secret_values(text)) | {e for e in extra if e}, key=len, reverse=True):
        text = text.replace(v, mask(v))
    return text


# --------------------------------------------------------------------------- targets

def _rows(path: str) -> list:
    with open(path, encoding="utf-8") as fh:
        doc = json.load(fh)
    return doc.get("results", []) if isinstance(doc, dict) else doc


def load_urls(args, default_scheme: str = "https") -> list:
    """Base URLs from arguments, -iL and --from (url / base_url fields, or host + port + scheme)."""
    from . import _core as core
    toks = list(getattr(args, "targets", []) or [])
    for f in getattr(args, "input_list", []) or []:
        toks += [l.strip() for l in core.read_lines(f) if l.strip() and not l.startswith("#")]
    for f in getattr(args, "from_results", []) or []:
        for r in _rows(f):
            if not isinstance(r, dict):
                continue
            u = r.get("url") or r.get("base_url")
            if u and str(u).startswith(("http://", "https://")):
                toks.append(str(u))
            elif r.get("host") and r.get("port") and str(r.get("service", "")).startswith("http"):
                toks.append("%s://%s:%s" % ("https" if "https" in str(r["service"]) or r["port"] in (443, 8443) else "http",
                                            r["host"], r["port"]))
            elif r.get("subdomain") and r.get("web"):
                toks += [w for w in r["web"] if str(w).startswith("http")]
    excl = exclusions(args)
    out, seen = [], set()
    for t in toks:
        try:
            u = parse_url(t, default_scheme)
        except ValueError:
            continue
        key = (u.scheme, u.host, u.port, u.path)
        if key in seen or excluded(u.host, excl):
            continue
        seen.add(key)
        out.append(u)
    return out


def load_domains(args) -> list:
    from . import _core as core
    toks = list(getattr(args, "targets", []) or [])
    for f in getattr(args, "input_list", []) or []:
        toks += [l.strip() for l in core.read_lines(f) if l.strip() and not l.startswith("#")]
    for f in getattr(args, "from_results", []) or []:
        for r in _rows(f):
            if isinstance(r, dict):
                d = r.get("subdomain") or r.get("domain") or r.get("host")
                if d and not is_ip(str(d)):
                    toks.append(str(d))
    excl = exclusions(args)
    out = []
    for t in toks:
        t = t.strip().lower().rstrip(".")
        if "://" in t:
            t = urlsplit(t).hostname or ""
        t = t.lstrip("*.")
        if t and t not in out and not excluded(t, excl):
            out.append(t)
    return out


def exclusions(args) -> list:
    out = []
    for e in getattr(args, "exclude", []) or []:
        out += [p.strip().lower() for p in e.split(",") if p.strip()]
    return out


def excluded(host: str, excl: list) -> bool:
    for e in excl:
        if host == e or host.endswith("." + e.lstrip("*.")):
            return True
        try:
            if is_ip(host) and ipaddress.ip_address(host) in ipaddress.ip_network(e, strict=False):
                return True
        except ValueError:
            pass
    return False


def add_web_args(p, resolver: bool = True) -> None:
    g = p.add_argument_group("web")
    g.add_argument("-H", "--header", action="append", default=[], metavar="'Name: value'", help="extra request header (repeatable)")
    if resolver:
        g.add_argument("--resolver", action="append", metavar="IP", help="DNS server for host names (repeatable; default: the system resolver)")


def headers_from(args) -> dict:
    h = {}
    for item in getattr(args, "header", []) or []:
        if ":" in item:
            k, v = item.split(":", 1)
            h[k.strip()] = v.strip()
    return h


def setup(args) -> None:
    _RATE["per_sec"] = float(getattr(args, "rate", 0) or 0)
    if getattr(args, "resolver", None):
        RESOLVERS[:] = [r for x in args.resolver for r in x.split(",") if r]
    _CACHE.clear()
