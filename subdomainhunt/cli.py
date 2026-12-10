"""SubdomainHunt — every subdomain of a domain from certificate transparency, web archives and passive DNS (no API
keys), plus zone transfers, NSEC walking, a DNS brute force and permutations of what was found, each name resolved
through the chosen DNS servers with wildcard answers filtered out, and a quick HTTP check of what answers."""
from __future__ import annotations

import functools
import ipaddress
import re

from . import __version__
from . import _core as core
from . import _dns as dns
from . import _recon as recon
from . import _web as web

WORDS = """www mail webmail smtp pop pop3 imap mx mx1 mx2 email autodiscover autoconfig owa exchange outlook remote vpn vpn1 vpn2 sslvpn
ssl gateway gw portal secure login sso auth id idp adfs sts oauth accounts account my admin administrator panel cpanel whm plesk
manage management console dashboard cp intranet internal corp extranet partner partners b2b b2c shop store pay payment payments
checkout billing invoice api api1 api2 apis rest graphql gql ws wss socket rpc soap service services svc app apps application mobile
m wap web web1 web2 web3 www1 www2 www3 site static assets cdn cdn1 cdn2 img images image media files file upload uploads download
downloads dl docs doc documentation wiki kb help support helpdesk ticket tickets servicedesk status statuspage monitor monitoring
nagios zabbix grafana kibana prometheus metrics logs log elk splunk sentry jenkins ci cd build builds git gitlab github bitbucket svn
repo repos registry docker harbor nexus artifactory sonar sonarqube jira confluence redmine youtrack crm erp hr hrm sap oracle db
database mysql postgres sql mssql mongo mongodb redis elastic elasticsearch solr kafka rabbitmq mq queue cache memcache backup
backups bak old new legacy archive beta alpha demo preview sandbox test test1 test2 testing qa uat stage staging stg preprod
pre prod production live dev dev1 dev2 develop development devel local localhost lab labs research rnd int ext edge proxy
waf lb loadbalancer ns ns1 ns2 ns3 dns dns1 dns2 ntp time ldap ad dc dc1 dc2 kerberos radius vpn-gw firewall fw router
citrix xen vmware vcenter esx esxi vsphere horizon rdp rdweb ts terminal remote-desktop owa2013 lync skype teams meet
video conference chat calendar cal news blog forum community events careers jobs hr-portal learn lms training edu
crm2 marketing ads analytics track tracking stats stat metric survey forms form feedback search s3 storage bucket cloud
aws azure gcp k8s kubernetes rancher openshift argocd vault consul nomad traefik ingress origin origin-www direct
mail2 smtp2 relay mailgw mta newsletter lists list mailman webdisk ftp sftp ftps files2 share sharepoint onedrive
dropbox nas fileserver print printer scanner cam camera nvr dvr iot scada hmi plc ops devops sre infra noc soc siem
secure2 security pentest bugbounty phpmyadmin pma adminer webadmin sysadmin root server server1 server2 host host1
node node1 node2 cluster master worker v1 v2 v3 api-v1 api-v2 api-dev api-test api-staging dev-api test-api stage-api
staging-api app-dev app-test app-staging dev-app beta-app admin-dev admin-test admin-staging old-www new-www www-dev
www-test www-staging m-dev mobile-api ios android partner-api public-api private-api internal-api""".split()

PERM_WORDS = ["dev", "test", "stage", "staging", "stg", "prod", "uat", "qa", "beta", "old", "new", "internal", "admin", "api",
              "v1", "v2", "1", "2", "backup", "preview", "demo", "int", "ext"]
SENSITIVE = re.compile(r"(?:^|[.\-])(dev|devel|develop|development|test|testing|qa|uat|stage|staging|stg|preprod|sandbox|demo|"
                       r"admin|administrator|jenkins|gitlab|git|jira|confluence|grafana|kibana|prometheus|sonar|nexus|"
                       r"artifactory|registry|vault|consul|phpmyadmin|adminer|internal|intranet|backup|old|legacy|vpn|"
                       r"vcenter|esxi|citrix|rdweb|k8s|kubernetes|rancher|argocd|traefik|elastic|db|mysql|mongo|redis)(?:\d*)(?:[.\-]|$)")
COLUMNS = [("subdomain", "SUBDOMAIN"), ("a", "ADDRESSES"), ("cname", "CNAME"), ("status", "DNS"), ("web", "WEB"), ("sources", "SOURCES")]


def is_private(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local
    except ValueError:
        return False


def permutations(names: list, domain: str, words: list, limit: int) -> list:
    out = []
    seen = set(names)
    for n in names:
        sub = n[:-len(domain) - 1] if n.endswith("." + domain) else ""
        if not sub:
            continue
        first, rest = (sub.split(".", 1) + [""])[:2]
        tail = ("." + rest if rest else "") + "." + domain
        cands = []
        for w in words:
            cands += ["%s-%s%s" % (first, w, tail), "%s-%s%s" % (w, first, tail), "%s.%s%s" % (w, first, tail), "%s%s%s" % (first, w, tail)]
        m = re.match(r"^(.*?)(\d+)$", first)
        if m:
            i = int(m.group(2))
            cands += ["%s%d%s" % (m.group(1), j, tail) for j in (i - 1, i + 1, i + 2) if j >= 0]
        for c in cands:
            if c not in seen and recon.NAME_RX.match(c):
                seen.add(c)
                out.append(c)
                if len(out) >= limit:
                    return out
    return out


def probe_web(name: str, timeout: float) -> list:
    """['https://name 200 Title', ...] for 443 and 80."""
    out = []
    for scheme in ("https", "http"):
        r = web.try_fetch("%s://%s/" % (scheme, name), timeout=timeout)
        if r is not None:
            out.append("%s://%s" % (scheme, name))
            out.append("  %d %s" % (r.status, web.title_of(r.body)[:40]))
    return out


class Hunt:
    def __init__(self, domain: str, args, res: recon.Resolver):
        self.domain, self.args, self.res = domain, args, res
        self.sources: dict = {}       # name -> [sources]
        self.errors: dict = {}
        self.findings: list = []
        self.rows: list = []
        self.wild: dict = {}
        self.wildcard_records: set = set()
        self.brute: set = set()

    def add(self, name: str, source: str) -> None:
        if name.strip().startswith("*."):        # a wildcard record (AXFR, certificates): note its parent, not a host
            parent = recon.clean(name.strip()[2:], self.domain)
            if parent:
                self.wildcard_records.add(parent)
            return
        c = recon.clean(name, self.domain)
        if c:
            lst = self.sources.setdefault(c, [])
            if source not in lst:
                lst.append(source)

    def passive(self) -> None:
        if self.args.no_passive:
            return
        srcs = [s for s in (self.args.sources or ",".join(recon.SUBDOMAIN_SOURCES)).split(",") if s in recon.SUBDOMAIN_SOURCES]
        found, self.errors = recon.passive_subdomains(self.domain, srcs, self.args.source_timeout, core.debug)
        for n, ss in found.items():
            for s in ss:
                self.add(n, s)
        core.info("%s: %d name(s) from %d passive source(s)%s" % (self.domain, len(found), len(srcs) - len(self.errors),
                  (" (failed: %s)" % ", ".join(sorted(self.errors))) if self.errors else ""), self.args.quiet)

    def zone(self) -> None:
        nss = self.res.nameservers(self.domain)
        for ns, ips in nss:
            for ip in ips[:1]:
                if not self.args.no_axfr:
                    recs = recon.axfr(ip, self.domain, self.args.timeout + 5)
                    names = sorted({n for n, t, _ in recs})
                    if names:
                        for n in names:
                            self.add(n, "axfr")
                        self.findings.append(core.Finding(
                            self.domain, 53, "subdomain-axfr", "Zone transfer (AXFR) of %s allowed by %s" % (self.domain, ns), "high",
                            "The name server %s (%s) hands the whole zone to anyone: %d record(s), %d name(s). Every host, including "
                            "internal-only names, is listed." % (ns, ip, len(recs), len(names)),
                            {"nameserver": ns, "ip": ip, "records": len(recs), "names": names[:50]},
                            "Allow zone transfers only to the secondary servers (allow-transfer / zone transfer ACL, ideally with TSIG)."))
                if not self.args.no_nsec:
                    walked = recon.nsec_walk(self.res, self.domain, ip, self.args.max_nsec)
                    if len(walked) >= 2:
                        for n in walked:
                            self.add(n, "nsec")
                        self.findings.append(core.Finding(
                            self.domain, 53, "subdomain-nsec-walk", "Zone %s can be enumerated by NSEC walking" % self.domain, "medium",
                            "The zone is signed with NSEC: following the NSEC chain from %s listed %d name(s)." % (ns, len(walked)),
                            {"nameserver": ns, "names": walked[:50]},
                            "Sign the zone with NSEC3 (with opt-out off and a salt), or use online signing with minimal NSEC "
                            "(black lies / white lies) so the chain cannot be walked."))
                break

    def candidates(self) -> list:
        names = set(self.sources)
        names.add(self.domain)
        if not self.args.no_brute:
            words = WORDS
            if self.args.wordlist:
                words = [w.strip().lower() for w in core.read_lines(self.args.wordlist) if w.strip() and not w.startswith("#")]
            for w in words:
                n = "%s.%s" % (w, self.domain)
                names.add(n)
                self.brute.add(n)
        return sorted(names)

    def wildcard(self, name: str) -> set:
        parent = name.split(".", 1)[1] if name.count(".") > self.domain.count(".") else self.domain
        if parent not in self.wild:
            self.wild[parent] = recon.wildcard_signature(self.res, parent)
            if self.wild[parent]:
                self.findings.append(core.Finding(
                    parent, None, "subdomain-wildcard", "Wildcard DNS on *.%s" % parent, "info",
                    "Any name under %s resolves (to %s); brute-forced names with the same answer were discarded." %
                    (parent, ", ".join(sorted(self.wild[parent])[:4])), {"answers": sorted(self.wild[parent])},
                    "Nothing to fix by itself; wildcard records do make subdomain takeover and phishing look-alikes easier to miss."))
        return self.wild[parent]

    def resolve_all(self, names: list) -> dict:
        import concurrent.futures as cf
        out = {}
        with cf.ThreadPoolExecutor(max_workers=max(1, self.args.concurrency)) as ex:
            for n, c in zip(names, ex.map(self.res.chain, names)):
                out[n] = c
        return out

    def run(self) -> None:
        self.passive()
        self.zone()
        cands = self.candidates()
        core.info("%s: resolving %d candidate name(s)" % (self.domain, len(cands)), self.args.quiet)
        chains = self.resolve_all(cands)
        alive = {}
        for n, c in chains.items():
            known = n in self.sources
            if c["rcode"] == "NOERROR" and (c["a"] or c["cnames"]):
                if not known and self.wildcard(n) and recon.is_wildcard_hit(c, self.wildcard(n)):
                    continue
                if n in self.brute:
                    self.add(n, "brute")
                alive[n] = c
            elif known:
                alive[n] = c          # passive names that no longer resolve: keep (dangling records matter)
        if not self.args.no_permutations:
            seeds = [n for n, c in alive.items() if c["a"] or c["cnames"]][:self.args.max_seeds]
            perms = permutations(seeds, self.domain, PERM_WORDS, self.args.max_permutations)
            core.info("%s: resolving %d permutation(s)" % (self.domain, len(perms)), self.args.quiet)
            for n, c in self.resolve_all(perms).items():
                if c["rcode"] == "NOERROR" and (c["a"] or c["cnames"]) and not recon.is_wildcard_hit(c, self.wildcard(n)):
                    self.add(n, "permutation")
                    alive[n] = c
        webs = {}
        live = [n for n, c in alive.items() if c["a"]]
        if not self.args.no_probe and live:
            import concurrent.futures as cf
            with cf.ThreadPoolExecutor(max_workers=min(32, self.args.concurrency)) as ex:
                webs = dict(zip(live, ex.map(lambda n: probe_web(n, self.args.timeout), live)))
        for n in sorted(alive, key=lambda x: (x.count("."), x)):
            c = alive[n]
            status = "resolves" if c["a"] else ("dangling CNAME" if c["cnames"] and c["rcode"] in ("NXDOMAIN", "SERVFAIL")
                                                else ("cname only" if c["cnames"] else c["rcode"].lower()))
            w = webs.get(n, [])
            self.rows.append({"domain": self.domain, "subdomain": n, "a": c["a"], "aaaa": c["aaaa"], "cname": c["cnames"][-1] if c["cnames"] else "",
                              "cnames": c["cnames"], "rcode": c["rcode"], "status": status, "sources": self.sources.get(n, []),
                              "web": [x for x in w if x.startswith("http")], "web_detail": [x.strip() for x in w if not x.startswith("http")],
                              "host": n})
        self.judge()

    def judge(self) -> None:
        for parent in sorted(self.wildcard_records):
            if parent not in self.wild or not self.wild[parent]:
                self.findings.append(core.Finding(
                    parent, None, "subdomain-wildcard", "Wildcard DNS on *.%s" % parent, "info",
                    "The zone has a wildcard record *.%s: any name under it resolves." % parent, {"record": "*." + parent},
                    "Nothing to fix by itself; wildcard records do make subdomain takeover and phishing look-alikes easier to miss."))
        priv = [(r["subdomain"], [a for a in r["a"] if is_private(a)]) for r in self.rows if any(is_private(a) for a in r["a"])]
        if priv:
            self.findings.append(core.Finding(
                self.domain, None, "subdomain-internal-ip", "%d public name(s) of %s resolve to internal addresses" % (len(priv), self.domain), "low",
                "Public DNS discloses internal addressing and host names: %s" % ", ".join("%s → %s" % (n, ", ".join(a)) for n, a in priv[:8]),
                {"names": dict(priv[:100])}, "Keep internal records in an internal (split-horizon) zone, not in the public one."))
        sens = [r["subdomain"] for r in self.rows if r["a"] and not all(is_private(a) for a in r["a"]) and SENSITIVE.search(r["subdomain"][:-len(self.domain)])]
        if sens:
            self.findings.append(core.Finding(
                self.domain, None, "subdomain-sensitive-exposed", "%d development / admin / infrastructure name(s) resolve publicly" % len(sens), "low",
                "Names that usually belong behind the VPN are in public DNS and resolve to public addresses: %s. Check what each one "
                "serves (WebPosture, ContentHunter)." % ", ".join(sens[:12]), {"names": sens[:200]},
                "Remove the records or restrict the services to the VPN / an allow-list; non-production systems should not be internet-facing."))
        dang = [r for r in self.rows if r["status"] == "dangling CNAME"]
        if dang:
            self.findings.append(core.Finding(
                self.domain, None, "subdomain-dangling-cname", "%d CNAME record(s) of %s point to names that do not exist" % (len(dang), self.domain), "medium",
                "Dangling CNAMEs are the classic subdomain takeover precondition: %s. Run TakeoverCheck on them." %
                ", ".join("%s → %s" % (r["subdomain"], r["cname"]) for r in dang[:8]), {"records": {r["subdomain"]: r["cname"] for r in dang}},
                "Delete CNAME records whose target was decommissioned; claim or remove the target resource."))
        bysrc = {}
        for r in self.rows:
            for s in r["sources"]:
                bysrc[s] = bysrc.get(s, 0) + 1
        self.findings.append(core.Finding(
            self.domain, None, "subdomain-summary", "%d subdomain(s) of %s (%d resolve)" % (len(self.rows), self.domain, sum(1 for r in self.rows if r["a"])),
            "info", "Per source: %s.%s" % (", ".join("%s %d" % kv for kv in sorted(bysrc.items(), key=lambda kv: -kv[1])) or "none",
                                          (" Failed sources: %s." % ", ".join("%s (%s)" % kv for kv in self.errors.items())) if self.errors else ""),
            {"per_source": bysrc, "failed_sources": self.errors}, ""))


async def run(args) -> int:
    web.setup(args)
    res = recon.Resolver(args.resolver and [r for x in args.resolver for r in x.split(",")] or None, args.timeout, 2)
    domains = web.load_domains(args)
    if not domains:
        raise core.TargetError("no domains given")
    report = core.Report("subdomainhunt", __version__, targets=len(domains))
    for d in domains:
        h = Hunt(d, args, res)
        import asyncio
        await asyncio.to_thread(h.run)
        report.results += h.rows
        report.findings += h.findings
    if args.names_out:
        with open(args.names_out, "w", encoding="utf-8") as fh:
            fh.write("\n".join(r["subdomain"] for r in report.results) + "\n")
        core.info("wrote " + args.names_out, args.quiet)
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("subdomainhunt", "Subdomain discovery: certificate transparency, web archives and passive DNS without API keys, "
                         "zone transfer, NSEC walking, DNS brute force and permutations, wildcard filtering, HTTP check.", __version__,
                         epilog="examples:\n  subdomainhunt example.com -o subs.json\n"
                                "  subdomainhunt example.com --no-brute --sources crtsh,certspotter\n"
                                "  subdomainhunt -iL domains.txt -w words.txt --resolver 10.0.0.53 --names-out names.txt\n"
                                "  takeovercheck --from subs.json")
    web.add_web_args(p)
    g = p.add_argument_group("discovery")
    g.add_argument("--sources", help="passive sources, comma-separated (default all: %s)" % ",".join(recon.SUBDOMAIN_SOURCES))
    g.add_argument("--no-passive", action="store_true", help="no third-party sources (DNS only)")
    g.add_argument("--source-timeout", type=float, default=40.0, help="per passive source (default 40 s)")
    g.add_argument("--no-brute", action="store_true", help="skip the DNS brute force")
    g.add_argument("-w", "--wordlist", help="brute-force words (default: %d built in)" % len(WORDS))
    g.add_argument("--no-permutations", action="store_true", help="skip permutations of found names")
    g.add_argument("--max-permutations", type=int, default=3000, help="permutations to resolve (default 3000)")
    g.add_argument("--max-seeds", type=int, default=150, help="found names used for permutations (default 150)")
    g.add_argument("--no-axfr", action="store_true", help="do not try zone transfers")
    g.add_argument("--no-nsec", action="store_true", help="do not walk NSEC records")
    g.add_argument("--max-nsec", type=int, default=2000, help="NSEC records to follow (default 2000)")
    g.add_argument("--no-probe", action="store_true", help="do not check HTTP / HTTPS on resolving names")
    g.add_argument("--names-out", metavar="FILE", help="also write the names, one per line")
    p.set_defaults(concurrency=100, timeout=4.0, no_targets_ok=False)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
