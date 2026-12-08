"""DNS: oppslag av underdomener/MX, DNSSEC-algoritmer og DKIM-nøkler."""
from __future__ import annotations

import base64
import os

import dns.resolver
import dns.rdatatype
from cryptography.hazmat.primitives.serialization import load_der_public_key

SUBDOMAINS = [
    "www", "mail", "smtp", "mx", "webmail", "owa", "autodiscover", "vpn", "remote", "ra", "anyconnect",
    "portal", "api", "sso", "adfs", "sts", "login", "auth", "intranet", "extranet", "citrix", "gw",
    "gateway", "fw", "ftp", "sftp", "git", "jira", "confluence", "wiki", "teams", "sip", "lync",
    "ldap", "dc", "ise", "dnac", "catalyst", "vmanage", "netbox", "ipam", "grafana", "monitor",
]
DKIM_SELECTORS = ["selector1", "selector2", "default", "google", "k1", "k2", "s1", "s2", "dkim",
                  "mail", "smtp", "mxvault", "everlytickey1", "everlytickey2", "key1", "key2"]
DNSSEC_ALGS = {1: "RSAMD5", 3: "DSA", 5: "RSASHA1", 6: "DSA-NSEC3", 7: "RSASHA1-NSEC3", 8: "RSASHA256",
               10: "RSASHA512", 13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448"}


def resolver() -> dns.resolver.Resolver:
    r = dns.resolver.Resolver()
    servers = os.environ.get("DNS_SERVERS", "").strip()
    if servers:
        r.nameservers = [s.strip() for s in servers.split(",") if s.strip()]
    r.lifetime = 4.0
    r.timeout = 2.0
    return r


def _q(res, name, rtype):
    try:
        return list(res.resolve(name, rtype))
    except Exception:
        return []


def resolve_host(name: str, res=None) -> list[str]:
    res = res or resolver()
    ips = [a.address for a in _q(res, name, "A")]
    ips += [a.address for a in _q(res, name, "AAAA")]
    if not ips:  # fall tilbake til systemets resolver (hosts-fil, mDNS osv.)
        import socket
        try:
            ips = sorted({ai[4][0] for ai in socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)})
        except OSError:
            ips = []
    return ips


def discover(domain: str, res=None, max_names: int = 60) -> dict:
    """Finn navn under domenet via ordliste + MX. Returnerer {navn: {ips, role}}."""
    res = res or resolver()
    found = {}
    for name in [domain] + [f"{s}.{domain}" for s in SUBDOMAINS]:
        ips = resolve_host(name, res)
        if ips:
            found[name] = {"ips": ips, "role": "web"}
        if len(found) >= max_names:
            break
    for mx in sorted(_q(res, domain, "MX"), key=lambda m: m.preference):
        host = str(mx.exchange).rstrip(".")
        ips = resolve_host(host, res)
        if ips:
            found.setdefault(host, {"ips": ips, "role": "mail"})["role"] = "mail"
    return found


def dnssec(domain: str, res=None) -> dict:
    res = res or resolver()
    keys = _q(res, domain, "DNSKEY")
    if not keys:
        return {"signed": False, "algorithms": []}
    algs = sorted({k.algorithm for k in keys})
    return {"signed": True, "algorithms": [DNSSEC_ALGS.get(int(a), str(int(a))) for a in algs],
            "alg_ids": [int(a) for a in algs]}


def dkim(domain: str, res=None, selectors=None) -> list[dict]:
    res = res or resolver()
    out = []
    for sel in selectors or DKIM_SELECTORS:
        name = f"{sel}._domainkey.{domain}"
        recs = _q(res, name, "TXT")
        if not recs:
            # Microsoft 365 bruker CNAME -> følg den
            cn = _q(res, name, "CNAME")
            if cn:
                recs = _q(res, str(cn[0].target), "TXT")
        for r in recs:
            txt = b"".join(r.strings).decode("ascii", "replace")
            if "p=" not in txt:
                continue
            tags = dict(p.strip().split("=", 1) for p in txt.split(";") if "=" in p)
            p = tags.get("p", "").replace(" ", "")
            entry = {"selector": sel, "k": tags.get("k", "rsa")}
            if not p:
                entry["revoked"] = True
            else:
                try:
                    key = load_der_public_key(base64.b64decode(p + "=" * (-len(p) % 4)))
                    entry["bits"] = getattr(key, "key_size", 256)
                except Exception:
                    entry["bits"] = None
            out.append(entry)
    return out
