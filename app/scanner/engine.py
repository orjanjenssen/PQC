"""Orkestrering: mål -> tjenester -> prober -> rådata."""
from __future__ import annotations

import ipaddress
import os
import re
import socket
import secrets
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlparse

from . import dnscheck
from .ike import scan_ike
from .ssh import scan_ssh
from .tls import scan_tls
from .util import STARTTLS, is_ip

# port -> (probe, kanal). probe: tls | ssh | ike | en STARTTLS-variant fra util.STARTTLS
PROFILES = {
    "web":   {443: ("tls", "web"), 8443: ("tls", "web"), 4443: ("tls", "web"), 9443: ("tls", "mgmt")},
    "mail":  {25: ("smtp", "mail"), 587: ("smtp", "mail"), 465: ("tls", "mail"), 993: ("tls", "mail"),
              995: ("tls", "mail"), 143: ("imap", "mail"), 110: ("pop3", "mail")},
    "ssh":   {22: ("ssh", "ssh")},
    "vpn":   {500: ("ike", "vpn"), 10443: ("tls", "vpn"), 4433: ("tls", "vpn")},
    "ldap":  {636: ("tls", "ldaps"), 3269: ("tls", "ldaps"), 389: ("ldap", "ldaps"), 2083: ("tls", "ldaps")},
    "db":    {5432: ("postgres", "db"), 3306: ("mysql", "db"), 6380: ("tls", "db"), 27017: ("tls", "db"),
              9200: ("tls", "db"), 9093: ("tls", "db")},
    "iot":   {8883: ("tls", "iot"), 5671: ("tls", "iot"), 802: ("tls", "iot"), 4843: ("tls", "iot")},
    "voip":  {5061: ("tls", "voip"), 5222: ("xmpp", "voip"), 5223: ("tls", "voip")},
    "mgmt":  {830: ("ssh", "mgmt"), 6443: ("tls", "mgmt"), 2376: ("tls", "mgmt"), 2379: ("tls", "mgmt"),
              9339: ("tls", "mgmt"), 57400: ("tls", "mgmt"), 6514: ("tls", "mgmt"), 5986: ("tls", "mgmt")},
    "remote": {3389: ("rdp", "remote")},
    "dns":   {853: ("tls", "dns")},
    "file":  {21: ("ftp", "file"), 990: ("tls", "file")},
}
DEFAULT_PROFILES = ["web", "ssh", "vpn", "mail"]
PORT_DEFAULTS = {p: v for prof in PROFILES.values() for p, v in prof.items()}
PORT_DEFAULTS.update({2222: ("ssh", "ssh"), 4500: ("ike", "vpn")})
CHANNEL_LABEL = {"web": "Web", "mgmt": "Administrasjon", "mail": "E-post", "ssh": "SSH", "vpn": "VPN",
                 "ldaps": "Katalog/AAA", "db": "Database", "iot": "IoT/OT", "voip": "VoIP/samhandling",
                 "remote": "Fjerntilgang", "dns": "DNS", "file": "Filoverføring"}
# URL-skjema -> (standardport, probe, kanal)
SCHEMES = {
    "https": (443, "tls", "web"), "ssh": (22, "ssh", "ssh"), "ike": (500, "ike", "vpn"),
    "smtp": (25, "smtp", "mail"), "submission": (587, "smtp", "mail"), "smtps": (465, "tls", "mail"),
    "imap": (143, "imap", "mail"), "imaps": (993, "tls", "mail"), "pop3": (110, "pop3", "mail"),
    "pop3s": (995, "tls", "mail"), "ldap": (389, "ldap", "ldaps"), "ldaps": (636, "tls", "ldaps"),
    "radsec": (2083, "tls", "ldaps"), "postgres": (5432, "postgres", "db"), "postgresql": (5432, "postgres", "db"),
    "mysql": (3306, "mysql", "db"), "rediss": (6380, "tls", "db"), "mongodb": (27017, "tls", "db"),
    "mqtts": (8883, "tls", "iot"), "amqps": (5671, "tls", "iot"), "sips": (5061, "tls", "voip"),
    "xmpp": (5222, "xmpp", "voip"), "rdp": (3389, "rdp", "remote"), "dot": (853, "tls", "dns"),
    "ftp": (21, "ftp", "file"), "ftps": (990, "tls", "file"), "netconf": (830, "ssh", "mgmt"),
    "syslog-tls": (6514, "tls", "mgmt"), "tls": (443, "tls", "web"),
}

MAX_HOSTS = int(os.environ.get("MAX_HOSTS", "256"))
MAX_SERVICES = int(os.environ.get("MAX_SERVICES", "400"))
WORKERS = int(os.environ.get("SCAN_WORKERS", "24"))
TIMEOUT = float(os.environ.get("SCAN_TIMEOUT", "6"))
# Kartlegging av alle TLS-grupper (issue #8) gir ~20 ekstra forbindelser per TLS-tjeneste.
# auto = bare når skannet har høyst TLS_ENUM_MAX TLS-tjenester. off i miljøet kan ikke overstyres fra API-et.
ENUM_MODES = ("auto", "on", "off")
TLS_ENUM_MAX = int(os.environ.get("TLS_ENUM_MAX", "25"))


def enum_mode_default() -> str:
    m = os.environ.get("TLS_ENUM_GROUPS", "auto").strip().lower()
    return m if m in ENUM_MODES else "auto"


def enum_decision(requested: str | None, n_tls: int) -> bool:
    """Skal alle grupper kartlegges? Administratorens off vinner alltid."""
    env = enum_mode_default()
    if env == "off":
        return False
    mode = requested if requested in ENUM_MODES and requested != "auto" else env
    if mode == "on":
        return True
    if mode == "off":
        return False
    return n_tls <= TLS_ENUM_MAX


# Standard når SCAN_ALLOW mangler: private nett (RFC 1918 + IPv6 ULA). Loopback er bevisst IKKE med (issue #24);
# det må tillates eksplisitt (f.eks. i demoen) siden det når tjenester som bare lytter lokalt, inkludert appen selv.
DEFAULT_ALLOW = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7"


def allowlist():
    raw = os.environ.get("SCAN_ALLOW", DEFAULT_ALLOW)
    return [ipaddress.ip_network(x.strip(), strict=False) for x in raw.split(",") if x.strip()]


def allow_domains() -> list[str]:
    raw = os.environ.get("SCAN_ALLOW_DOMAINS", "")
    return [d.strip().lower().strip(".") for d in raw.split(",") if d.strip()]


def scan_mode() -> str:
    """private (standard): bare SCAN_ALLOW/SCAN_ALLOW_DOMAINS. public: alle offentlige (globale) IP-er."""
    m = os.environ.get("SCAN_MODE", "private").strip().lower()
    return m if m in ("private", "public") else "private"


def policy() -> dict:
    return {"mode": scan_mode(), "allow": [str(n) for n in allowlist()], "allow_domains": allow_domains()}


def _in_domains(name: str | None, domains) -> bool:
    n = (name or "").lower().rstrip(".")
    return bool(n) and any(n == d or n.endswith("." + d) for d in domains)


def check_target(name: str | None, ip: str, nets=None, domains=None, mode=None) -> tuple[bool, str]:
    """Avgjør om ip (løst fra name) kan skannes. Returnerer (ok, grunn).

    1. Eksplisitt i SCAN_ALLOW: alltid tillatt (også loopback/privat).
    2. Ellers må adressen være global (offentlig). Loopback, link-local/metadata (169.254.0.0/16,
       fe80::/10), privat, CGNAT (100.64.0.0/10), multicast og reserverte nett avvises alltid.
    3. Global adresse tillates hvis SCAN_MODE=public, eller hvis navnet ligger under SCAN_ALLOW_DOMAINS.
    """
    nets = allowlist() if nets is None else nets
    domains = allow_domains() if domains is None else domains
    mode = mode or scan_mode()
    a = ipaddress.ip_address(ip.split("%")[0])
    if any(a in n for n in nets if n.version == a.version):
        return True, "SCAN_ALLOW"
    if not a.is_global or a.is_multicast:
        return False, "utenfor SCAN_ALLOW (ikke-offentlig adresse)"
    if mode == "public":
        return True, "SCAN_MODE=public"
    if _in_domains(name, domains):
        return True, "SCAN_ALLOW_DOMAINS"
    return False, "utenfor SCAN_ALLOW"


def allowed(ip: str, nets) -> bool:
    """Bakoverkompatibel: bare CIDR-allowlisten."""
    a = ipaddress.ip_address(ip)
    return any(a in n for n in nets if n.version == a.version)


PROBES = ("tls", "ssh", "ike", "smtp", "imap", "pop3", "ftp", "ldap", "xmpp", "postgres", "mysql", "rdp")
PORT_RE = re.compile(r"^(\d+)(?:/(" + "|".join(PROBES) + r"))?$")


def parse_extra_ports(s: str) -> dict:
    out = {}
    for tok in re.split(r"[,\s]+", s or ""):
        m = PORT_RE.match(tok.strip())
        if m:
            p = int(m.group(1))
            if m.group(2):
                kind = m.group(2)
                chan = PORT_DEFAULTS.get(p, (None, None))[1] if PORT_DEFAULTS.get(p, ("",))[0] == kind else None
                out[p] = (kind, chan or {"ssh": "ssh", "ike": "vpn", "smtp": "mail", "imap": "mail", "pop3": "mail",
                                         "ldap": "ldaps", "postgres": "db", "mysql": "db", "xmpp": "voip",
                                         "rdp": "remote", "ftp": "file"}.get(kind, "web"))
            else:
                out[p] = PORT_DEFAULTS.get(p, ("tls", "web"))
    return out


def build_targets(text: str, profiles: list[str], extra_ports: str, discover: bool, log) -> tuple[list[dict], dict]:
    """Returnerer (tjenesteliste, domeneinfo)."""
    nets = allowlist()
    res = dnscheck.resolver()
    ports = {}
    for p in profiles or DEFAULT_PROFILES:
        ports.update(PROFILES.get(p, {}))
    ports.update(parse_extra_ports(extra_ports))

    hosts = []        # (navn, ip, portmap, rolle)
    domains = set()
    skipped = []
    for tok in re.split(r"[\s,;]+", text.strip()):
        if not tok:
            continue
        explicit = None
        if "://" in tok:
            u = urlparse(tok)
            name = u.hostname
            dport, probe, chan = SCHEMES.get(u.scheme, (443, "tls", "web"))
            p = u.port or dport
            explicit = {p: (probe, chan)}
        elif "/" in tok:
            try:
                net = ipaddress.ip_network(tok, strict=False)
            except ValueError:
                skipped.append(f"{tok}: ugyldig nett"); continue
            if net.num_addresses > MAX_HOSTS + 2:
                skipped.append(f"{tok}: større enn MAX_HOSTS ({MAX_HOSTS})"); continue
            for ip in (net.hosts() if net.num_addresses > 2 else net):
                hosts.append((str(ip), str(ip), ports, None, False))
            continue
        elif tok.count(":") == 1 and not tok.startswith("["):
            name, p = tok.split(":")
            p = int(p)
            explicit = {p: ports.get(p) or PORT_DEFAULTS.get(p, ("tls", "web"))}
        else:
            name = tok.strip("[]")
        if is_ip(name):
            hosts.append((name, name, explicit or ports, None, bool(explicit)))
            continue
        name = name.lower().rstrip(".")
        if discover and not explicit:
            domains.add(name)
            log(f"Oppdager navn under {name} …")
            found = dnscheck.discover(name, res)
            if not found:
                skipped.append(f"{name}: ingen navn funnet i DNS")
            for n, info in found.items():
                for ip in info["ips"][:2]:
                    hosts.append((n, ip, ports, info["role"], False))
        else:
            ips = dnscheck.resolve_host(name, res)
            if not ips:
                skipped.append(f"{name}: løses ikke i DNS")
            for ip in ips[:2]:
                hosts.append((name, ip, explicit or ports, None, bool(explicit)))

    # allowlist/policy + dedup. Navn er allerede løst til IP; probene bruker IP-en,
    # så en DNS-endring mellom sjekk og probe (rebinding) gir ikke tilgang til andre adresser.
    # Eget navn: «domains» over er domenene som ble oppgitt for oppdagelse (DNSSEC/DKIM-sjekk),
    # ikke tillatelseslisten. Tidligere ble de blandet, så DNS-sjekken gikk mot SCAN_ALLOW_DOMAINS.
    allow_doms, mode = allow_domains(), scan_mode()
    seen, final = set(), []
    for name, ip, pm, role, expl in hosts:
        try:
            ok, why = check_target(name, ip, nets, allow_doms, mode)
        except ValueError:
            ok, why = False, "ugyldig adresse"
        if not ok:
            skipped.append(f"{name} ({ip}): {why}")
            continue
        if (name, ip) in seen:
            continue
        seen.add((name, ip))
        final.append((name, ip, pm, role, expl))
        if len(final) >= MAX_HOSTS:
            skipped.append(f"stoppet ved MAX_HOSTS={MAX_HOSTS}")
            break

    services = []
    for name, ip, pm, role, expl in final:
        for port, (probe, channel) in pm.items():
            if role == "mail" and channel == "web" and port not in (443,):
                continue
            services.append({"host": name, "ip": ip, "port": port, "probe": probe, "channel": channel,
                             "transport": "udp" if probe == "ike" else "tcp", "explicit": expl})
    dinfo = {"domains": sorted(domains), "skipped": skipped}
    return services, dinfo


ACCEPT_ALL_MIN = 4  # minst så mange åpne TCP-porter før vi sjekker om verten godtar alt


def _accept_all_hosts(svcs) -> set[str]:
    """IP-er der to tilfeldige, lite brukte høye porter også er «åpne»."""
    counts = {}
    for s in svcs:
        if s["transport"] == "tcp":
            counts[s["ip"]] = counts.get(s["ip"], 0) + 1
    cand = [ip for ip, n in counts.items() if n >= ACCEPT_ALL_MIN]
    out = set()
    rnd = secrets.SystemRandom()
    with ThreadPoolExecutor(max_workers=16) as ex:
        futs = {ex.submit(lambda ip: all(tcp_open(ip, rnd.randint(40000, 64999)) for _ in range(2)), ip): ip
                for ip in cand}
        for f in as_completed(futs):
            if f.result():
                out.add(futs[f])
    return out


def tcp_open(ip, port, timeout=1.5) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def run_probe(svc: dict, enum_groups: bool = False) -> dict:
    t0 = time.time()
    host, ip, port = svc["host"], svc["ip"], svc["port"]
    sni = host if not is_ip(host) else None
    try:
        if svc["probe"] == "tls":
            r = scan_tls(ip, port, sni=sni, timeout=TIMEOUT, enum_groups=enum_groups)
        elif svc["probe"] in STARTTLS:
            r = scan_tls(ip, port, sni=sni, timeout=TIMEOUT + 4, starttls=svc["probe"], enum_groups=enum_groups)
        elif svc["probe"] == "ssh":
            r = scan_ssh(ip, port, timeout=TIMEOUT)
        elif svc["probe"] == "ike":
            r = scan_ike(ip, port, timeout=min(TIMEOUT, 3))
        else:
            r = {"kex_state": "unverifiable", "errors": ["ukjent probe"]}
    except Exception as e:  # noqa: BLE001
        r = {"kex_state": "unverifiable", "errors": [f"{e.__class__.__name__}: {e}"]}
    r["elapsed_ms"] = int((time.time() - t0) * 1000)
    return {**svc, **r}


def run_scan(text: str, profiles: list[str], extra_ports: str, discover: bool, progress,
             enum_groups: str | None = None) -> dict:
    """progress(fase, ferdig, totalt, melding)"""
    started = time.time()
    logs = []

    def log(m):
        logs.append(m)
        progress("discover", 0, 1, m)

    services, dinfo = build_targets(text, profiles, extra_ports, discover, log)
    progress("ports", 0, len(services), f"Sjekker {len(services)} host/port-kombinasjoner")

    # Portsjekk (TCP); UDP/500 går rett til IKE-proben
    open_svcs = []
    done = 0
    with ThreadPoolExecutor(max_workers=64) as ex:
        futs = {}
        for s in services:
            if s["transport"] == "udp":
                open_svcs.append(s)
            else:
                futs[ex.submit(tcp_open, s["ip"], s["port"])] = s
        for f in as_completed(futs):
            done += 1
            if f.result():
                open_svcs.append(futs[f])
            if done % 20 == 0:
                progress("ports", done, len(futs), f"{len(open_svcs)} åpne så langt")
    open_svcs = open_svcs[:MAX_SERVICES]

    # Verter som godtar TCP på alle porter (DDoS-vern, tarpit, SYN-proxy) gir mange «åpne» porter som
    # ikke svarer. Sjekk to tilfeldige høye porter; er begge åpne, merkes vertens tjenester accept_all,
    # og de som ikke svarer på proben, utelates etterpå i stedet for å telle som «ikke verifiserbar».
    accept_all = _accept_all_hosts(open_svcs)
    for s in open_svcs:
        if s["ip"] in accept_all:
            s["accept_all"] = True

    results = []
    n_tls = sum(1 for s in open_svcs if s["probe"] == "tls" or s["probe"] in STARTTLS)
    enum = enum_decision(enum_groups, n_tls)
    if n_tls:
        log(f"TLS-gruppekartlegging: {'på' if enum else 'av'} ({n_tls} TLS-tjenester)")
    progress("probe", 0, len(open_svcs), f"Håndtrykk mot {len(open_svcs)} tjenester")
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        futs = [ex.submit(run_probe, s, enum) for s in open_svcs]
        for i, f in enumerate(as_completed(futs), 1):
            r = f.result()
            # IKE uten svar på UDP er sannsynligvis ingen VPN – ta bare med hvis noe svarte
            if r["probe"] == "ike" and r.get("kex_state") == "unverifiable" and not r.get("notifies"):
                r["_silent"] = True
            results.append(r)
            progress("probe", i, len(futs), f'{r["host"]}:{r["port"]} → {r.get("kex_state")}')

    # Stille IKE-mål tas bare med når de var eksplisitt oppgitt (host:500)
    results = [r for r in results if not r.get("_silent") or r.get("explicit")]

    # Stille porter på verter som godtar alt, utelates (eksplisitt oppgitte porter beholdes)
    dropped = {}
    kept = []
    for r in results:
        if (r.get("accept_all") and r.get("kex_state") == "unverifiable" and not r.get("no_tls")
                and not r.get("explicit")):
            dropped.setdefault((r["host"], r["ip"]), []).append(r["port"])
            continue
        kept.append(r)
    results = kept
    for (host, ip), ports in dropped.items():
        dinfo["skipped"].append(f"{host} ({ip}): godtar TCP på alle porter (mulig DDoS-vern/SYN-proxy) – "
                                f"{len(ports)} porter uten svar utelatt: {', '.join(map(str, sorted(ports)))}")

    progress("dns", 0, 1, "Leser DNSSEC og DKIM")
    domain_info = {"skipped": dinfo["skipped"], "domains": {}}
    for d in dinfo["domains"]:
        try:
            domain_info["domains"][d] = {"dnssec": dnscheck.dnssec(d), "dkim": dnscheck.dkim(d)}
        except Exception as e:  # noqa: BLE001
            domain_info["domains"][d] = {"error": str(e)}

    for i, r in enumerate(sorted(results, key=lambda x: (x["host"], x["port"]))):
        r["id"] = f"S{i + 1:03d}"
    results.sort(key=lambda x: x["id"])
    return {"services": results, "domain_info": domain_info, "log": logs, "enum_groups": enum,
            "candidates": len(services), "duration_s": round(time.time() - started, 1)}
