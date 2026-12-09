"""Risikoscore (100 = høyest risiko), funn og tiltaksplan."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import date, timedelta

from . import findings as FD
from . import vendors

WEIGHTS = {"hygiene": 0.21, "hndl": 0.40, "trust": 0.13, "agility": 0.13, "vendor": 0.13}
L = {
    "nb": {
        "dim": {"hygiene": "Dagens kryptohygiene", "hndl": "Høst nå, dekrypter senere", "trust": "Tillitsankre (PKI)",
                "agility": "Kryptosmidighet", "vendor": "Leverandør og tredjepart"},
        "help": {"hygiene": "Utdatert TLS, svake nøkler, SSH/IKE-algoritmer og DKIM du kan fikse i dag.",
                 "hndl": "Hvilke langlivede kanaler som fortsatt bare bruker klassisk nøkkelutveksling.",
                 "trust": "Hvordan CA-er, sertifikater og vertsnøkler tåler et algoritmebytte.",
                 "agility": "Om fornyelse er automatisert, slik at et nøkkelbytte tar dager, ikke måneder.",
                 "vendor": "Hvor PQ-støtten avhenger av leverandørens fastvare og veikart."},
        "band": {"low": "Lav risiko", "medium": "Middels risiko", "elevated": "Forhøyet risiko", "high": "Høy risiko"},
        "unknown_vendor": "Ukjent/egen",
    },
    "en": {
        "dim": {"hygiene": "Current crypto hygiene", "hndl": "Harvest now, decrypt later", "trust": "Trust anchors (PKI)",
                "agility": "Crypto agility", "vendor": "Vendor and third party"},
        "help": {"hygiene": "Outdated TLS, weak keys, SSH/IKE algorithms and DKIM you can fix today.",
                 "hndl": "Which long-lived channels still use classical key exchange only.",
                 "trust": "How CAs, certificates and host keys cope with an algorithm change.",
                 "agility": "Whether renewal is automated so a key change takes days, not months.",
                 "vendor": "Where PQ support depends on vendor firmware and roadmaps."},
        "band": {"low": "Low risk", "medium": "Medium risk", "elevated": "Elevated risk", "high": "High risk"},
        "unknown_vendor": "Unknown/own",
    },
}


def _l(lang: str) -> dict:
    return L.get(lang, L["nb"])


# Kanalverdi i «høst nå, dekrypter senere»: hvor lenge dataene typisk må være hemmelige
CHANNEL_VALUE = {"vpn": 3.0, "db": 2.8, "ssh": 2.5, "remote": 2.5, "ldaps": 2.2, "mgmt": 2.2, "iot": 2.2,
                 "voip": 2.0, "mail": 2.0, "file": 1.8, "dns": 1.5, "web": 1.5}
CHANNEL_ORDER = ["vpn", "db", "ssh", "remote", "ldaps", "mgmt", "iot", "voip", "mail", "file", "dns", "web"]
KEX_RISK = {"hybrid": 0, "pq": 0, "draft": 55, "classical": 100, "unverifiable": 60}


def band(score: float, lang: str = "nb") -> dict:
    s = round(score)
    key = "low" if s < 25 else "medium" if s < 50 else "elevated" if s < 70 else "high"
    return {"key": key, "label": _l(lang)["band"][key]}


def _is_tls(s: dict) -> bool:
    return s.get("protocol") == "tls" or s.get("probe") in ("tls", "smtp")


def _hay(s: dict) -> str:
    return " ".join([s.get("banner", "") or "", s.get("server_header", "") or ""] +
                    [f'{c.get("subject","")} {c.get("issuer","")}' for c in s.get("chain", [])])


def _vendor(s: dict) -> str | None:
    """Leverandør/plattform (ikke egen programvarestakk som OpenSSH/nginx)."""
    if s.get("vendor") and not vendors.own_stack(s["vendor"]):
        return s["vendor"]
    v = vendors.detect(_hay(s))
    if v:
        return v[0]
    if s.get("probe") == "ike":
        return "VPN-gateway"
    return None


def _own_stack(s: dict) -> bool:
    return bool(vendors.own_stack(f'{s.get("banner","")} {s.get("server_header","") or ""}'))


def _key_trust(key: dict) -> int:
    t, b = key.get("type"), key.get("bits", 0)
    if t == "ML-DSA":
        return 5
    if t == "RSA":
        return 90 if b < 2048 else 60 if b < 3072 else 50
    if t in ("ECDSA", "Ed25519", "Ed448"):
        return 45
    if t == "DSA":
        return 95
    return 55


# --------------------------------------------------------------------------
def analyze(scan: dict, scan_date: date | None = None, lang: str = "nb") -> dict:
    services = scan["services"]
    dinfo = scan.get("domain_info", {})
    today = scan_date or date.today()
    issues = defaultdict(list)  # nøkkel -> [service-id]
    per = {}

    for s in services:
        sid = s["id"]
        h = [0]
        st = s.get("kex_state", "unverifiable")
        s["vendor_detected"] = _vendor(s)
        if _is_tls(s):
            v = s.get("versions", {})
            if v.get("SSLv3"):
                h.append(100); issues["sslv3"].append(sid)
            if v.get("TLS 1.0") or v.get("TLS 1.1"):
                h.append(70); issues["legacy_tls"].append(sid)
            if v and not v.get("TLS 1.3") and st != "unverifiable":
                h.append(25); issues["no_tls13"].append(sid)
            if s.get("weak_ciphers"):
                h.append(85); issues["weak_cipher"].append(sid)
            if s.get("rsa_kx"):
                h.append(55); issues["rsa_kx"].append(sid)
            chain = s.get("chain", [])
            if chain:
                leaf = chain[0]
                if leaf["key"]["type"] == "RSA" and leaf["key"]["bits"] < 2048:
                    h.append(90); issues["weak_rsa"].append(sid)
                if leaf["sig_hash"] in ("sha1", "md5"):
                    h.append(60); issues["sha1_cert"].append(sid)
                if leaf["expired"]:
                    h.append(50); issues["expired"].append(sid)
                elif 0 <= leaf["days_left"] < 30:
                    issues["expiring"].append(sid)
                if leaf["self_signed"]:
                    h.append(20); issues["self_signed"].append(sid)
                if leaf["lifetime_days"] > 398:
                    issues["long_lifetime"].append(sid)
        elif s["probe"] == "ssh":
            if s.get("weak_kex"):
                h.append(70); issues["ssh_weak_kex"].append(sid)
            if s.get("weak_enc"):
                h.append(75); issues["ssh_weak_enc"].append(sid)
            if s.get("cbc_enc") or s.get("weak_mac"):
                h.append(35); issues["ssh_cbc_mac"].append(sid)
            if s.get("weak_hostkey"):
                h.append(40 if all("ssh-rsa" in x for x in s["weak_hostkey"]) else 80); issues["ssh_hostkey_alg"].append(sid)
            for k in s.get("hostkeys", []):
                if k["type"] == "ssh-rsa" and k["bits"] < 2048:
                    h.append(90); issues["weak_rsa"].append(sid); break
        elif s["probe"] == "ike":
            if s.get("weak_accepted"):
                h.append(85); issues["ike_weak"].append(sid)
            if st == "classical" and not s.get("intermediate"):
                issues["ike_no_intermediate"].append(sid)
        if st == "draft":
            issues["draft_kyber"].append(sid)
        if st == "unverifiable":
            issues["unverifiable"].append(sid)
        elif st in ("hybrid", "pq"):
            issues["hybrid_ok"].append(sid)
        else:
            issues["no_hybrid_high" if s["channel"] != "web" else "no_hybrid_web"].append(sid)

        hygiene = max(h)
        hndl = KEX_RISK.get(st, 60)

        # Tillitsankre
        trust = None
        if s.get("chain"):
            vals = [_key_trust(c["key"]) for c in s["chain"]]
            trust = max(vals)
            ca = s["chain"][-1]
            if ca.get("lifetime_days", 0) > 3650 and ca["key"]["type"] != "ML-DSA":
                trust = min(100, trust + 10)
        elif s.get("hostkeys"):
            trust = max(_key_trust({"type": "RSA" if k["type"] == "ssh-rsa" else "ECDSA", "bits": k["bits"]})
                        for k in s["hostkeys"])
        elif s["probe"] == "ssh" and s.get("hostkey"):
            trust = 50

        # Smidighet
        agility = None
        if _is_tls(s) and s.get("chain"):
            lt = s["chain"][0]["lifetime_days"]
            agility = 15 if lt <= 100 else 30 if lt <= 200 else 45 if lt <= 398 else 65 if lt <= 825 else 85
            if not s.get("versions", {}).get("TLS 1.3"):
                agility += 15
        elif s["probe"] == "ssh" and s.get("kex"):
            modern = any(a.startswith(("curve25519", "ecdh-sha2", "mlkem", "sntrup")) for a in s["kex"])
            agility = 30 if modern else 70
        elif s["probe"] == "ike" and s.get("chosen"):
            agility = 35 if s["chosen"]["encr"] and "GCM" in s["chosen"]["encr"] else 50
            if s.get("intermediate"):
                agility -= 15
        if agility is not None and st in ("hybrid", "pq"):
            agility = max(5, agility - 25)

        # Leverandør
        vend = s["vendor_detected"]
        if st in ("hybrid", "pq"):
            vendor = 15 if vend else 5
        elif vend:
            vendor = 75
        elif _own_stack(s):
            vendor = 35
        else:
            vendor = 50

        per[sid] = {"hygiene": hygiene, "hndl": hndl, "trust": trust, "agility": agility, "vendor": vendor}
        s["scores"] = per[sid]

    # Domenenivå (DKIM / DNSSEC)
    dom_h, dom_t = [], []
    for d, info in dinfo.get("domains", {}).items():
        for k in info.get("dkim", []):
            if k.get("bits") and k["bits"] < 2048 and k.get("k", "rsa") == "rsa":
                dom_h.append(80); issues["dkim_1024"].append(f"{k['selector']}._domainkey.{d} ({k['bits']} bit)")
        ds = info.get("dnssec", {})
        if ds.get("signed"):
            if any(a in (5, 7, 1, 3, 6) for a in ds.get("alg_ids", [])):
                dom_h.append(70); issues["dnssec_sha1"].append(d)
            dom_t.append(60 if any(a in (8, 10) for a in ds["alg_ids"]) else 45)

    def mean(xs):
        xs = [x for x in xs if x is not None]
        return sum(xs) / len(xs) if xs else None

    dims = {}
    hyg = [p["hygiene"] for p in per.values()] + dom_h
    dims["hygiene"] = round(0.6 * mean(hyg) + 0.4 * max(hyg)) if hyg else 0
    if services:
        num = sum(per[s["id"]]["hndl"] * CHANNEL_VALUE.get(s["channel"], 1.5) for s in services)
        den = sum(CHANNEL_VALUE.get(s["channel"], 1.5) for s in services)
        dims["hndl"] = round(num / den)
    else:
        dims["hndl"] = 0
    dims["trust"] = round(mean([p["trust"] for p in per.values()] + dom_t) or 0)
    dims["agility"] = round(mean([p["agility"] for p in per.values()]) or 0)
    dims["vendor"] = round(mean([p["vendor"] for p in per.values()]) or 0)
    total = round(sum(dims[k] * w for k, w in WEIGHTS.items())) if services else 0

    findings = build_findings(issues, services, lang)
    counts = Counter(s.get("kex_state", "unverifiable") for s in services)
    T = _l(lang)
    return {
        "lang": lang if lang in L else "nb",
        "score": total, "band": band(total, lang),
        "dimensions": [{"key": k, "label": T["dim"][k], "help": T["help"][k], "score": dims[k],
                        "weight": int(WEIGHTS[k] * 100), "band": band(dims[k], lang)} for k in WEIGHTS],
        "kex_counts": {"hybrid": counts["hybrid"] + counts["pq"], "classical": counts["classical"],
                       "draft": counts["draft"], "unverifiable": counts["unverifiable"]},
        "findings": findings,
        "matrix": matrix(services),
        "inventory": inventory(services, dinfo, lang),
        "plan": plan(findings, today, lang),
        "unverifiable": unverifiable(services, dinfo, lang),
        "deadlines": DEADLINES.get(lang, DEADLINES["nb"]),
    }


# -------------------------------------------------------------- funn
ORDER = {"vuln": 0, "transition": 1, "info": 2, "good": 3}
SEV = {"high": 0, "medium": 1, "low": 2}


def build_findings(issues, services, lang: str = "nb") -> list[dict]:
    out = []
    for key, items in issues.items():
        if not items or key not in FD.META:
            continue
        kind, sev, bucket, examples = FD.META[key]
        title, desc, fix = FD.text(key, lang)
        ex = [{"platform": p, "config": c} for p, c in examples]
        cisco = next((c for p, c in examples if p.startswith("Cisco")), None)  # bakoverkompatibelt felt
        out.append({"key": key, "kind": kind, "severity": sev, "title": title, "detail": desc,
                    "fix": fix, "examples": ex, "cisco": cisco, "bucket": bucket,
                    "targets": sorted(set(items)), "count": len(set(items))})
    out.sort(key=lambda f: (ORDER[f["kind"]], SEV[f["severity"]], -f["count"]))
    for i, f in enumerate(out, 1):
        f["id"] = f"F{i}"
    return out


def matrix(services) -> dict:
    states = ["hybrid", "classical", "draft", "unverifiable"]
    chans = [c for c in CHANNEL_ORDER if any(s["channel"] == c for s in services)]
    chans += sorted({s["channel"] for s in services} - set(chans))
    grid = {c: {st: 0 for st in states} for c in chans}
    for s in services:
        st = "hybrid" if s.get("kex_state") == "pq" else s.get("kex_state", "unverifiable")
        grid[s["channel"]][st] += 1
    return {"channels": chans, "states": states, "grid": grid}


def inventory(services, dinfo, lang: str = "nb") -> dict:
    inv = {k: Counter() for k in ("tls_versions", "kex_groups", "cert_keys", "sig_hash", "ssh_kex", "ssh_hostkeys",
                                  "ike", "vendors", "lifetimes")}
    for s in services:
        if s.get("kex_group"):
            inv["kex_groups"][s["kex_group"]] += 1
        for v, ok in s.get("versions", {}).items():
            if ok:
                inv["tls_versions"][v] += 1
        if s.get("chain"):
            leaf = s["chain"][0]
            inv["cert_keys"][leaf["key"]["label"]] += 1
            inv["sig_hash"][leaf["sig_hash"]] += 1
            lt = leaf["lifetime_days"]
            inv["lifetimes"]["≤ 100 d" if lt <= 100 else "≤ 398 d" if lt <= 398 else "≤ 825 d" if lt <= 825 else "> 825 d"] += 1
        for a in s.get("kex", []):
            if not a.startswith(("ext-info-", "kex-strict-")):
                inv["ssh_kex"][a] += 1
        for k in s.get("hostkeys", []):
            inv["ssh_hostkeys"][f'{k["type"]} {k["bits"]}'] += 1
        if s.get("chosen"):
            inv["ike"][f'{s["chosen"]["encr"]} / {s["chosen"]["dh"]}' + (f' + {s["chosen"]["addke"]}' if s["chosen"]["addke"] else "")] += 1
        inv["vendors"][s.get("vendor_detected") or _l(lang)["unknown_vendor"]] += 1
    out = {k: v.most_common(12) for k, v in inv.items()}
    out["domains"] = dinfo.get("domains", {})
    return out


DEADLINES = {
    "nb": [
        {"when": "Nå", "who": "NSM (Norge)", "what": "Start overgangen til kvantesikker kryptografi umiddelbart; nasjonalt veikart er varslet."},
        {"when": "2026", "who": "NSA (PP-26-4956)", "what": "Inventar, TLS 1.3, PQC-CA, oppgraderinger og mitigeringsplan for det som ikke kan oppgraderes."},
        {"when": "2026", "who": "EU (koordinert PQC-veikart)", "what": "Alle medlemsland skal ha startet overgangen og laget nasjonale planer innen utgangen av 2026."},
        {"when": "2030", "who": "EU", "what": "Høyrisiko-bruk (kritisk infrastruktur) skal være over på PQC innen utgangen av 2030."},
        {"when": "2030", "who": "NSA CNSA 2.0", "what": "Nettverksutstyr (VPN, rutere) skal bruke CNSA 2.0 eksklusivt; foretrukket fra 2026."},
        {"when": "2033", "who": "NSA CNSA 2.0", "what": "Webservere/nettlesere og sky: eksklusivt CNSA 2.0."},
        {"when": "2035", "who": "EU / NIST", "what": "Så mange systemer som mulig PQ; NIST faser ut RSA/ECC (IR 8547)."},
    ],
    "en": [
        {"when": "Now", "who": "NSM (Norway)", "what": "Start the move to quantum-safe cryptography immediately; a national roadmap is announced."},
        {"when": "2026", "who": "NSA (PP-26-4956)", "what": "Inventory, TLS 1.3, PQC CAs, upgrades and a mitigation plan for what cannot be upgraded."},
        {"when": "2026", "who": "EU (coordinated PQC roadmap)", "what": "All member states start the transition and have national plans by end of 2026."},
        {"when": "2030", "who": "EU", "what": "High-risk use cases (critical infrastructure) on PQC by end of 2030."},
        {"when": "2030", "who": "NSA CNSA 2.0", "what": "Networking equipment (VPN, routers) exclusively CNSA 2.0; preferred from 2026."},
        {"when": "2033", "who": "NSA CNSA 2.0", "what": "Web servers/browsers and cloud: exclusively CNSA 2.0."},
        {"when": "2035", "who": "EU / NIST", "what": "As many systems as feasible on PQ; NIST deprecates RSA/ECC (IR 8547)."},
    ],
}

BASELINE = {
    "nb": {30: ["Eksporter kryptoinventaret fra denne rapporten og registrer det som sak i sakssystemet (ITSM)."],
           90: ["Lag oppgraderingsplan for VPN-, ruter-, brannmur- og IoT-plattformer til versjoner med ML-KEM."],
           365: ["Plan for ML-DSA i intern PKI (CA-hierarki, HSM, klientstøtte).",
                 "Gå fra «optional» til «required» PQ på kanaler der alle motparter støtter det."]},
    "en": {30: ["Export the crypto inventory from this report and register it as a ticket in your ITSM system."],
           90: ["Plan upgrades of VPN, router, firewall and IoT platforms to versions with ML-KEM."],
           365: ["Plan ML-DSA in the internal PKI (CA hierarchy, HSM, client support).",
                 "Move from optional to required PQ on channels where all peers support it."]},
}


def plan(findings, today: date, lang: str = "nb") -> list[dict]:
    buckets = {30: [], 90: [], 365: []}
    for f in findings:
        if f["kind"] == "good":
            continue
        buckets[f["bucket"]].append({"id": f["id"], "title": f["title"], "fix": f["fix"], "count": f["count"]})
    base = BASELINE.get(lang, BASELINE["nb"])
    return [{"days": d, "due": (today + timedelta(days=d)).isoformat(), "items": buckets[d], "baseline": base[d]}
            for d in (30, 90, 365)]


UNVERIFIABLE = {
    "nb": [
        ("Øst-vest-trafikk og interne integrasjoner", "Pakkefangst/flytlogger, applikasjonskonfigurasjon"),
        ("Site-to-site-VPN med IKEv1 eller leverandørspesifikke tunneler", "Brannmur- og VPN-konfigurasjon"),
        ("WireGuard, QUIC/HTTP3, CoAP/DTLS", "Svarer ikke på ukjente håndtrykk; sjekk versjon og konfigurasjon"),
        ("RADIUS/TACACS+, SNMPv3, syslog uten TLS", "AAA- og nettverkskonfigurasjon"),
        ("MACsec, Wi-Fi (WPA3), Bluetooth og WAN-kryptering (SD-WAN)", "Nettverkskontroller / SD-WAN-styring"),
        ("Klientsiden (nettlesere, VPN-klienter, Java/.NET, IoT-fastvare)", "Versjonsinventar via MDM/endepunktstyring"),
        ("Lagrede data, sikkerhetskopier og arkiv", "Krypteringsnøkler og algoritmer i lagrings-/backup-løsning"),
        ("Intern PKI, HSM og kode-/fastvaresignering", "CA-oppsett, nøkkelalgoritmer, levetid på rot-CA"),
        ("Autentisering i IKEv2 (sertifikat/PSK)", "Proben ser bare nøkkelutvekslingen, ikke AUTH"),
    ],
    "en": [
        ("East-west traffic and internal integrations", "Packet capture/flow logs, application configuration"),
        ("Site-to-site VPN with IKEv1 or vendor-specific tunnels", "Firewall and VPN configuration"),
        ("WireGuard, QUIC/HTTP3, CoAP/DTLS", "Silent to unknown handshakes; check version and configuration"),
        ("RADIUS/TACACS+, SNMPv3, syslog without TLS", "AAA and network configuration"),
        ("MACsec, Wi-Fi (WPA3), Bluetooth and WAN encryption (SD-WAN)", "Network controller / SD-WAN management"),
        ("Client side (browsers, VPN clients, Java/.NET, IoT firmware)", "Version inventory via MDM/endpoint management"),
        ("Data at rest, backups and archives", "Encryption keys and algorithms in storage/backup"),
        ("Internal PKI, HSM and code/firmware signing", "CA setup, key algorithms, root CA lifetime"),
        ("IKEv2 authentication (certificate/PSK)", "The probe sees the key exchange only, not AUTH"),
    ],
}


def unverifiable(services, dinfo, lang: str = "nb") -> list[dict]:
    items = [{"area": a, "how": h} for a, h in UNVERIFIABLE.get(lang, UNVERIFIABLE["nb"])]
    silent = [f'{s["host"]}:{s["port"]}' for s in services if s.get("kex_state") == "unverifiable"]
    if silent:
        area = (f"{len(silent)} tjenester svarte ikke på probe" if lang != "en"
                else f"{len(silent)} services did not answer the probe")
        items.insert(0, {"area": area, "how": ", ".join(silent[:12])})
    return items
