"""Risikoscore (100 = høyest risiko), funn og tiltaksplan."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import date, timedelta

WEIGHTS = {"hygiene": 0.21, "hndl": 0.40, "trust": 0.13, "agility": 0.13, "vendor": 0.13}
DIM_LABEL = {
    "hygiene": "Dagens kryptohygiene",
    "hndl": "Høst nå, dekrypter senere",
    "trust": "Tillitsankre (PKI)",
    "agility": "Kryptosmidighet",
    "vendor": "Leverandør og tredjepart",
}
DIM_HELP = {
    "hygiene": "Utdatert TLS, svake nøkler, SSH/IKE-algoritmer og DKIM du kan fikse i dag.",
    "hndl": "Hvilke langlivede kanaler som fortsatt bare bruker klassisk nøkkelutveksling.",
    "trust": "Hvordan CA-er, sertifikater og vertsnøkler tåler et algoritmebytte.",
    "agility": "Om fornyelse er automatisert, slik at et nøkkelbytte tar dager, ikke måneder.",
    "vendor": "Hvor PQ-støtten avhenger av leverandørens fastvare (Cisco, Check Point m.fl.).",
}
CHANNEL_VALUE = {"vpn": 3.0, "ssh": 2.5, "mgmt": 2.2, "ldaps": 2.2, "mail": 2.0, "web": 1.5}
KEX_RISK = {"hybrid": 0, "pq": 0, "draft": 55, "classical": 100, "unverifiable": 60}
VENDOR_MARKERS = {
    "Cisco": ("cisco", "ios-self-signed", "asa temporary", "ftd", "catalyst", "dnac", "ise", "meraki"),
    "Check Point": ("check point", "checkpoint", "cp-", "gaia"),
    "Fortinet": ("fortinet", "fortigate"),
    "Palo Alto": ("palo alto", "pan-os", "globalprotect"),
    "VMware": ("vmware", "vcenter", "esxi"),
    "HPE": ("ilo", "hewlett", "hpe"),
}
OWN_STACK = ("openssh", "nginx", "apache", "microsoft-iis", "iis", "caddy", "haproxy", "envoy", "traefik")


def band(score: float) -> dict:
    s = round(score)
    if s < 25:
        return {"key": "low", "label": "Lav risiko"}
    if s < 50:
        return {"key": "medium", "label": "Middels risiko"}
    if s < 70:
        return {"key": "elevated", "label": "Forhøyet risiko"}
    return {"key": "high", "label": "Høy risiko"}


def _vendor(s: dict) -> str | None:
    if s.get("vendor") and s["vendor"] != "OpenSSH":
        return s["vendor"]
    hay = " ".join([s.get("banner", ""), s.get("server_header", "") or ""] +
                   [f'{c.get("subject","")} {c.get("issuer","")}' for c in s.get("chain", [])]).lower()
    for v, marks in VENDOR_MARKERS.items():
        if any(m in hay for m in marks):
            return v
    if s.get("probe") == "ike":
        return "VPN-gateway"
    return None


def _own_stack(s: dict) -> bool:
    hay = f'{s.get("banner","")} {s.get("server_header","") or ""}'.lower()
    return any(m in hay for m in OWN_STACK)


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
def analyze(scan: dict, scan_date: date | None = None) -> dict:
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
        if s["probe"] in ("tls", "smtp"):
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
        if s["probe"] in ("tls", "smtp") and s.get("chain"):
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

    findings = build_findings(issues, services)
    counts = Counter(s.get("kex_state", "unverifiable") for s in services)
    return {
        "score": total, "band": band(total),
        "dimensions": [{"key": k, "label": DIM_LABEL[k], "help": DIM_HELP[k], "score": dims[k],
                        "weight": int(WEIGHTS[k] * 100), "band": band(dims[k])} for k in WEIGHTS],
        "kex_counts": {"hybrid": counts["hybrid"] + counts["pq"], "classical": counts["classical"],
                       "draft": counts["draft"], "unverifiable": counts["unverifiable"]},
        "findings": findings,
        "matrix": matrix(services),
        "inventory": inventory(services, dinfo),
        "plan": plan(findings, today),
        "unverifiable": unverifiable(services, dinfo),
        "deadlines": DEADLINES,
    }


# -------------------------------------------------------------- funn
FINDING_DEFS = {
    # nøkkel: (type, alvorlighet, tittel, beskrivelse, tiltak, cisco-cli, plan-bøtte)
    "sslv3": ("vuln", "high", "SSLv3 er aktivert",
              "SSLv3 er knekt (POODLE) og skal ikke være tilgjengelig.",
              "Slå av SSLv3 på tjenesten/lastbalansereren.", None, 30),
    "legacy_tls": ("vuln", "high", "TLS 1.0/1.1 er fortsatt aktivert",
                   "Utfaset protokoll (RFC 8996). Gir nedgraderingsmuligheter og svake chifferkombinasjoner.",
                   "Krev minst TLS 1.2, helst TLS 1.3.",
                   "ip http tls-version TLSv1.2\n! ASA: ssl server-version tlsv1.2", 30),
    "weak_cipher": ("vuln", "high", "3DES/RC4 godtas",
                    "Svake symmetriske chiffer (Sweet32/RC4-angrep).",
                    "Fjern 3DES og RC4 fra chifferlisten.",
                    "ip http secure-ciphersuite ecdhe-rsa-aes-gcm-sha2 ecdhe-ecdsa-aes-gcm-sha2", 30),
    "rsa_kx": ("vuln", "medium", "RSA-nøkkeltransport uten forward secrecy",
               "Opptak av trafikken kan dekrypteres med serverens private nøkkel, i dag og ikke bare med kvantedatamaskin.",
               "Tillat bare ECDHE/DHE-chiffer (og TLS 1.3).", None, 30),
    "weak_rsa": ("vuln", "high", "RSA-nøkkel under 2048 bit",
                 "Sertifikat eller SSH-vertsnøkkel bruker RSA < 2048 bit. Typisk for eldre Cisco-bokser med «modulus 1024».",
                 "Generer ny nøkkel (RSA 3072+ eller ECDSA P-384) og bytt sertifikat/vertsnøkkel.",
                 "crypto key generate rsa general-keys label SSH-KEY modulus 4096\nip ssh rsa keypair-name SSH-KEY\nip ssh version 2", 30),
    "sha1_cert": ("vuln", "medium", "Sertifikat signert med SHA-1/MD5",
                  "Kollisjonssårbar signaturalgoritme.", "Utsted nytt sertifikat med SHA-256 eller bedre.", None, 30),
    "expired": ("vuln", "medium", "Utløpt sertifikat", "Klienter lærer seg å klikke forbi advarsler.",
                "Forny sertifikatet og vurder automatisk fornyelse (ACME/SCEP/EST).", None, 30),
    "ssh_weak_kex": ("vuln", "medium", "SSH: svak nøkkelutveksling (SHA-1 / DH-gruppe 1)",
                     "diffie-hellman-group1-sha1 / group14-sha1 / group-exchange-sha1 er tilbudt.",
                     "Fjern SHA-1-baserte KEX-algoritmer.",
                     "ip ssh server algorithm kex ecdh-sha2-nistp384 ecdh-sha2-nistp256 diffie-hellman-group16-sha512", 30),
    "ssh_weak_enc": ("vuln", "high", "SSH: 3DES/arcfour/blowfish tilbudt", "Svake chiffer på administrasjonskanalen.",
                     "Tillat bare AES-GCM/AES-CTR/ChaCha20.",
                     "ip ssh server algorithm encryption aes256-gcm aes128-gcm aes256-ctr aes192-ctr aes128-ctr", 30),
    "ssh_cbc_mac": ("vuln", "low", "SSH: CBC-chiffer eller svake MAC (SHA-1/64-bit)",
                    "Ikke akutt, men bør ryddes bort.", "Fjern *-cbc og hmac-sha1/umac-64.",
                    "ip ssh server algorithm mac hmac-sha2-512 hmac-sha2-256", 30),
    "ssh_hostkey_alg": ("vuln", "low", "SSH: ssh-rsa (SHA-1) eller ssh-dss vertsnøkkelalgoritme tilbudt",
                        "Signaturer med SHA-1/DSA godtas.", "Tillat rsa-sha2-512/256, ecdsa eller ed25519.",
                        "ip ssh server algorithm hostkey rsa-sha2-512 rsa-sha2-256", 30),
    "ike_weak": ("vuln", "high", "IKEv2 godtar svake DH-grupper (1/2/5) eller 3DES/SHA-1",
                 "Responderen aksepterte et forslag med svak gruppe.", "Begrens IKEv2-forslag til gruppe 19/20/21 og AES-GCM.",
                 "crypto ikev2 proposal PQ-PROP\n encryption aes-gcm-256\n prf sha384\n group 20 19", 30),
    "dkim_1024": ("vuln", "medium", "DKIM-nøkkel på 1024 bit",
                  "Faktorering av 1024-bit RSA er innen rekkevidde for godt finansierte angripere.",
                  "Roter DKIM til 2048-bit RSA (eller Ed25519 i tillegg).", None, 30),
    "dnssec_sha1": ("vuln", "medium", "DNSSEC med RSASHA1", "SHA-1-basert DNSSEC-algoritme.",
                    "Rull algoritmen til ECDSAP256SHA256 (13).", None, 90),
    "no_hybrid_high": ("transition", "high", "Høyverdikanaler uten hybrid PQ-nøkkelutveksling",
                       "VPN, SSH, e-post, LDAPS og administrasjonsgrensesnitt bruker bare klassisk nøkkelutveksling – utsatt for «høst nå, dekrypter senere».",
                       "Prioriter IKEv2 med ML-KEM (IOS XE 26.1+: «pqc mlkem768»), OpenSSH 9.9+/10 (mlkem768x25519) og OpenSSL 3.5+ på egne servere. Bruk RFC 8784 PPK på site-to-site i mellomtiden.",
                       "crypto ikev2 fragmentation mtu 1400\ncrypto ikev2 proposal PQ-PROP\n encryption aes-gcm-256\n prf sha384\n group 20\n pqc mlkem768 optional\n! Mellomløsning (RFC 8784):\n! crypto ikev2 keyring KR / peer X / ppk manual id <id> key <nøkkel>", 90),
    "no_hybrid_web": ("transition", "medium", "Webtjenester uten X25519MLKEM768",
                      "Moderne nettlesere tilbyr hybrid som standard, men serveren velger klassisk.",
                      "Oppgrader til OpenSSL 3.5+/BoringSSL-basert proxy, eller terminer TLS i en lastbalanserer med PQ-støtte.", None, 90),
    "no_tls13": ("transition", "medium", "TLS 1.3 mangler",
                 "Hybrid nøkkelutveksling i TLS krever TLS 1.3.", "Aktiver TLS 1.3 før PQ kan slås på.", None, 90),
    "ike_no_intermediate": ("transition", "medium", "IKEv2 uten IKE_INTERMEDIATE (RFC 9242)",
                            "Uten RFC 9242/9370 kan ikke ML-KEM legges til som ekstra nøkkelutveksling.",
                            "Oppgrader VPN-plattformen (IOS XE 26.1+, ASA 9.25/FTD 10.5 iflg. Cisco) eller avklar Check Point-veikart.", None, 90),
    "long_lifetime": ("transition", "medium", "Lang sertifikatlevetid (> 398 dager)",
                      "Tyder på manuell fornyelse. Bytte til ML-DSA blir tungt når hver fornyelse er manuell.",
                      "Innfør automatisert utrulling (ACME, SCEP/EST via Catalyst Center/ISE, Intune).", None, 365),
    "self_signed": ("transition", "low", "Selvsignerte sertifikater",
                    "Ingen sentral CA å rotere fra; hver boks må håndteres enkeltvis.",
                    "Utsted fra intern CA slik at algoritmebytte kan styres sentralt.", None, 365),
    "draft_kyber": ("transition", "medium", "Utkast-Kyber (X25519Kyber768Draft00)",
                    "Pre-standard gruppe som nettlesere har fjernet.", "Bytt til X25519MLKEM768.", None, 90),
    "expiring": ("info", "low", "Sertifikat utløper innen 30 dager", "", "Forny i tide.", None, 30),
    "unverifiable": ("info", "low", "Tjenester som ikke kunne verifiseres",
                     "Svarte ikke på håndtrykket, krevde kjent peer, eller avviste alle forslag.",
                     "Verifiser fra innsiden: «show crypto ikev2 sa detailed», «show ip ssh», konfigurasjonsgjennomgang.", None, 90),
    "hybrid_ok": ("good", "low", "Hybrid PQ-nøkkelutveksling er på plass",
                  "Disse tjenestene forhandlet fram en hybrid (klassisk + ML-KEM/sntrup) nøkkelutveksling.",
                  "Behold, og vurder å kreve PQ («required») når alle klienter støtter det.", None, 365),
}
ORDER = {"vuln": 0, "transition": 1, "info": 2, "good": 3}
SEV = {"high": 0, "medium": 1, "low": 2}


def build_findings(issues, services) -> list[dict]:
    out = []
    for key, items in issues.items():
        if not items or key not in FINDING_DEFS:
            continue
        kind, sev, title, desc, fix, cli, bucket = FINDING_DEFS[key]
        out.append({"key": key, "kind": kind, "severity": sev, "title": title, "detail": desc,
                    "fix": fix, "cisco": cli, "bucket": bucket, "targets": sorted(set(items)),
                    "count": len(set(items))})
    out.sort(key=lambda f: (ORDER[f["kind"]], SEV[f["severity"]], -f["count"]))
    for i, f in enumerate(out, 1):
        f["id"] = f"F{i}"
    return out


def matrix(services) -> dict:
    states = ["hybrid", "classical", "draft", "unverifiable"]
    chans = [c for c in ["vpn", "ssh", "mgmt", "mail", "ldaps", "web"] if any(s["channel"] == c for s in services)]
    grid = {c: {st: 0 for st in states} for c in chans}
    for s in services:
        st = "hybrid" if s.get("kex_state") == "pq" else s.get("kex_state", "unverifiable")
        grid[s["channel"]][st] += 1
    return {"channels": chans, "states": states, "grid": grid}


def inventory(services, dinfo) -> dict:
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
        inv["vendors"][s.get("vendor_detected") or "Ukjent/egen"] += 1
    out = {k: v.most_common(12) for k, v in inv.items()}
    out["domains"] = dinfo.get("domains", {})
    return out


DEADLINES = [
    {"when": "2026", "who": "EU (koordinert PQC-veikart)", "what": "Alle medlemsland skal ha startet overgangen og laget nasjonale planer innen utgangen av 2026."},
    {"when": "2030", "who": "EU", "what": "Høyrisiko-bruk (kritisk infrastruktur) skal være over på PQC innen utgangen av 2030."},
    {"when": "2030", "who": "NSA CNSA 2.0", "what": "Nettverksutstyr (VPN, rutere) skal bruke CNSA 2.0 eksklusivt; foretrukket fra 2026."},
    {"when": "2033", "who": "NSA CNSA 2.0", "what": "Webservere/nettlesere og sky: eksklusivt CNSA 2.0."},
    {"when": "2035", "who": "EU / NIST", "what": "Så mange systemer som mulig PQ; NIST faser ut RSA/ECC (IR 8547)."},
]


def plan(findings, today: date) -> list[dict]:
    buckets = {30: [], 90: [], 365: []}
    for f in findings:
        if f["kind"] == "good":
            continue
        buckets[f["bucket"]].append({"id": f["id"], "title": f["title"], "fix": f["fix"], "count": f["count"]})
    base = {
        30: ["Eksporter kryptoinventaret fra denne rapporten og legg det inn som sak i Footprints."],
        90: ["Lag oppgraderingsplan for VPN-/ruterplattformer til versjoner med ML-KEM (IOS XE 26.1+)."],
        365: ["Plan for ML-DSA i intern PKI (CA-hierarki, HSM, klientstøtte).",
              "Gå fra «optional» til «required» PQ på kanaler der alle motparter støtter det."],
    }
    out = []
    for d in (30, 90, 365):
        out.append({"days": d, "due": (today + timedelta(days=d)).isoformat(),
                    "items": buckets[d], "baseline": base[d]})
    return out


def unverifiable(services, dinfo) -> list[dict]:
    items = [
        {"area": "Øst-vest-trafikk og interne integrasjoner", "how": "Pakkefangst/flytlogger, applikasjonskonfig"},
        {"area": "Check Point site-to-site og IKEv1", "how": "SmartConsole: VPN-community, krypteringsprofil"},
        {"area": "RADIUS/TACACS+, SNMPv3, syslog", "how": "ISE/ruterkonfig – disse er ikke TLS-baserte i dag"},
        {"area": "MACsec og WAN-kryptering (SD-WAN)", "how": "Catalyst Center / SD-WAN Manager"},
        {"area": "Klientsiden (nettlesere, Secure Client/AnyConnect, Java)", "how": "Versjonsinventar via Intune/SCCM"},
        {"area": "Lagrede data, sikkerhetskopier og arkiv", "how": "Krypteringsnøkler og algoritmer i backup-løsning"},
        {"area": "Intern PKI, HSM og kodesignering", "how": "CA-oppsett, nøkkelalgoritmer, levetid på rot-CA"},
        {"area": "Autentisering i IKEv2 (sertifikat/PSK)", "how": "Proben ser bare nøkkelutvekslingen, ikke AUTH"},
    ]
    silent = [f'{s["host"]}:{s["port"]}' for s in services if s.get("kex_state") == "unverifiable"]
    if silent:
        items.insert(0, {"area": f"{len(silent)} tjenester svarte ikke på probe", "how": ", ".join(silent[:12])})
    return items
