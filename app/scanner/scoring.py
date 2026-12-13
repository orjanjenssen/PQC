"""Risikoscore (100 = høyest risiko), funn og tiltaksplan."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import date, timedelta

from .. import i18n
from . import findings as FD
from . import cnsa as CNSA
from . import vendors

WEIGHTS = {"hygiene": 0.21, "hndl": 0.40, "trust": 0.13, "agility": 0.13, "vendor": 0.13}


def _l(lang: str) -> dict:
    """Rapporttekster fra språkfilen (seksjon «report»), med fallback til referansespråket."""
    return i18n.section(lang, "report")


# Kanalverdi i «høst nå, dekrypter senere»: hvor lenge dataene typisk må være hemmelige
CHANNEL_VALUE = {"vpn": 3.0, "db": 2.8, "ssh": 2.5, "remote": 2.5, "ldaps": 2.2, "mgmt": 2.2, "iot": 2.2,
                 "voip": 2.0, "mail": 2.0, "file": 1.8, "dns": 1.5, "web": 1.5}
CHANNEL_ORDER = ["vpn", "db", "ssh", "remote", "ldaps", "mgmt", "iot", "voip", "mail", "file", "dns", "web"]
PPK_RISK = 20  # IKEv2 med PPK (issue #4)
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


def nemesiis_signal(s: dict) -> str | None:
    """Rådgivningssignal for CVE-2026-142748 (NemesIIS): klassisk ASP.NET på .NET Framework under IIS.

    Kun passivt, fra headere som skanneren alt leser (ingen spesial-forespørsel sendes).
    «aspnet» = X-AspNet-Version/X-Powered-By bekrefter klassisk ASP.NET (klart i omfang).
    «iis» = bare Microsoft-IIS i Server-headeren (kan være klassisk ASP.NET, ASP.NET Core
    (ikke berørt) eller statisk – svakere signal). Sier aldri at verten er sårbar."""
    pb = (s.get("x_powered_by") or "").lower()
    if s.get("x_aspnet_version") or "asp.net" in pb:
        return "aspnet"
    if "microsoft-iis" in (s.get("server_header") or "").lower():
        return "iis"
    return None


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
            if s.get("ppk"):
                issues["ike_ppk"].append(sid)
        tr = s.get("traffic")  # observert trafikk fra Zeek (#11): egne funn, påvirker ikke score
        if tr:
            if st in ("hybrid", "pq") and tr["classical"]:
                issues["traffic_classical_on_hybrid"].append(sid)
            if tr["legacy"]:
                issues["traffic_legacy"].append(sid)
        if s.get("hybrid_not_preferred"):
            issues["hybrid_not_preferred"].append(sid)  # info om rekkefølge, påvirker ikke score
        sig = nemesiis_signal(s)
        if sig:
            # Rådgivning om CVE-2026-142748 (NemesIIS). Patchenivå sees ikke fra nettet,
            # så dette er ikke et bekreftet funn og teller IKKE i PQ-scoren.
            s["nemesiis"] = sig
            issues["iis_nemesiis"].append(sid)
        if st == "draft":
            issues["draft_kyber"].append(sid)
        if s.get("no_tls"):
            # Svarte i egen protokoll, men uten TLS: alt går i klartekst (verre enn klassisk nøkkelutveksling)
            h.append(80); issues["no_tls"].append(sid)
        elif st == "unverifiable":
            issues["unverifiable"].append(sid)
        elif st in ("hybrid", "pq"):
            issues["hybrid_ok"].append(sid)
        else:
            issues["no_hybrid_high" if s["channel"] != "web" else "no_hybrid_web"].append(sid)

        hygiene = max(h)
        hndl = 100 if s.get("no_tls") else KEX_RISK.get(st, 60)
        if s.get("ppk"):
            # RFC 8784: PPK blandes inn i nøkkelmaterialet og beskytter mot «høst nå» selv med klassisk DH.
            # Ikke 0: PPK er ofte «optional», og da kan peerer uten PPK fortsatt koble til klassisk.
            hndl = min(hndl, PPK_RISK)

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

        # CNSA-samsvar: eget merke, påvirker ikke scoren (issue #7)
        s["cnsa"] = CNSA.evaluate(s, lang)
        if s["cnsa"] and not s["cnsa"]["1.0"]:
            issues["cnsa_gap"].append(sid)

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
        "lang": lang if i18n.supported(lang) else i18n.REFERENCE,
        "score": total, "band": band(total, lang),
        "dimensions": [{"key": k, "label": T["dim"][k], "help": T["help"][k], "score": dims[k],
                        "weight": int(WEIGHTS[k] * 100), "band": band(dims[k], lang)} for k in WEIGHTS],
        "kex_counts": {"hybrid": counts["hybrid"] + counts["pq"], "classical": counts["classical"],
                       "draft": counts["draft"], "unverifiable": counts["unverifiable"]},
        "findings": findings,
        "cnsa": CNSA.summary(services),
        "matrix": matrix(services),
        "inventory": inventory(services, dinfo, lang),
        "plan": plan(findings, today, lang),
        "unverifiable": unverifiable(services, dinfo, lang),
        "deadlines": _l(lang).get("deadlines", []),
    }


# -------------------------------------------------------------- funn
ORDER = {"vuln": 0, "advisory": 1, "transition": 2, "info": 3, "good": 4}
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
    inv = {k: Counter() for k in ("tls_versions", "kex_groups", "tls_groups", "cert_keys", "sig_hash", "ssh_kex", "ssh_hostkeys",
                                  "ike", "vendors", "lifetimes")}
    for s in services:
        if s.get("kex_group"):
            inv["kex_groups"][s["kex_group"]] += 1
        for g in sorted({g for gs in (s.get("accepted_groups") or {}).values() for g in gs}):
            inv["tls_groups"][g] += 1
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
            inv["ike"][f'{s["chosen"]["encr"]} / {s["chosen"]["dh"]}' + (f' + {s["chosen"]["addke"]}' if s["chosen"]["addke"] else "")
                       + (" + PPK" if s.get("ppk") else "")] += 1
        inv["vendors"][s.get("vendor_detected") or _l(lang)["unknown_vendor"]] += 1
    out = {k: v.most_common(12) for k, v in inv.items()}
    out["domains"] = dinfo.get("domains", {})
    return out


def plan(findings, today: date, lang: str = "nb") -> list[dict]:
    buckets = {30: [], 90: [], 365: []}
    for f in findings:
        if f["kind"] == "good":
            continue
        buckets[f["bucket"]].append({"id": f["id"], "title": f["title"], "fix": f["fix"], "count": f["count"]})
    base = {int(k): v for k, v in _l(lang).get("baseline", {}).items()}
    return [{"days": d, "due": (today + timedelta(days=d)).isoformat(), "items": buckets[d], "baseline": base.get(d, [])}
            for d in (30, 90, 365)]


def unverifiable(services, dinfo, lang: str = "nb") -> list[dict]:
    items = [dict(x) for x in _l(lang).get("unverifiable", [])]
    silent = [f'{s["host"]}:{s["port"]}' for s in services
              if s.get("kex_state") == "unverifiable" and not s.get("no_tls")]
    if silent:
        area = _l(lang).get("silent", "{n}").replace("{n}", str(len(silent)))
        items.insert(0, {"area": area, "how": ", ".join(silent[:12])})
    return items
