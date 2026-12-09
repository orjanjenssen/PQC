"""Systemregister: inventar etter NSA steg 1 (issue #9) og mitigeringsplan/POA&M etter steg 6 (issue #10).

Skanningen gir teknisk inventar. Det skanneren ikke kan se – eier, kritikalitet, om dataene trenger
langtidsbeskyttelse, og om et funn ikke kan utbedres nå – registreres manuelt per vert / per tjeneste.
Registeret lagres i SQLite (main.py) uavhengig av skanningene, så det følger med ved nye skann av samme vert.

Registeret påvirker ikke scoren. Det brukes til å sortere tiltaksplanen (flaggede systemer først) og
til eksportene «enkel produktliste» (inventory.csv) og POA&M (poam.csv / poam.txt).
"""
from __future__ import annotations

import ipaddress
import re

from . import i18n
from .itsm import SYSTEMS, write_csv

CRITICALITY = ("", "low", "medium", "high", "critical")
PATHS = ("poam", "replace", "isolate", "accept")
MEASURES = ("segment", "restrict_path", "pq_tunnel", "short_rekey", "disable_service", "monitor")

HOST_RE = re.compile(r"^[A-Za-z0-9._:\-\[\]]{1,253}$")
SVC_RE = re.compile(r"^[A-Za-z0-9._:\-\[\]]{1,253}:\d{1,5}/(tcp|udp)$")


def host_key(host: str) -> str:
    return (host or "").strip().lower().rstrip(".")


def svc_key(s: dict) -> str:
    return f'{host_key(s["host"])}:{s["port"]}/{s.get("transport", "tcp")}'


def _auto_internet(ip: str | None) -> bool | None:
    try:
        return ipaddress.ip_address(ip).is_global if ip else None
    except ValueError:
        return None


def _auto_product(s: dict) -> str:
    parts = [s.get("vendor_detected") or ""]
    detail = s.get("server_header") or s.get("banner") or ""
    if detail and detail not in parts[0]:
        parts.append(detail)
    return " – ".join(p for p in parts if p)[:200]


def _algs(s: dict, findings: list[dict]) -> str:
    """Berørte algoritmer: forhandlet nøkkelutveksling + CNSA-avvik som bryter CNSA 1.0, ellers funn-titler."""
    out = [s["kex_group"]] if s.get("kex_group") else []
    c = s.get("cnsa") or {}
    out += [d["alg"] for d in c.get("deviations", []) if d.get("level") == 0]
    if len(out) <= 1:
        out += [f["title"] for f in findings if s["id"] in f["targets"] and f["kind"] in ("vuln", "transition")]
    seen, res = set(), []
    for a in ", ".join(out).split(", "):
        if a and a not in seen:
            seen.add(a)
            res.append(a)
    return ", ".join(res[:12])


def enrich(result: dict, assets: dict[str, dict], mitigations: dict[str, dict], lang: str) -> dict:
    """Legger registerdata på tjenestene og sorterer tiltaksplanen. Endrer ikke score."""
    a = result.get("analysis") or {}
    L = i18n.section(lang, "report").get("register", {})
    flagged_sids = set()
    hosts = {}
    for s in result.get("services", []):
        hk = host_key(s["host"])
        reg = assets.get(hk) or {}
        auto_net = _auto_internet(s.get("ip"))
        internet = reg.get("internet") if reg.get("internet") is not None else auto_net
        asset = {
            "key": hk, "product": reg.get("product") or "", "product_auto": _auto_product(s),
            "owner": reg.get("owner") or "", "criticality": reg.get("criticality") or "",
            "long_term": bool(reg.get("long_term")), "internet": internet, "internet_auto": reg.get("internet") is None,
            "notes": reg.get("notes") or "", "registered": bool(reg),
        }
        asset["flagged"] = asset["criticality"] in ("high", "critical") or asset["long_term"] or bool(internet)
        s["asset"] = asset
        s["mitigation"] = mitigations.get(svc_key(s))
        if asset["flagged"]:
            flagged_sids.add(s["id"])
        h = hosts.setdefault(hk, {**asset, "host": s["host"], "ips": [], "services": [], "product_auto": ""})
        if s.get("ip") and s["ip"] not in h["ips"]:
            h["ips"].append(s["ip"])
        h["services"].append(f'{s["port"]}/{s.get("transport", "tcp")}')
        if not h["product_auto"]:
            h["product_auto"] = asset["product_auto"]
        h["flagged"] = h["flagged"] or asset["flagged"]

    # Tiltaksplan: punkter som rammer flaggede systemer først, så etter antall berørte
    by_key = {f["id"]: f for f in a.get("findings", [])}
    for p in a.get("plan", []):
        for it in p["items"]:
            t = set((by_key.get(it["id"]) or {}).get("targets", []))
            it["flagged"] = len(t & flagged_sids)
            it["deferred"] = sum(1 for s in result.get("services", []) if s["id"] in t and s.get("mitigation"))
        p["items"].sort(key=lambda x: (-1 if x["flagged"] else 0, -x["count"]))

    a["register"] = {"hosts": sorted(hosts.values(), key=lambda h: (not h["flagged"], h["host"])),
                     "flagged": len(flagged_sids), "poam": poam(result, lang)}
    a["register"]["labels"] = L
    return result


def poam(result: dict, lang: str) -> list[dict]:
    L = i18n.section(lang, "report").get("register", {})
    findings = (result.get("analysis") or {}).get("findings", [])
    out = []
    for s in result.get("services", []):
        m = s.get("mitigation")
        if not m:
            continue
        asset = s.get("asset") or {}
        out.append({
            "service": s["id"], "host": s["host"], "port": s["port"], "transport": s.get("transport", "tcp"),
            "product": asset.get("product") or asset.get("product_auto") or "",
            "owner": asset.get("owner", ""), "criticality": L.get("crit", {}).get(asset.get("criticality") or "", ""),
            "algorithms": _algs(s, findings), "reason": m.get("reason", ""),
            "path": L.get("path", {}).get(m.get("path"), m.get("path")),
            "measures": [L.get("measure", {}).get(x, x) for x in m.get("measures", [])],
            "measures_note": m.get("measures_note", ""), "milestone": m.get("milestone") or "",
        })
    crit_order = {v: i for i, v in enumerate(reversed([L.get("crit", {}).get(c, "") for c in CRITICALITY]))}
    out.sort(key=lambda e: (crit_order.get(e["criticality"], 99), e["milestone"] or "9999", e["host"]))
    return out


# ------------------------------------------------------------------ eksport
def inventory_csv(result: dict, lang: str) -> str:
    """«Enkel produktliste» per vert (NSA steg 1)."""
    L = i18n.section(lang, "report").get("register", {})
    yes, no = L.get("yes", "yes"), L.get("no", "no")
    svcs = result.get("services", [])
    rows = []
    for h in result["analysis"]["register"]["hosts"]:
        mine = [s for s in svcs if host_key(s["host"]) == h["key"]]
        kex = sorted({s["kex_group"] for s in mine if s.get("kex_group")})
        states = sorted({s.get("kex_state", "") for s in mine})
        cnsa = sorted({("2.0" if s["cnsa"]["2.0"] else "1.0" if s["cnsa"]["1.0"] else "–")
                       for s in mine if s.get("cnsa")})
        rows.append([h["host"], " ".join(h["ips"]), " ".join(h["services"]), h["product"] or h["product_auto"],
                     h["owner"], L.get("crit", {}).get(h["criticality"], ""), yes if h["long_term"] else no,
                     "" if h["internet"] is None else (yes if h["internet"] else no),
                     ", ".join(kex), ", ".join(states), ", ".join(cnsa),
                     yes if any(s.get("mitigation") for s in mine) else no, h["notes"]])
    return write_csv(i18n.section(lang, "csv")["inventory"], rows, delimiter=";")


def poam_csv(result: dict, lang: str) -> str:
    rows = [[e["product"], f'{e["host"]}:{e["port"]}/{e["transport"]}', e["algorithms"], e["criticality"], e["owner"],
             e["reason"], e["path"], "; ".join(e["measures"] + ([e["measures_note"]] if e["measures_note"] else [])),
             e["milestone"]] for e in result["analysis"]["register"]["poam"]]
    return write_csv(i18n.section(lang, "csv")["poam"], rows, delimiter=";")


def poam_text(result: dict, name: str, system: str, lang: str) -> str:
    """POA&M som tekst i valgt saksystems format (ren tekst, Markdown eller Jira)."""
    L = i18n.section(lang, "report").get("register", {})
    fmt = SYSTEMS.get(system, SYSTEMS["generic"])[1]
    H = i18n.section(lang, "csv")["poam"]
    entries = result["analysis"]["register"]["poam"]
    title = L.get("poam_title", "POA&M").replace("{name}", name)
    if fmt == "markdown":
        lines = [f"# {title}", ""]
    elif fmt == "jira":
        lines = [f"h1. {title}", ""]
    else:
        lines = [title, "=" * len(title), ""]
    if not entries:
        lines.append(L.get("poam_empty", ""))
    for i, e in enumerate(entries, 1):
        head = f'{i}. {e["host"]}:{e["port"]}/{e["transport"]} – {e["product"] or "?"}'
        vals = [e["algorithms"], e["criticality"], e["owner"], e["reason"], e["path"],
                "; ".join(e["measures"] + ([e["measures_note"]] if e["measures_note"] else [])), e["milestone"]]
        lines.append(f"## {head}" if fmt == "markdown" else f"h2. {head}" if fmt == "jira" else head)
        for k, v in zip(H[2:], vals):
            if v:
                lines.append(f"- **{k}:** {v}" if fmt == "markdown" else f"* *{k}:* {v}" if fmt == "jira" else f"  {k}: {v}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
