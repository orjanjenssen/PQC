"""Sakseksport til ITSM-/saksbehandlingssystemer (issue #18).

Hver skanning blir én hovedsak med en deloppgave per funn. Formatet velges per system:
ren tekst, Markdown, Jira-wikimarkup eller CSV for masseimport. Ingen API-integrasjon –
teksten/fila limes inn eller importeres av brukeren, så ingen legitimasjon lagres i verktøyet.

Prioritet avledes av funnets type og alvorlighet til fire nivåer (1 = mest kritisk) og
oversettes til systemets egne verdier der de er standardiserte. Feltnavn i CSV kobles til
riktige felt i systemets importveiviser.
"""
from __future__ import annotations

import csv
import io

from . import i18n

# system-id -> (visningsnavn, tekstformat, prioritetsskjema, egen CSV-variant)
SYSTEMS: dict[str, tuple[str, str, str, str]] = {
    "generic": ("Generisk tekst", "text", "p", "generic"),
    "markdown": ("Generisk Markdown", "markdown", "p", "generic"),
    "footprints": ("BMC FootPrints", "text", "p", "generic"),
    "bmc_helix": ("BMC Helix ITSM / Remedy", "text", "bmc", "bmc"),
    "servicenow": ("ServiceNow", "text", "snow", "servicenow"),
    "jira": ("Jira / Jira Service Management", "jira", "jira", "jira"),
    "topdesk": ("TOPdesk", "text", "p", "generic"),
    "ivanti": ("Ivanti Neurons for ITSM", "text", "p", "generic"),
    "freshservice": ("Freshservice", "text", "named", "generic"),
    "zendesk": ("Zendesk", "text", "named", "generic"),
    "otrs": ("Znuny / OTRS", "text", "p", "generic"),
    "azure_devops": ("Azure DevOps Boards", "markdown", "p", "generic"),
    "github": ("GitHub Issues", "markdown", "p", "generic"),
    "gitlab": ("GitLab Issues", "markdown", "p", "generic"),
}
DEFAULT = "generic"

PRIORITY = {
    "p": {1: "P1", 2: "P2", 3: "P3", 4: "P4"},
    "named": {1: "Urgent", 2: "High", 3: "Medium", 4: "Low"},
    "jira": {1: "Highest", 2: "High", 3: "Medium", 4: "Low"},
    # ServiceNow: impact/urgency 1-High, 2-Medium, 3-Low
    "snow": {1: ("1", "1"), 2: ("1", "2"), 3: ("2", "2"), 4: ("3", "3")},
    # BMC Helix/Remedy: Impact «1-Extensive/Widespread» … «4-Minor/Localized», Urgency «1-Critical» … «4-Low»
    "bmc": {1: ("2-Significant/Large", "1-Critical"), 2: ("3-Moderate/Limited", "2-High"),
            3: ("3-Moderate/Limited", "3-Medium"), 4: ("4-Minor/Localized", "4-Low")},
}

MAX_TARGETS = 15


def systems() -> list[dict]:
    return [{"id": k, "label": v[0], "format": v[1], "csv_variant": v[3]} for k, v in SYSTEMS.items()]


def prio(f: dict) -> int:
    if f["kind"] == "vuln":
        return 1 if f["severity"] == "high" else 2
    if f["kind"] == "transition":
        return 2 if f["severity"] == "high" else 3
    return 4


def _actionable(a: dict) -> list[dict]:
    return [f for f in a["findings"] if f["kind"] != "good"]


def _targets(f, svc) -> str:
    t = ", ".join(svc.get(x, x) for x in f["targets"][:MAX_TARGETS])
    return t + (" …" if len(f["targets"]) > MAX_TARGETS else "")


def _prio_label(system: str, p: int) -> str:
    v = PRIORITY[SYSTEMS[system][2]][p]
    return v if isinstance(v, str) else f"Impact {v[0]} / Urgency {v[1]}"


def _ctx(scan: dict, a: dict, lang: str):
    t = i18n.section(lang, "itsm")
    svc = {s["id"]: f'{s["host"]}:{s["port"]}' for s in scan["result"]["services"]}
    title = t["title"].format(name=scan["name"], score=a["score"], band=a["band"]["label"])
    when = (scan.get("created") or "")[:16].replace("T", " ")
    return t, svc, title, when


def ticket_text(scan: dict, a: dict, system: str = DEFAULT, lang: str = "nb") -> str:
    """Hovedsak + deloppgaver som tekst i systemets format."""
    system = system if system in SYSTEMS else DEFAULT
    fmt = SYSTEMS[system][1]
    t, svc, title, when = _ctx(scan, a, lang)
    h1, h2, b, code = {
        "text": (lambda s: f"{t['title_prefix']}: {s}", lambda s: f"{s.upper()}:",
                 lambda s: s, lambda c: [f"      {l}" for l in c.splitlines()]),
        "markdown": (lambda s: f"# {s}", lambda s: f"## {s}", lambda s: f"**{s}**",
                     lambda c: ["```", *c.splitlines(), "```"]),
        "jira": (lambda s: f"h1. {s}", lambda s: f"h2. {s}", lambda s: f"*{s}*",
                 lambda c: ["{code}", *c.splitlines(), "{code}"]),
    }[fmt]
    bullet = "*" if fmt == "jira" else "-"
    ind = "  " if fmt == "text" else ""
    out = [h1(title), "", t["scanned"].format(when=when, n=len(svc)), "", h2(t["dims"])]
    out += [f"{ind}{bullet} {x['label']}: {x['score']} ({x['band']['label']}, {t['weight']} {x['weight']} %)"
            for x in a["dimensions"]]
    out += ["", h2(t["subtasks"])]
    items = _actionable(a)
    if not items:
        out.append(t["none"])
    for f in items:
        p = prio(f)
        head = f"[{f['id']}] {f['title']}"
        meta = f"{t['kind'][f['kind']]} · {t['priority']}: {_prio_label(system, p)} · {t['due']}: {f['bucket']} {t['days']}"
        if fmt == "text":
            out += [f"{head}  ({meta})", f"    {t['affected']}: {_targets(f, svc)}", f"    {t['fix']}: {f['fix']}"]
        else:
            out += ["", (f"h3. {head}" if fmt == "jira" else f"### {head}"), meta, "",
                    f"{b(t['affected'] + ':')} {_targets(f, svc)}", "", f"{b(t['fix'] + ':')} {f['fix']}"]
        for ex in (f.get("examples") or [])[:3]:
            label = f"{t['example']} – {ex['platform']}:"
            out += ([f"    {label}"] if fmt == "text" else ["", b(label)]) + code(ex["config"])
        out.append("")
    out += ["", t["source"]]
    return "\n".join(out)


# ---------------------------------------------------------------- CSV
def safe_cell(v) -> str:
    """Hindrer formel-injeksjon i regneark (=, +, -, @, tab, CR) – verdier kan komme fra fjerne bannere/DNS."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def write_csv(header: list[str], rows: list[list], delimiter: str = ",") -> str:
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=delimiter, quoting=csv.QUOTE_MINIMAL, lineterminator="\r\n")
    w.writerow(header)
    for r in rows:
        w.writerow([safe_cell(x) for x in r])
    return "﻿" + buf.getvalue()


def ticket_csv(scan: dict, a: dict, system: str = DEFAULT, lang: str = "nb") -> str:
    """CSV for masseimport: første rad er hovedsaken, deretter én rad per funn som underordnet sak."""
    system = system if system in SYSTEMS else DEFAULT
    variant = SYSTEMS[system][3]
    t, svc, title, when = _ctx(scan, a, lang)
    summary = t["scanned"].format(when=when, n=len(svc))
    items = _actionable(a)

    def desc(f):
        ex = f.get("examples") or []
        extra = f"\n\n{t['example']} – {ex[0]['platform']}:\n{ex[0]['config']}" if ex else ""
        return f"{f['detail']}\n\n{t['affected']}: {_targets(f, svc)}\n\n{t['fix']}: {f['fix']}{extra}"

    top = min((prio(f) for f in items), default=4)
    if variant == "jira":
        # Jira CSV-import: «Issue Id»/«Parent Id» knytter deloppgaver til hovedsaken.
        hdr = ["Issue Id", "Parent Id", "Issue Type", "Summary", "Description", "Priority", "Labels"]
        rows = [["1", "", "Task", title, summary, PRIORITY["jira"][top], "pqc"]]
        rows += [[str(i), "1", "Sub-task", f"[{f['id']}] {f['title']}", desc(f), PRIORITY["jira"][prio(f)], "pqc"]
                 for i, f in enumerate(items, 2)]
    elif variant == "servicenow":
        hdr = ["number", "parent", "short_description", "description", "impact", "urgency", "category"]
        imp, urg = PRIORITY["snow"][top]
        rows = [["PQC-0", "", title, summary, imp, urg, "Security"]]
        for i, f in enumerate(items, 1):
            imp, urg = PRIORITY["snow"][prio(f)]
            rows.append([f"PQC-{i}", "PQC-0", f"[{f['id']}] {f['title']}", desc(f), imp, urg, "Security"])
    elif variant == "bmc":
        hdr = ["Ref", "Parent", "Summary", "Notes", "Impact", "Urgency"]
        imp, urg = PRIORITY["bmc"][top]
        rows = [["PQC-0", "", title, summary, imp, urg]]
        for i, f in enumerate(items, 1):
            imp, urg = PRIORITY["bmc"][prio(f)]
            rows.append([f"PQC-{i}", "PQC-0", f"[{f['id']}] {f['title']}", desc(f), imp, urg])
    else:
        hdr = ["ref", "parent", "title", "description", "priority", "kind", "due_days", "affected"]
        rows = [["PQC-0", "", title, summary, _prio_label(system, top), "", "", ""]]
        rows += [[f"PQC-{i}", "PQC-0", f"[{f['id']}] {f['title']}", desc(f), _prio_label(system, prio(f)),
                  t["kind"][f["kind"]], f["bucket"], _targets(f, svc)] for i, f in enumerate(items, 1)]
    return write_csv(hdr, rows)
