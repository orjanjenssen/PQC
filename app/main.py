"""PQ-sjekk – on-prem Post-Quantum Readiness-skanner."""
from __future__ import annotations

import base64
import copy
import json
import os
import secrets
import sqlite3
import threading
import time
import uuid
from typing import Literal, Optional
from datetime import date, datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import i18n, itsm, register, traffic
from .scanner import engine, scoring

DATA = Path(os.environ.get("DATA_DIR", "/data"))
DATA.mkdir(parents=True, exist_ok=True)
DB = DATA / "pqsjekk.db"
STATIC = Path(__file__).parent / "static"
USER = os.environ.get("PQ_USER", "")
PASS = os.environ.get("PQ_PASS", "")
MAX_PARALLEL = int(os.environ.get("MAX_PARALLEL_SCANS", "2"))
DEFAULT_LANG = os.environ.get("DEFAULT_LANG", i18n.REFERENCE).strip()
DEFAULT_LANG = DEFAULT_LANG if i18n.supported(DEFAULT_LANG) else i18n.REFERENCE
DEFAULT_ITSM = os.environ.get("DEFAULT_ITSM", itsm.DEFAULT).strip().lower()
DEFAULT_ITSM = DEFAULT_ITSM if DEFAULT_ITSM in itsm.SYSTEMS else itsm.DEFAULT

app = FastAPI(title="PQ-sjekk", docs_url="/api/docs", redoc_url=None)
_lock = threading.Lock()
_live: dict[str, dict] = {}
_sem = threading.Semaphore(MAX_PARALLEL)


def db():
    c = sqlite3.connect(DB, timeout=10)
    c.row_factory = sqlite3.Row
    return c


with db() as c:
    c.execute("""CREATE TABLE IF NOT EXISTS scans (
        id TEXT PRIMARY KEY, created TEXT, finished TEXT, status TEXT, name TEXT,
        request TEXT, score INTEGER, band TEXT, services INTEGER, result TEXT, error TEXT)""")
    c.execute("UPDATE scans SET status='failed', error='avbrutt ved omstart' WHERE status IN ('queued','running')")
    # Systemregister (issue #9/#10): manuelle felter per vert og per tjeneste, uavhengig av skanningene
    c.execute("""CREATE TABLE IF NOT EXISTS assets (
        host TEXT PRIMARY KEY, product TEXT, owner TEXT, criticality TEXT, long_term INTEGER,
        internet INTEGER, notes TEXT, updated TEXT)""")
    c.execute("""CREATE TABLE IF NOT EXISTS mitigations (
        svc TEXT PRIMARY KEY, reason TEXT, path TEXT, measures TEXT, measures_note TEXT, milestone TEXT,
        updated TEXT)""")
    # Observert trafikk fra Zeek (issue #11): bare aggregater per skann, aldri rålinjer
    c.execute("CREATE TABLE IF NOT EXISTS traffic (scan_id TEXT PRIMARY KEY, summary TEXT, updated TEXT)")


@app.middleware("http")
async def basic_auth(request: Request, call_next):
    if USER and request.url.path != "/healthz":
        h = request.headers.get("authorization", "")
        ok = False
        if h.startswith("Basic "):
            try:
                u, p = base64.b64decode(h[6:]).decode().split(":", 1)
                ok = secrets.compare_digest(u, USER) and secrets.compare_digest(p, PASS)
            except Exception:
                ok = False
        if not ok:
            return Response(status_code=401, headers={"WWW-Authenticate": 'Basic realm="PQ-sjekk"'})
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:"
    return resp


class ScanRequest(BaseModel):
    targets: str = Field(..., min_length=1, max_length=20000)
    name: str = ""
    profiles: list[str] = ["web", "ssh", "vpn", "mail"]
    extra_ports: str = ""
    discover: bool = True
    enum_groups: Literal["auto", "on", "off"] = "auto"  # TLS-gruppekartlegging (issue #8)


def _worker(sid: str, req: ScanRequest):
    def progress(phase, done, total, msg):
        with _lock:
            st = _live.setdefault(sid, {})
            st.update({"phase": phase, "done": done, "total": total, "msg": msg})
            st.setdefault("log", []).append(msg)
            st["log"] = st["log"][-40:]

    with _sem:
        with db() as c:
            c.execute("UPDATE scans SET status='running' WHERE id=?", (sid,))
        try:
            raw = engine.run_scan(req.targets, req.profiles, req.extra_ports, req.discover, progress,
                                  req.enum_groups)
            analysis = scoring.analyze(raw, date.today(), DEFAULT_LANG)
            result = {**raw, "analysis": analysis}
            with db() as c:
                c.execute("""UPDATE scans SET status='done', finished=?, score=?, band=?, services=?, result=?
                             WHERE id=?""", (datetime.now(timezone.utc).isoformat(), analysis["score"],
                                             analysis["band"]["key"], len(raw["services"]),
                                             json.dumps(result, default=str), sid))
        except Exception as e:  # noqa: BLE001
            with db() as c:
                c.execute("UPDATE scans SET status='failed', finished=?, error=? WHERE id=?",
                          (datetime.now(timezone.utc).isoformat(), f"{e.__class__.__name__}: {e}", sid))
        finally:
            with _lock:
                _live.pop(sid, None)


@app.post("/api/scans")
def create_scan(req: ScanRequest):
    if engine.scan_mode() == "public" and not (USER and PASS):
        raise HTTPException(403, "SCAN_MODE=public krever innlogging (sett PQ_USER og PQ_PASS)")
    sid = uuid.uuid4().hex[:12]
    name = req.name.strip() or req.targets.strip().split()[0][:60]
    with db() as c:
        c.execute("INSERT INTO scans (id, created, status, name, request) VALUES (?,?,?,?,?)",
                  (sid, datetime.now(timezone.utc).isoformat(), "queued", name, req.model_dump_json()))
    threading.Thread(target=_worker, args=(sid, req), daemon=True).start()
    return {"id": sid}


@app.get("/api/scans")
def list_scans():
    with db() as c:
        rows = c.execute("SELECT id, created, finished, status, name, score, band, services, error "
                         "FROM scans ORDER BY created DESC LIMIT 200").fetchall()
    return [dict(r) for r in rows]


def _lang(lang: str | None) -> str:
    if lang is None or lang == "":
        return DEFAULT_LANG
    if not i18n.supported(lang):
        raise HTTPException(400, f"lang må være en av {', '.join(i18n.available())}")
    return lang


def _load(sid: str) -> dict:
    with db() as c:
        r = c.execute("SELECT * FROM scans WHERE id=?", (sid,)).fetchone()
    if not r:
        raise HTTPException(404)
    d = dict(r)
    d["request"] = json.loads(d["request"] or "{}")
    d["result"] = json.loads(d["result"]) if d["result"] else None
    return d


def _traffic_summary(sid: str) -> dict | None:
    with db() as c:
        r = c.execute("SELECT summary FROM traffic WHERE scan_id=?", (sid,)).fetchone()
    return json.loads(r["summary"]) if r else None


def _localize(d: dict, lang: str) -> dict:
    """Regner analysen på nytt fra rådata når ønsket språk avviker fra det som er lagret,
    eller når observert trafikk (Zeek) er importert for skannet."""
    res = d.get("result")
    summary = _traffic_summary(d["id"]) if res else None
    if summary:
        res = copy.deepcopy(res)
        traffic.attach(res, summary)
        d["result"] = res
    elif not res or (res.get("analysis") or {}).get("lang", i18n.REFERENCE) == lang:
        return d
    raw = copy.deepcopy({k: v for k, v in res.items() if k != "analysis"})
    try:
        day = date.fromisoformat((d.get("finished") or d.get("created") or "")[:10])
    except ValueError:
        day = None
    d["result"] = {**raw, "analysis": scoring.analyze(raw, day, lang)}
    return d


def _registry() -> tuple[dict, dict]:
    with db() as c:
        assets = {r["host"]: {**dict(r), "internet": None if r["internet"] is None else bool(r["internet"])}
                  for r in c.execute("SELECT * FROM assets")}
        mits = {r["svc"]: {**dict(r), "measures": json.loads(r["measures"] or "[]")}
                for r in c.execute("SELECT * FROM mitigations")}
    return assets, mits


def _enrich(d: dict, lang: str) -> dict:
    if d.get("result") and d["result"].get("analysis"):
        register.enrich(d["result"], *_registry(), lang)
    return d


def _done(sid: str, lang: str) -> dict:
    d = _enrich(_localize(_load(sid), lang), lang)
    if d["status"] != "done" or not d["result"]:
        raise HTTPException(409, "Skanningen er ikke ferdig")
    return d


@app.get("/api/scans/{sid}")
def get_scan(sid: str, lang: str | None = None):
    lg = _lang(lang)
    d = _enrich(_localize(_load(sid), lg), lg)
    with _lock:
        d["progress"] = dict(_live.get(sid, {}))
    return d


@app.delete("/api/scans/{sid}")
def delete_scan(sid: str):
    with db() as c:
        c.execute("DELETE FROM scans WHERE id=? AND status NOT IN ('queued','running')", (sid,))
        c.execute("DELETE FROM traffic WHERE scan_id NOT IN (SELECT id FROM scans)")
    return {"ok": True}


@app.get("/api/scans/{sid}/export.json")
def export_json(sid: str, lang: str | None = None):
    d = get_scan(sid, lang)
    return JSONResponse(d, headers={"Content-Disposition": f'attachment; filename="pqsjekk-{sid}.json"'})




def _cnsa_cell(c: dict | None) -> str:
    if not c:
        return ""
    return ("2.0" if c["2.0"] else "1.0" if c["1.0"] else "–") + ("" if c["complete"] else "*")


@app.get("/api/scans/{sid}/services.csv")
def export_csv(sid: str, lang: str | None = None):
    lg = _lang(lang)
    d = _localize(_load(sid), lg)
    rows = []
    for s in (d["result"] or {}).get("services", []):
        leaf = (s.get("chain") or [{}])[0]
        rows.append([s["id"], s["host"], s["ip"], s["port"], s["channel"], s.get("kex_state"),
                     s.get("kex_group") or "", s.get("versions", {}).get("TLS 1.3", ""),
                     s.get("vendor_detected") or "", leaf.get("key", {}).get("label", ""),
                     (leaf.get("not_after") or "")[:10], _cnsa_cell(s.get("cnsa"))])
    return Response(itsm.write_csv(i18n.section(lg, "csv")["services"], rows, delimiter=";"), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="pqsjekk-{sid}.csv"'})


# ------------------------------------------------------------ systemregister (#9, #10)
class AssetIn(BaseModel):
    product: str = Field("", max_length=200)
    owner: str = Field("", max_length=200)
    criticality: Literal["", "low", "medium", "high", "critical"] = ""
    long_term: bool = False
    internet: Optional[bool] = None  # None = automatisk (offentlig IP)
    notes: str = Field("", max_length=1000)


class MitigationIn(BaseModel):
    reason: str = Field(..., min_length=1, max_length=1000)
    path: Literal["poam", "replace", "isolate", "accept"] = "poam"
    measures: list[Literal["segment", "restrict_path", "pq_tunnel", "short_rekey", "disable_service", "monitor"]] = \
        Field(default_factory=list, max_length=10)
    measures_note: str = Field("", max_length=1000)
    milestone: Optional[date] = None


def _check_key(key: str, rx) -> str:
    key = register.host_key(key) if rx is register.HOST_RE else key.strip().lower()
    if not rx.match(key):
        raise HTTPException(400, "ugyldig nøkkel")
    return key


@app.get("/api/register")
def get_register():
    assets, mits = _registry()
    return {"assets": assets, "mitigations": mits}


@app.put("/api/register/assets/{host}")
def put_asset(host: str, a: AssetIn):
    k = _check_key(host, register.HOST_RE)
    with db() as c:
        c.execute("REPLACE INTO assets (host, product, owner, criticality, long_term, internet, notes, updated) "
                  "VALUES (?,?,?,?,?,?,?,?)",
                  (k, a.product.strip(), a.owner.strip(), a.criticality, int(a.long_term),
                   None if a.internet is None else int(a.internet), a.notes.strip(),
                   datetime.now(timezone.utc).isoformat()))
    return {"ok": True, "host": k}


@app.delete("/api/register/assets/{host}")
def delete_asset(host: str):
    k = _check_key(host, register.HOST_RE)
    with db() as c:
        c.execute("DELETE FROM assets WHERE host=?", (k,))
    return {"ok": True}


@app.put("/api/register/mitigations/{svc:path}")
def put_mitigation(svc: str, m: MitigationIn):
    k = _check_key(svc, register.SVC_RE)
    with db() as c:
        c.execute("REPLACE INTO mitigations (svc, reason, path, measures, measures_note, milestone, updated) "
                  "VALUES (?,?,?,?,?,?,?)",
                  (k, m.reason.strip(), m.path, json.dumps(sorted(set(m.measures))), m.measures_note.strip(),
                   m.milestone.isoformat() if m.milestone else None, datetime.now(timezone.utc).isoformat()))
    return {"ok": True, "svc": k}


@app.delete("/api/register/mitigations/{svc:path}")
def delete_mitigation(svc: str):
    k = _check_key(svc, register.SVC_RE)
    with db() as c:
        c.execute("DELETE FROM mitigations WHERE svc=?", (k,))
    return {"ok": True}


@app.get("/api/scans/{sid}/inventory.csv")
def export_inventory(sid: str, lang: str | None = None):
    lg = _lang(lang)
    d = _done(sid, lg)
    return Response(register.inventory_csv(d["result"], lg), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="pqsjekk-{sid}-inventar.csv"'})


@app.get("/api/scans/{sid}/poam")
def export_poam(sid: str, lang: str | None = None, format: str = "csv", system: str | None = None):
    lg = _lang(lang)
    d = _done(sid, lg)
    if format == "csv":
        return Response(register.poam_csv(d["result"], lg), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="pqsjekk-{sid}-poam.csv"'})
    if format != "text":
        raise HTTPException(400, "format må være csv eller text")
    sys_id = (system or DEFAULT_ITSM).lower()
    if sys_id not in itsm.SYSTEMS:
        raise HTTPException(400, "ukjent system")
    return PlainTextResponse(register.poam_text(d["result"], d["name"], sys_id, lg))


# ------------------------------------------------------------ observert trafikk (#11)
@app.post("/api/scans/{sid}/traffic")
async def import_traffic(sid: str, request: Request, lang: str | None = None):
    """Rå Zeek ssl.log/ssh.log (TSV eller JSON, ev. gzip) i forespørselens kropp. Flere filer legges sammen."""
    lg = _lang(lang)
    d = _load(sid)
    if d["status"] != "done":
        raise HTTPException(409, "Skanningen er ikke ferdig")
    buf = bytearray()
    async for chunk in request.stream():
        buf += chunk
        if len(buf) > traffic.MAX_BYTES:
            raise HTTPException(413, i18n.section(lg, "report")["traffic"]["err_too_large"])
    try:
        summary = traffic.summarize(bytes(buf), _traffic_summary(sid))
    except traffic.TrafficError as e:
        raise HTTPException(400, i18n.section(lg, "report")["traffic"].get(f"err_{e}", str(e)))
    with db() as c:
        c.execute("REPLACE INTO traffic (scan_id, summary, updated) VALUES (?,?,?)",
                  (sid, json.dumps(summary), datetime.now(timezone.utc).isoformat()))
    return {"ok": True, "added": summary["last_added"], "files": summary["files"], "records": summary["records"],
            "skipped": summary["skipped"],
            "servers": len(summary["servers"])}


@app.delete("/api/scans/{sid}/traffic")
def delete_traffic(sid: str):
    with db() as c:
        c.execute("DELETE FROM traffic WHERE scan_id=?", (sid,))
    return {"ok": True}


@app.get("/api/itsm")
def itsm_systems():
    return {"default": DEFAULT_ITSM, "systems": itsm.systems()}


@app.get("/api/scans/{sid}/ticket")
def export_ticket(sid: str, system: str | None = None, lang: str | None = None, format: str = "text"):
    """Sak for valgt ITSM-system: hovedsak + deloppgave per funn, som tekst eller CSV for import."""
    system = (system or DEFAULT_ITSM).lower()
    if system not in itsm.SYSTEMS:
        raise HTTPException(400, "Ukjent system. Se /api/itsm for gyldige verdier.")
    if format not in ("text", "csv"):
        raise HTTPException(400, "format må være text eller csv")
    lg = _lang(lang)
    d = _done(sid, lg)
    a = d["result"]["analysis"]
    if format == "csv":
        return Response(itsm.ticket_csv(d, a, system, lg), media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="pqsjekk-{sid}-{system}.csv"'})
    return PlainTextResponse(itsm.ticket_text(d, a, system, lg))


@app.get("/api/scans/{sid}/footprints.txt")
def export_footprints(sid: str, lang: str | None = None):
    """Bakoverkompatibelt alias for /ticket?system=footprints."""
    return export_ticket(sid, "footprints", lang, "text")


@app.get("/api/config")
def config():
    pol = engine.policy()
    return {"allow": pol["allow"], "allow_domains": pol["allow_domains"], "mode": pol["mode"],
            "auth": bool(USER), "max_hosts": engine.MAX_HOSTS,
            "profiles": {k: sorted(v) for k, v in engine.PROFILES.items()},
            "default_profiles": list(engine.DEFAULT_PROFILES), "langs": i18n.available(),
            "languages": [i18n.meta(c) for c in i18n.available()],
            "demo": os.environ.get("DEMO", "") == "1",
            "enum_groups": engine.enum_mode_default(), "enum_max": engine.TLS_ENUM_MAX,
            "default_lang": DEFAULT_LANG, "itsm": itsm.systems(), "default_itsm": DEFAULT_ITSM}


@app.get("/api/i18n/{lang}")
def ui_strings(lang: str):
    """UI-tekster for ett språk, med manglende nøkler fylt fra fallback-kjeden."""
    if not i18n.supported(lang):
        raise HTTPException(404, "Ukjent språk")
    return {"meta": i18n.meta(lang), "ui": i18n.section(lang, "ui")}


@app.get("/healthz")
def health():
    return {"ok": True, "time": time.time()}


app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/")
@app.get("/scan/{sid}")
def index(sid: str | None = None):
    return FileResponse(STATIC / "index.html")
