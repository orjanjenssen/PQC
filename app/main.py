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
from typing import Literal
from datetime import date, datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import i18n, itsm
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


def _localize(d: dict, lang: str) -> dict:
    """Regner analysen på nytt fra rådata når ønsket språk avviker fra det som er lagret."""
    res = d.get("result")
    if not res or (res.get("analysis") or {}).get("lang", i18n.REFERENCE) == lang:
        return d
    raw = copy.deepcopy({k: v for k, v in res.items() if k != "analysis"})
    try:
        day = date.fromisoformat((d.get("finished") or d.get("created") or "")[:10])
    except ValueError:
        day = None
    d["result"] = {**raw, "analysis": scoring.analyze(raw, day, lang)}
    return d


def _done(sid: str, lang: str) -> dict:
    d = _localize(_load(sid), lang)
    if d["status"] != "done" or not d["result"]:
        raise HTTPException(409, "Skanningen er ikke ferdig")
    return d


@app.get("/api/scans/{sid}")
def get_scan(sid: str, lang: str | None = None):
    d = _localize(_load(sid), _lang(lang))
    with _lock:
        d["progress"] = dict(_live.get(sid, {}))
    return d


@app.delete("/api/scans/{sid}")
def delete_scan(sid: str):
    with db() as c:
        c.execute("DELETE FROM scans WHERE id=? AND status NOT IN ('queued','running')", (sid,))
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
