"""PQ-sjekk – on-prem Post-Quantum Readiness-skanner."""
from __future__ import annotations

import base64
import json
import os
import secrets
import sqlite3
import threading
import time
import uuid
from datetime import date, datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .scanner import engine, scoring

DATA = Path(os.environ.get("DATA_DIR", "/data"))
DATA.mkdir(parents=True, exist_ok=True)
DB = DATA / "pqsjekk.db"
STATIC = Path(__file__).parent / "static"
USER = os.environ.get("PQ_USER", "")
PASS = os.environ.get("PQ_PASS", "")
MAX_PARALLEL = int(os.environ.get("MAX_PARALLEL_SCANS", "2"))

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
            raw = engine.run_scan(req.targets, req.profiles, req.extra_ports, req.discover, progress)
            analysis = scoring.analyze(raw, date.today())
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


@app.get("/api/scans/{sid}")
def get_scan(sid: str):
    with db() as c:
        r = c.execute("SELECT * FROM scans WHERE id=?", (sid,)).fetchone()
    if not r:
        raise HTTPException(404)
    d = dict(r)
    d["request"] = json.loads(d["request"] or "{}")
    d["result"] = json.loads(d["result"]) if d["result"] else None
    with _lock:
        d["progress"] = dict(_live.get(sid, {}))
    return d


@app.delete("/api/scans/{sid}")
def delete_scan(sid: str):
    with db() as c:
        c.execute("DELETE FROM scans WHERE id=? AND status NOT IN ('queued','running')", (sid,))
    return {"ok": True}


@app.get("/api/scans/{sid}/export.json")
def export_json(sid: str):
    d = get_scan(sid)
    return JSONResponse(d, headers={"Content-Disposition": f'attachment; filename="pqsjekk-{sid}.json"'})


@app.get("/api/scans/{sid}/services.csv")
def export_csv(sid: str):
    d = get_scan(sid)
    rows = ["id;host;ip;port;kanal;tilstand;nøkkelutveksling;tls1.3;leverandør;sertifikatnøkkel;utløper"]
    for s in (d["result"] or {}).get("services", []):
        leaf = (s.get("chain") or [{}])[0]
        rows.append(";".join(str(x) for x in [
            s["id"], s["host"], s["ip"], s["port"], s["channel"], s.get("kex_state"), s.get("kex_group") or "",
            s.get("versions", {}).get("TLS 1.3", ""), s.get("vendor_detected") or "",
            leaf.get("key", {}).get("label", ""), leaf.get("not_after", "")[:10]]))
    return PlainTextResponse("﻿" + "\n".join(rows), media_type="text/csv",
                             headers={"Content-Disposition": f'attachment; filename="pqsjekk-{sid}.csv"'})


@app.get("/api/scans/{sid}/footprints.txt")
def export_footprints(sid: str):
    """Sakstekst for Footprints: hovedsak + deloppgaver per funn."""
    d = get_scan(sid)
    a = d["result"]["analysis"]
    svc = {s["id"]: f'{s["host"]}:{s["port"]}' for s in d["result"]["services"]}
    lines = [f"TITTEL: PQC-beredskap – {d['name']} – score {a['score']}/100 ({a['band']['label']})", "",
             f"Skannet: {d['created'][:16].replace('T', ' ')} UTC – {len(svc)} tjenester", "",
             "Score per dimensjon:"]
    lines += [f"  - {x['label']}: {x['score']} ({x['band']['label']}, vekt {x['weight']} %)" for x in a["dimensions"]]
    lines += ["", "DELOPPGAVER:"]
    for f in a["findings"]:
        if f["kind"] == "good":
            continue
        tg = ", ".join(svc.get(t, t) for t in f["targets"][:15])
        lines += [f"[{f['id']}] {f['title']}  (frist: {f['bucket']} dager)",
                  f"    Berørt: {tg}" + (" …" if len(f["targets"]) > 15 else ""),
                  f"    Tiltak: {f['fix']}"]
        if f.get("cisco"):
            lines += ["    Cisco-eksempel:"] + [f"      {l}" for l in f["cisco"].splitlines()]
        lines.append("")
    return PlainTextResponse("\n".join(lines))


@app.get("/api/config")
def config():
    pol = engine.policy()
    return {"allow": pol["allow"], "allow_domains": pol["allow_domains"], "mode": pol["mode"],
            "auth": bool(USER), "max_hosts": engine.MAX_HOSTS,
            "profiles": {k: sorted(v) for k, v in engine.PROFILES.items()}}


@app.get("/healthz")
def health():
    return {"ok": True, "time": time.time()}


app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/")
@app.get("/scan/{sid}")
def index(sid: str | None = None):
    return FileResponse(STATIC / "index.html")
