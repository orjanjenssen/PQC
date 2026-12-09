"""ITSM-sakseksport (issue #18) og språkvalg i API (issue #19)."""
from __future__ import annotations

import csv
import io
import json
from datetime import date

import pytest

from app import itsm
from app.scanner import scoring

from .test_policy import _client
from .test_vendors_scoring import _scan


def _stored(lang="nb", name="Testnett"):
    raw = _scan()
    raw["services"][0]["server_header"] = "=HYPERLINK(\"http://evil\")"  # formel-injeksjon fra fjern server
    raw["services"][0]["host"] = "=cmd|' /C calc'!A0"
    a = scoring.analyze(json.loads(json.dumps(raw)), date(2026, 12, 1), lang)
    return {"id": "abc", "name": name, "created": "2026-12-01T10:00:00", "finished": "2026-12-01T10:05:00",
            "status": "done", "result": {**raw, "analysis": a}}, a


@pytest.mark.parametrize("system", list(itsm.SYSTEMS))
@pytest.mark.parametrize("lang", ["nb", "en"])
def test_ticket_text_all_systems(system, lang):
    d, a = _stored(lang)
    t = itsm.ticket_text(d, a, system, lang)
    assert "Testnett" in t and str(a["score"]) in t
    for f in a["findings"]:
        if f["kind"] != "good":
            assert f"[{f['id']}]" in t
    fmt = itsm.SYSTEMS[system][1]
    if fmt == "jira":
        assert t.startswith("h1. ") and "{code}" in t
    elif fmt == "markdown":
        assert t.startswith("# ") and "```" in t
    else:
        assert t.startswith("TITTEL:" if lang == "nb" else "TITLE:")


def test_priority_mapping():
    assert itsm.prio({"kind": "vuln", "severity": "high"}) == 1
    assert itsm.prio({"kind": "vuln", "severity": "low"}) == 2
    assert itsm.prio({"kind": "transition", "severity": "high"}) == 2
    assert itsm.prio({"kind": "transition", "severity": "medium"}) == 3
    assert itsm.prio({"kind": "info", "severity": "low"}) == 4
    for scheme in itsm.PRIORITY.values():
        assert set(scheme) == {1, 2, 3, 4}


@pytest.mark.parametrize("system,first", [("jira", "Issue Id"), ("servicenow", "number"),
                                          ("bmc_helix", "Ref"), ("topdesk", "ref")])
def test_ticket_csv_parent_child(system, first):
    d, a = _stored()
    rows = list(csv.reader(io.StringIO(itsm.ticket_csv(d, a, system, "nb").lstrip("﻿"))))
    assert rows[0][0] == first
    n = sum(1 for f in a["findings"] if f["kind"] != "good")
    assert len(rows) == 2 + n           # header + hovedsak + én rad per funn
    parent_id = rows[1][0]
    assert all(r[1] == parent_id for r in rows[2:])
    if system == "jira":
        assert rows[1][2] == "Task" and all(r[2] == "Sub-task" for r in rows[2:])


def test_csv_formula_injection_neutralized():
    d, a = _stored()
    text = itsm.ticket_csv(d, a, "generic", "nb")
    for row in csv.reader(io.StringIO(text.lstrip("﻿"))):
        for cell in row:
            assert not cell.startswith(("=", "+", "-", "@")), cell
    assert itsm.safe_cell("=1+1") == "'=1+1" and itsm.safe_cell("ok") == "ok" and itsm.safe_cell(None) == ""


def test_unknown_system_falls_back():
    d, a = _stored()
    assert itsm.ticket_text(d, a, "finnes-ikke", "nb").startswith("TITTEL:")


# ---------------------------------------------------------------- API
def _insert(m, lang="nb"):
    d, a = _stored(lang)
    with m.db() as c:
        c.execute("INSERT INTO scans (id, created, finished, status, name, request, score, band, services, result) "
                  "VALUES (?,?,?,?,?,?,?,?,?,?)", ("abc", d["created"], d["finished"], "done", d["name"], "{}",
                                                   a["score"], a["band"]["key"], 2, json.dumps(d["result"])))
        c.execute("INSERT INTO scans (id, created, status, name, request) VALUES (?,?,?,?,?)",
                  ("run", d["created"], "running", "x", "{}"))


@pytest.fixture
def api(monkeypatch, tmp_path):
    c = _client(monkeypatch, tmp_path, PQ_USER="", PQ_PASS="", DEFAULT_LANG="nb", DEFAULT_ITSM="servicenow")
    import app.main as m
    _insert(m)
    return c


def test_api_itsm_list_and_config(api):
    r = api.get("/api/itsm").json()
    assert r["default"] == "servicenow" and {s["id"] for s in r["systems"]} == set(itsm.SYSTEMS)
    cfg = api.get("/api/config").json()
    assert cfg["default_lang"] == "nb" and cfg["langs"] == ["nb", "en"] and cfg["default_itsm"] == "servicenow"


def test_api_ticket_variants(api):
    t = api.get("/api/scans/abc/ticket?system=jira&lang=en")
    assert t.status_code == 200 and t.text.startswith("h1. PQC readiness")
    c = api.get("/api/scans/abc/ticket?system=jira&format=csv")
    assert c.status_code == 200 and "text/csv" in c.headers["content-type"]
    assert "attachment" in c.headers["content-disposition"] and "Issue Id" in c.text
    # standard fra DEFAULT_ITSM
    assert api.get("/api/scans/abc/ticket").status_code == 200
    # bakoverkompatibelt alias
    fp = api.get("/api/scans/abc/footprints.txt")
    assert fp.status_code == 200 and fp.text.startswith("TITTEL: PQC-beredskap")


@pytest.mark.parametrize("url,code", [
    ("/api/scans/abc/ticket?system=evil", 400),
    ("/api/scans/abc/ticket?format=xlsx", 400),
    ("/api/scans/abc/ticket?lang=de", 400),
    ("/api/scans/nope/ticket", 404),
    ("/api/scans/run/ticket", 409),
])
def test_api_ticket_errors(api, url, code):
    assert api.get(url).status_code == code


def test_api_lang_recomputes_analysis(api):
    nb = api.get("/api/scans/abc").json()["result"]["analysis"]
    en = api.get("/api/scans/abc?lang=en").json()["result"]["analysis"]
    assert nb["lang"] == "nb" and en["lang"] == "en"
    assert nb["score"] == en["score"]
    assert nb["band"]["label"] != en["band"]["label"]
    assert [f["key"] for f in nb["findings"]] == [f["key"] for f in en["findings"]]


def test_api_services_csv_lang_and_injection(api):
    nb = api.get("/api/scans/abc/services.csv").text
    en = api.get("/api/scans/abc/services.csv?lang=en").text
    assert "nøkkelutveksling" in nb.splitlines()[0] and "key_exchange" in en.splitlines()[0]
    for row in csv.reader(io.StringIO(nb.lstrip("﻿")), delimiter=";"):
        assert not any(c.startswith(("=", "+", "@")) for c in row)
