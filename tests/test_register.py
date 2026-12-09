"""Issue #9 (systemregister/inventar) og #10 (POA&M) via API-et."""
from __future__ import annotations

import base64
import json
from datetime import date

import pytest

from app.scanner import scoring

from .test_policy import _client


def _svc(i, host, ip, port, probe="tls", transport="tcp", **kw):
    s = {"id": f"S{i:03d}", "host": host, "ip": ip, "port": port, "probe": probe, "channel": "web",
         "transport": transport, "kex_state": "classical", "kex_group": "x25519",
         "versions": {"TLS 1.3": False, "TLS 1.2": True, "TLS 1.0": True}}
    s.update(kw)
    return s


def _insert(c, sid, services, name="test"):
    import app.main as m
    raw = {"services": services, "domain_info": {"domains": {}, "skipped": []}, "log": [], "candidates": len(services),
           "duration_s": 1}
    a = scoring.analyze(json.loads(json.dumps(raw)), date(2026, 12, 9), "nb")
    with m.db() as db:
        db.execute("INSERT INTO scans (id, created, finished, status, name, request, score, band, services, result) "
                   "VALUES (?,?,?,?,?,?,?,?,?,?)",
                   (sid, "2026-12-09T10:00:00+00:00", "2026-12-09T10:01:00+00:00", "done", name, "{}", a["score"],
                    a["band"]["key"], len(services), json.dumps({**raw, "analysis": a})))
    return a


@pytest.fixture
def c(monkeypatch, tmp_path):
    return _client(monkeypatch, tmp_path, SCAN_MODE="private", PQ_USER="", PQ_PASS="")


SERVICES = [
    _svc(1, "web.example.org", "10.0.0.5", 443),
    _svc(2, "vpn.example.org", "192.0.2.1", 500, probe="ike", transport="udp", kex_group="ECP-256 (gr.19)",
         versions={}, chosen={"encr": "AES-CBC-128", "prf": "PRF-HMAC-SHA2-256", "integ": "HMAC-SHA2-256-128",
                             "dh": "ECP-256 (gr.19)", "addke": None, "dh_id": 19}),
]


class TestValidation:
    def test_asset_roundtrip_and_key_normalized(self, c):
        r = c.put("/api/register/assets/Web.Example.org.", json={"owner": "Drift", "criticality": "high"})
        assert r.status_code == 200 and r.json()["host"] == "web.example.org"
        assert c.get("/api/register").json()["assets"]["web.example.org"]["owner"] == "Drift"

    @pytest.mark.parametrize("body", [{"criticality": "ekstrem"}, {"owner": "x" * 201}, {"notes": "x" * 1001},
                                      {"long_term": "kanskje"}])
    def test_asset_rejects_bad_input(self, c, body):
        assert c.put("/api/register/assets/web.example.org", json=body).status_code == 422

    @pytest.mark.parametrize("host", ["a b", "<script>", "x" * 254, "a;rm"])
    def test_asset_rejects_bad_host(self, c, host):
        assert c.put(f"/api/register/assets/{host}", json={}).status_code in (400, 404)

    def test_mitigation_roundtrip(self, c):
        body = {"reason": "Fastvare uten PQC", "path": "replace", "measures": ["segment", "monitor"],
                "milestone": "2027-06-30"}
        assert c.put("/api/register/mitigations/vpn.example.org:500/udp", json=body).status_code == 200
        m = c.get("/api/register").json()["mitigations"]["vpn.example.org:500/udp"]
        assert m["measures"] == ["monitor", "segment"] and m["milestone"] == "2027-06-30"
        assert c.delete("/api/register/mitigations/vpn.example.org:500/udp").status_code == 200
        assert c.get("/api/register").json()["mitigations"] == {}

    @pytest.mark.parametrize("svc,body,code", [
        ("vpn.example.org:500/udp", {"reason": ""}, 422),
        ("vpn.example.org:500/udp", {"reason": "x", "path": "ignore"}, 422),
        ("vpn.example.org:500/udp", {"reason": "x", "measures": ["rm -rf"]}, 422),
        ("vpn.example.org:500/udp", {"reason": "x", "milestone": "snart"}, 422),
        ("vpn.example.org:500", {"reason": "x"}, 400),
        ("vpn.example.org:500/icmp", {"reason": "x"}, 400),
    ])
    def test_mitigation_rejects(self, c, svc, body, code):
        assert c.put(f"/api/register/mitigations/{svc}", json=body).status_code == code

    def test_requires_auth(self, monkeypatch, tmp_path):
        cl = _client(monkeypatch, tmp_path, SCAN_MODE="private", PQ_USER="pq", PQ_PASS="hemmelig")
        assert cl.put("/api/register/assets/a.example", json={}).status_code == 401
        h = {"Authorization": "Basic " + base64.b64encode(b"pq:hemmelig").decode()}
        assert cl.put("/api/register/assets/a.example", json={}, headers=h).status_code == 200


class TestScanIntegration:
    def test_enrich_prioritizes_without_changing_score(self, c):
        a0 = _insert(c, "aaaaaaaaaaaa", json.loads(json.dumps(SERVICES)))
        c.put("/api/register/assets/vpn.example.org", json={"owner": "Nettverk", "criticality": "critical",
                                                            "product": "Ruter X 15.9"})
        c.put("/api/register/mitigations/vpn.example.org:500/udp",
              json={"reason": "Ikke støttet", "path": "isolate", "measures": ["pq_tunnel"], "milestone": "2027-03-01"})
        d = c.get("/api/scans/aaaaaaaaaaaa").json()
        a = d["result"]["analysis"]
        assert d["score"] == a0["score"] == a["score"]
        svc = {s["id"]: s for s in d["result"]["services"]}
        assert svc["S002"]["asset"]["flagged"] and svc["S002"]["asset"]["owner"] == "Nettverk"
        assert svc["S002"]["asset"]["internet"] is False  # 192.0.2.0/24 er dokumentasjonsnett, ikke global
        assert svc["S001"]["asset"]["flagged"] is False and svc["S002"]["mitigation"]["path"] == "isolate"
        hosts = a["register"]["hosts"]
        assert hosts[0]["host"] == "vpn.example.org"  # flaggede først
        for p in a["plan"]:
            fl = [i["flagged"] > 0 for i in p["items"]]
            assert fl == sorted(fl, reverse=True)
        (e,) = a["register"]["poam"]
        assert e["product"] == "Ruter X 15.9" and e["criticality"] == "Kritisk" and e["path"] == "Isolering"
        assert "ECP-256 (gr.19)" in e["algorithms"]

    def test_register_follows_host_to_new_scan(self, c):
        c.put("/api/register/assets/web.example.org", json={"owner": "Web-team", "long_term": True})
        _insert(c, "bbbbbbbbbbbb", [_svc(1, "web.example.org", "10.0.0.9", 8443)])
        s = c.get("/api/scans/bbbbbbbbbbbb").json()["result"]["services"][0]
        assert s["asset"]["owner"] == "Web-team" and s["asset"]["flagged"]

    def test_public_ip_is_internet_by_default(self, c):
        _insert(c, "cccccccccccc", [_svc(1, "www.example.com", "93.184.215.14", 443)])
        s = c.get("/api/scans/cccccccccccc").json()["result"]["services"][0]
        assert s["asset"]["internet"] is True and s["asset"]["internet_auto"] and s["asset"]["flagged"]

    def test_inventory_csv_and_formula_protection(self, c):
        _insert(c, "dddddddddddd", json.loads(json.dumps(SERVICES)))
        c.put("/api/register/assets/web.example.org", json={"owner": "=HYPERLINK(\"http://x\")"})
        for lang, head in (("nb", "vert;ip;tjenester;produkt;eier"), ("en", "host;ip;services;product;owner")):
            r = c.get(f"/api/scans/dddddddddddd/inventory.csv?lang={lang}")
            assert r.status_code == 200 and r.text.lstrip("﻿").startswith(head)
        assert "'=HYPERLINK" in r.text

    def test_poam_exports(self, c):
        _insert(c, "eeeeeeeeeeee", json.loads(json.dumps(SERVICES)), name="Testnett")
        empty = c.get("/api/scans/eeeeeeeeeeee/poam?format=text").text
        assert "Ingen tjenester" in empty
        c.put("/api/register/mitigations/vpn.example.org:500/udp",
              json={"reason": "Leverandør uten PQC", "path": "poam", "measures": ["segment"], "measures_note": "ACL 110"})
        csv = c.get("/api/scans/eeeeeeeeeeee/poam?format=csv&lang=en").text
        assert csv.lstrip("﻿").startswith("product;service;affected algorithm") and "vpn.example.org:500/udp" in csv
        md = c.get("/api/scans/eeeeeeeeeeee/poam?format=text&system=markdown").text
        jira = c.get("/api/scans/eeeeeeeeeeee/poam?format=text&system=jira").text
        txt = c.get("/api/scans/eeeeeeeeeeee/poam?format=text&system=footprints").text
        assert md.startswith("# Mitigeringsplan (POA&M) – Testnett") and "- **begrunnelse:** Leverandør uten PQC" in md
        assert jira.startswith("h1. ") and "* *vei videre:*" in jira
        assert txt.startswith("Mitigeringsplan") and "ACL 110" in txt
        assert c.get("/api/scans/eeeeeeeeeeee/poam?format=pdf").status_code == 400
        assert c.get("/api/scans/eeeeeeeeeeee/poam?format=text&system=ukjent").status_code == 400
