"""Issue #11: import av Zeek ssl.log/ssh.log og sammenstilling med skannet.

Loggene i tests/data er skrevet etter Zeeks dokumenterte format (ASCII-TSV med #fields og JSON med
flate «id.orig_h»-nøkler). De er ikke produsert av en ekte Zeek-installasjon – verifiser mot egne logger.
"""
from __future__ import annotations

import base64
import gzip
import json
from datetime import date
from pathlib import Path

import pytest

from app import traffic

from .test_register import _insert, _svc
from .test_policy import _client

DATA = Path(__file__).parent / "data"
SSL = (DATA / "zeek_ssl.log").read_bytes()
SSH = (DATA / "zeek_ssh.json").read_bytes()


class TestParse:
    def test_tsv_ssl(self):
        S = traffic.summarize(SSL)
        assert S["records"] == 6 and S["skipped"] == 1  # established=F hoppes over
        w = S["servers"]["10.0.0.5:443"]
        assert w["proto"] == "ssl" and w["n"] == 5
        assert w["states"] == {"hybrid": 2, "classical": 3}
        assert w["groups"]["X25519MLKEM768"] == 2  # «unknown-4588» = 0x11EC
        assert w["groups"]["RSA"] == 1 and w["versions"]["TLS 1.0"] == 1
        assert set(w["clients_classical"]) == {"10.1.2.0/24", "10.1.3.0/24"}  # prefiks som standard
        assert S["first_ts"] == 1765188000.0 and S["last_ts"] == 1765188006.0

    def test_json_ssh_and_ipv6(self):
        S = traffic.summarize(SSH)
        assert S["records"] == 3 and S["skipped"] == 1
        assert S["servers"]["10.0.0.6:22"]["states"] == {"hybrid": 1, "classical": 1}
        assert S["servers"]["fd00::6:22"]["states"] == {"hybrid": 1}

    def test_merge_two_files(self):
        S = traffic.summarize(SSH, traffic.summarize(SSL))
        assert S["files"] == 2 and S["records"] == 9 and len(S["servers"]) == 4

    def test_gzip(self):
        assert traffic.summarize(gzip.compress(SSL))["records"] == 6

    def test_gzip_bomb_rejected(self, monkeypatch):
        monkeypatch.setattr(traffic, "MAX_BYTES", 10_000)
        bomb = gzip.compress(b"0" * 5_000_000)
        assert len(bomb) < 10_000
        with pytest.raises(traffic.TrafficError, match="too_large"):
            traffic.summarize(bomb)

    def test_no_records(self):
        with pytest.raises(traffic.TrafficError, match="no_records"):
            traffic.summarize(b"hello\nworld\n")

    @pytest.mark.parametrize("mode,expected", [("full", "10.1.2.20"), ("none", None)])
    def test_client_modes(self, monkeypatch, mode, expected):
        monkeypatch.setenv("TRAFFIC_CLIENTS", mode)
        cl = traffic.summarize(SSL)["servers"]["10.0.0.5:443"]["clients_classical"]
        assert (expected in cl) if expected else cl == {}

    def test_group_names(self):
        assert traffic.tls_group("unknown-4587", None) == "SecP256r1MLKEM768"
        assert traffic.tls_group("unknown-65000", None) == "0xfde8"
        assert traffic.tls_group(None, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384") == "DHE"
        assert traffic.tls_state("SecP384r1MLKEM1024") == "hybrid" and traffic.tls_state("MLKEM1024") == "pq"


@pytest.fixture
def c(monkeypatch, tmp_path):
    return _client(monkeypatch, tmp_path, SCAN_MODE="private", PQ_USER="", PQ_PASS="")


SERVICES = [_svc(1, "web.example.org", "10.0.0.5", 443, kex_state="hybrid", kex_group="X25519MLKEM768",
                 versions={"TLS 1.3": True, "TLS 1.2": True, "TLS 1.0": False}),
            _svc(2, "ssh.example.org", "10.0.0.6", 22, probe="ssh", kex_state="hybrid",
                 kex_group="mlkem768x25519-sha256", versions={})]


class TestApi:
    def test_import_correlate_and_delete(self, c):
        a0 = _insert(c, "aaaaaaaaaaaa", json.loads(json.dumps(SERVICES)))
        r = c.post("/api/scans/aaaaaaaaaaaa/traffic", content=SSL)
        assert r.status_code == 200 and r.json()["records"] == 6
        j = c.post("/api/scans/aaaaaaaaaaaa/traffic", content=gzip.compress(SSH)).json()
        assert j["files"] == 2 and j["added"] == 3 and j["records"] == 9
        d = c.get("/api/scans/aaaaaaaaaaaa").json()
        res, a = d["result"], d["result"]["analysis"]
        assert a["score"] == a0["score"]  # trafikk påvirker ikke scoren
        web = next(s for s in res["services"] if s["id"] == "S001")
        assert web["traffic"]["hybrid"] == 2 and web["traffic"]["classical"] == 3 and web["traffic"]["legacy"] == 1
        keys = {f["key"]: f for f in a["findings"]}
        assert keys["traffic_classical_on_hybrid"]["targets"] == ["S001", "S002"]
        assert keys["traffic_legacy"]["targets"] == ["S001"]
        T = res["traffic"]
        assert T["matched"] == 2 and T["unmatched_count"] == 2
        assert {u["server"] for u in T["unmatched"]} == {"10.0.0.99:8443", "fd00::6:22"}
        assert next(u for u in T["unmatched"] if u["server"] == "10.0.0.99:8443")["sni"] == "shadow.example.org"
        en = c.get("/api/scans/aaaaaaaaaaaa?lang=en").json()["result"]["analysis"]
        assert any(f["title"].startswith("Clients negotiate classical") for f in en["findings"])
        assert c.delete("/api/scans/aaaaaaaaaaaa/traffic").status_code == 200
        d = c.get("/api/scans/aaaaaaaaaaaa").json()
        assert "traffic" not in d["result"] and all("traffic" not in s for s in d["result"]["services"])

    def test_errors(self, c, monkeypatch):
        _insert(c, "bbbbbbbbbbbb", json.loads(json.dumps(SERVICES)))
        r = c.post("/api/scans/bbbbbbbbbbbb/traffic", content=b"tull")
        assert r.status_code == 400 and "ssl.log" in r.json()["detail"]
        monkeypatch.setattr(traffic, "MAX_BYTES", 100)
        assert c.post("/api/scans/bbbbbbbbbbbb/traffic", content=SSL).status_code == 413
        assert c.post("/api/scans/ffffffffffff/traffic", content=SSL).status_code == 404

    def test_scan_delete_removes_traffic(self, c):
        import app.main as m
        _insert(c, "cccccccccccc", json.loads(json.dumps(SERVICES)))
        c.post("/api/scans/cccccccccccc/traffic", content=SSL)
        c.delete("/api/scans/cccccccccccc")
        with m.db() as db:
            assert db.execute("SELECT COUNT(*) FROM traffic").fetchone()[0] == 0

    def test_requires_auth(self, monkeypatch, tmp_path):
        cl = _client(monkeypatch, tmp_path, SCAN_MODE="private", PQ_USER="pq", PQ_PASS="hemmelig")
        assert cl.post("/api/scans/aaaaaaaaaaaa/traffic", content=SSL).status_code == 401
        h = {"Authorization": "Basic " + base64.b64encode(b"pq:hemmelig").decode()}
        assert cl.post("/api/scans/aaaaaaaaaaaa/traffic", content=SSL, headers=h).status_code == 404


def test_score_unchanged_by_attach():
    from app.scanner import scoring
    raw = {"services": json.loads(json.dumps(SERVICES)), "domain_info": {"domains": {}, "skipped": []}}
    a0 = scoring.analyze(json.loads(json.dumps(raw)), date(2026, 12, 9))
    with_t = traffic.attach(json.loads(json.dumps(raw)), traffic.summarize(SSL))
    a1 = scoring.analyze(with_t, date(2026, 12, 9))
    assert a0["score"] == a1["score"] and a0["dimensions"] == a1["dimensions"]
