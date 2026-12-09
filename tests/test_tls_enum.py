"""Issue #8: kartlegging av alle TLS-grupper serveren godtar (mot ekte lokale OpenSSL-servere)."""
from __future__ import annotations

import ssl
import warnings
from datetime import date

import pytest

from app.scanner import engine, scoring, tls

from .stubs import SSLServer
from .test_policy import _client

warnings.filterwarnings("ignore", category=DeprecationWarning)

needs_mlkem = pytest.mark.skipif(not ssl.OPENSSL_VERSION.startswith("OpenSSL 3.") or
                                 tuple(int(x) for x in ssl.OPENSSL_VERSION.split()[1].split(".")[:2]) < (3, 5),
                                 reason="krever OpenSSL 3.5+ for ML-KEM")


def scan(srv, enum=True):
    return tls.scan_tls("127.0.0.1", srv.port, sni="pq.test", timeout=3, enum_groups=enum)


@needs_mlkem
def test_openssl35_default_groups():
    with SSLServer(key_type="ec") as srv:
        r = scan(srv)
    acc = r["accepted_groups"]
    assert {"X25519MLKEM768", "x25519", "secp256r1", "secp384r1"} <= set(acc["TLS 1.3"])
    assert "SecP384r1MLKEM1024" not in acc["TLS 1.3"]  # ikke i OpenSSL 3.5s standardliste
    assert "X25519Kyber768Draft00" not in acc["TLS 1.3"]
    assert not r.get("hybrid_not_preferred")


def test_single_curve_tls13_and_tls12():
    with SSLServer(lambda c: c.set_ecdh_curve("secp384r1"), key_type="ec") as srv:
        r = scan(srv)
    assert r["accepted_groups"] == {"TLS 1.3": ["secp384r1"], "TLS 1.2": ["secp384r1"]}


def test_tls12_curve_differs_from_ecdsa_cert_curve():
    """ECDSA P-384-sertifikat, ECDHE kun P-256: krever andre forsøk med sertifikatkurven (RFC 8422)."""
    def cfg(c):
        c.maximum_version = ssl.TLSVersion.TLSv1_2
        c.set_ecdh_curve("prime256v1")
    with SSLServer(cfg, key_type="ec") as srv:
        r = scan(srv)
    assert r["accepted_groups"] == {"TLS 1.2": ["secp256r1"]}


def test_rsa_tls12_only():
    def cfg(c):
        c.maximum_version = ssl.TLSVersion.TLSv1_2
        c.set_ecdh_curve("secp384r1")
    with SSLServer(cfg) as srv:
        r = scan(srv)
    assert r["accepted_groups"] == {"TLS 1.2": ["secp384r1"]}


def test_off_by_default():
    with SSLServer(key_type="ec") as srv:
        r = scan(srv, enum=False)
    assert "accepted_groups" not in r


def test_hybrid_not_preferred(monkeypatch):
    """Server valgte klassisk selv om hybrid ble tilbudt, men godtar hybrid alene."""
    monkeypatch.setattr(tls, "enumerate_groups",
                        lambda *a, **k: {"TLS 1.3": ["X25519MLKEM768", "secp384r1"]})
    with SSLServer(lambda c: c.set_ecdh_curve("secp384r1"), key_type="ec") as srv:
        r = scan(srv)
    assert r["kex_state"] == "classical" and r["hybrid_not_preferred"] is True


def test_scoring_finding_and_inventory_do_not_change_score():
    base = {"id": "S001", "host": "a", "ip": "10.0.0.1", "port": 443, "probe": "tls", "channel": "web",
            "transport": "tcp", "kex_state": "classical", "kex_group": "x25519", "vendor_detected": None,
            "versions": {"TLS 1.3": True, "TLS 1.2": True},
            "accepted_groups": {"TLS 1.3": ["X25519MLKEM768", "x25519"], "TLS 1.2": ["x25519"]}}
    a1 = scoring.analyze({"services": [dict(base)]}, date(2026, 12, 9))
    a2 = scoring.analyze({"services": [dict(base, hybrid_not_preferred=True)]}, date(2026, 12, 9))
    assert a1["score"] == a2["score"]
    assert "hybrid_not_preferred" in {f["key"] for f in a2["findings"]}
    assert "hybrid_not_preferred" not in {f["key"] for f in a1["findings"]}
    assert dict(a2["inventory"]["tls_groups"]) == {"X25519MLKEM768": 1, "x25519": 1}
    en = scoring.analyze({"services": [dict(base, hybrid_not_preferred=True)]}, date(2026, 12, 9), "en")
    f = next(f for f in en["findings"] if f["key"] == "hybrid_not_preferred")
    assert f["title"].startswith("Hybrid PQ is supported")


@pytest.mark.parametrize("env,req,n,expected", [
    ("auto", "auto", 25, True), ("auto", "auto", 26, False), ("auto", "on", 400, True),
    ("auto", "off", 1, False), ("on", "auto", 400, True), ("on", "off", 1, False),
    ("off", "on", 1, False), ("off", "auto", 1, False), ("tull", "auto", 1, True), ("auto", None, 1, True),
])
def test_enum_decision(monkeypatch, env, req, n, expected):
    monkeypatch.setenv("TLS_ENUM_GROUPS", env)
    assert engine.enum_decision(req, n) is expected


def test_api_validates_and_exposes(monkeypatch, tmp_path):
    c = _client(monkeypatch, tmp_path, SCAN_MODE="private", PQ_USER="", PQ_PASS="", TLS_ENUM_GROUPS="off")
    assert c.get("/api/config").json()["enum_groups"] == "off"
    r = c.post("/api/scans", json={"targets": "10.0.0.1", "enum_groups": "alle"})
    assert r.status_code == 422
