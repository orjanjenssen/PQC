"""Streng TLS-stakk avviser egenbygd ClientHello, men svarer på standard håndtrykk:
tjenesten skal bli «classical», ikke «unverifiable» (feil funnet mot IIS/Schannel på kart.kystverket.no)."""
from __future__ import annotations

from app.scanner import tls


def test_stdlib_handshake_upgrades_to_classical(monkeypatch):
    def boom(*a, **k):
        raise tls.TLSAlert(2, 50)  # decode_error, som Schannel gir

    monkeypatch.setattr(tls, "probe_hybrid", boom)
    monkeypatch.setattr(tls, "probe_classical13", boom)
    monkeypatch.setattr(tls, "probe_version", boom)
    monkeypatch.setattr(tls, "fetch_chain", lambda *a, **k: {
        "negotiated_version": "TLSv1.2", "negotiated_cipher": "ECDHE-RSA-AES256-SHA384",
        "chain": [{"key": {"type": "RSA", "bits": 2048, "label": "RSA-2048"}, "sig_hash": "sha256",
                   "expired": False, "self_signed": False, "days_left": 183, "lifetime_days": 198}],
        "server_header": "Microsoft-IIS/10.0"})

    r = tls.scan_tls("198.51.100.10", 443, sni="iis.test", timeout=2)
    assert r["kex_state"] == "classical"
    assert r["versions"]["TLS 1.2"] is True
    assert r["versions"].get("TLS 1.3") in (False, None)
    assert r["hello_rejected"] is True
    assert r["tls12_cipher"] == "ECDHE-RSA-AES256-SHA384"
    assert any("standardbiblioteket" in e for e in r["errors"])


def test_no_answer_stays_unverifiable(monkeypatch):
    def boom(*a, **k):
        raise tls.TLSAlert(2, 50)

    monkeypatch.setattr(tls, "probe_hybrid", boom)
    monkeypatch.setattr(tls, "probe_classical13", boom)
    monkeypatch.setattr(tls, "probe_version", boom)
    monkeypatch.setattr(tls, "fetch_chain", lambda *a, **k: {})  # ingen TLS i det hele tatt
    r = tls.scan_tls("198.51.100.11", 443, sni="dead.test", timeout=2)
    assert r.get("kex_state", "unverifiable") == "unverifiable"
    assert not r.get("hello_rejected")
