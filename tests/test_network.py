"""Integrasjonstester mot offentlige servere. Kjøres ikke som standard.

Fra VM-en (eller annen maskin med direkte utgående nett):
    pytest -m network
    PQ_SSH_TARGET=host:22 pytest -m network        # + OpenSSH 10-test

NB: Går trafikken via en TLS-inspiserende proxy, svarer proxyen og ikke målet.
Testen skriver derfor ut sertifikatutsteder så du kan se hvem som faktisk svarte.
"""
from __future__ import annotations

import os

import pytest

from app.scanner import ssh, tls

pytestmark = pytest.mark.network


def test_cloudflare_x25519mlkem768():
    r = tls.scan_tls("www.cloudflare.com", 443, timeout=8)
    issuer = (r.get("chain") or [{}])[0].get("issuer")
    print(f"\nhybrid_probe={r.get('hybrid_probe')} issuer={issuer!r} errors={r['errors']}")
    assert r["kex_state"] == "hybrid", r
    assert r["kex_group"] == "X25519MLKEM768"
    assert r["versions"]["TLS 1.3"] is True


@pytest.mark.skipif(not os.environ.get("PQ_SSH_TARGET"), reason="sett PQ_SSH_TARGET=host[:port] (OpenSSH 10)")
def test_openssh10_mlkem768x25519():
    host, _, port = os.environ["PQ_SSH_TARGET"].partition(":")
    r = ssh.scan_ssh(host, int(port or 22), timeout=8, hostkeys=False)
    print(f"\nbanner={r.get('banner')} kex={r.get('kex')}")
    assert r["kex_state"] == "hybrid", r
    assert "mlkem768x25519-sha256" in r["pq_kex"]
