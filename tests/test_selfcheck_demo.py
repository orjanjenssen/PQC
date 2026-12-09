"""Selvtest-CLI (issue #6) og demo-lab-oppsett (issue #14)."""
from __future__ import annotations

import re
import ssl
from pathlib import Path

import pytest

from app import selfcheck

from .stubs import SSLServer

ROOT = Path(__file__).resolve().parent.parent


def test_selfcheck_respects_policy(monkeypatch, capsys):
    monkeypatch.setenv("SCAN_ALLOW", "10.0.0.0/8")
    monkeypatch.setenv("SCAN_MODE", "private")
    monkeypatch.delenv("SCAN_ALLOW_DOMAINS", raising=False)
    assert selfcheck.check_tls("127.0.0.1", 443) is False
    assert "avvist av skannepolicy" in capsys.readouterr().out


@pytest.mark.skipif(ssl.OPENSSL_VERSION_INFO < (3, 5), reason="krever OpenSSL 3.5+")
def test_selfcheck_hybrid_ok(monkeypatch, capsys):
    monkeypatch.setenv("SCAN_ALLOW", "127.0.0.0/8")
    with SSLServer(key_type="ec") as srv:
        assert selfcheck.check_tls("127.0.0.1", srv.port) is True
    out = capsys.readouterr().out
    assert "[OK  ] TLS" in out and "X25519MLKEM768" in out and "utstedt av" in out


def test_demo_compose_is_isolated():
    """Demoen skal bare kunne skanne sin egen lab og ha egen port, volum og container."""
    y = (ROOT / "docker-compose.demo.yml").read_text(encoding="utf-8")
    assert 'SCAN_ALLOW: "127.0.10.0/24"' in y and 'SCAN_MODE: "private"' in y and 'SCAN_ALLOW_DOMAINS: ""' in y
    assert '"8081:8080"' in y and "pqdemo:/data" in y and "container_name: pqsjekk-demo" in y
    assert 'DEMO: "1"' in y and "0.0.0.0/0" not in y and "privileged: true" not in y and "network_mode: host" not in y


def test_demo_hosts_match_lab():
    lab = (ROOT / "demo" / "lab.py").read_text(encoding="utf-8")
    hosts = dict(re.findall(r'"([a-z0-9-]+)": "(127\.0\.10\.\d+)"', lab))
    y = (ROOT / "docker-compose.demo.yml").read_text(encoding="utf-8")
    compose = dict(re.findall(r'- "([a-z0-9-]+)\.demo\.test:(127\.0\.10\.\d+)"', y))
    assert hosts and hosts == compose
