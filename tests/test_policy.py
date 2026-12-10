"""Skannepolicy: privat standard, SCAN_ALLOW_DOMAINS, SCAN_MODE=public og SSRF-vern (issue #17)."""
from __future__ import annotations

import importlib

import pytest

from app.scanner import engine

NETS = [__import__("ipaddress").ip_network(n) for n in ("10.0.0.0/8", "192.168.0.0/16")]


@pytest.mark.parametrize("ip", ["10.1.2.3", "192.168.1.1"])
def test_allowlisted_private_ok_in_both_modes(ip):
    for mode in ("private", "public"):
        assert engine.check_target("h", ip, NETS, [], mode)[0]


@pytest.mark.parametrize("ip", [
    "8.8.8.8",            # offentlig, men privat modus uten domene
    "127.0.0.1",          # loopback
    "169.254.169.254",    # sky-metadata
    "172.16.0.1",         # privat, ikke i allowlist
    "100.64.0.1",         # CGNAT
    "224.0.0.1",          # multicast
    "0.0.0.0",
    "::1", "fe80::1", "fd00:ec2::254",
])
def test_private_mode_blocks(ip):
    ok, why = engine.check_target("h", ip, NETS, [], "private")
    assert not ok and why


@pytest.mark.parametrize("ip", ["127.0.0.1", "169.254.169.254", "172.16.0.1", "100.64.0.1", "224.0.0.1",
                                "::1", "fe80::1", "fd00:ec2::254", "240.0.0.1"])
def test_public_mode_still_blocks_non_global(ip):
    assert not engine.check_target("h", ip, NETS, [], "public")[0]


def test_public_mode_allows_global():
    assert engine.check_target("www.example.com", "93.184.215.14", NETS, [], "public") == (True, "SCAN_MODE=public")
    assert engine.check_target(None, "2606:4700::6810:7b60", NETS, [], "public")[0]


def test_allow_domains():
    doms = ["example.com"]
    assert engine.check_target("example.com", "93.184.215.14", NETS, doms, "private")[0]
    assert engine.check_target("www.Example.com.", "93.184.215.14", NETS, doms, "private")[0]
    assert not engine.check_target("evil-example.com", "93.184.215.14", NETS, doms, "private")[0]
    assert not engine.check_target("example.com.evil.net", "93.184.215.14", NETS, doms, "private")[0]
    # Domene som peker til intern/metadata-adresse gir ikke tilgang
    assert not engine.check_target("example.com", "169.254.169.254", NETS, doms, "private")[0]
    assert not engine.check_target("example.com", "172.16.5.5", NETS, doms, "private")[0]


def test_build_targets_reports_skipped(monkeypatch):
    monkeypatch.setenv("SCAN_ALLOW", "10.0.0.0/8")
    monkeypatch.setenv("SCAN_MODE", "private")
    monkeypatch.delenv("SCAN_ALLOW_DOMAINS", raising=False)
    svcs, info = engine.build_targets("10.0.0.5 8.8.8.8 169.254.169.254", ["web"], "", False, lambda m: None)
    assert {s["ip"] for s in svcs} == {"10.0.0.5"}
    assert any("8.8.8.8" in x for x in info["skipped"])
    assert any("169.254.169.254" in x for x in info["skipped"])


def test_env_parsing(monkeypatch):
    monkeypatch.setenv("SCAN_MODE", "PUBLIC")
    monkeypatch.setenv("SCAN_ALLOW_DOMAINS", " example.com , .Example.org. ")
    assert engine.scan_mode() == "public"
    assert engine.allow_domains() == ["example.com", "example.org"]
    monkeypatch.setenv("SCAN_MODE", "noe-annet")
    assert engine.scan_mode() == "private"


def _client(monkeypatch, tmp_path, **env):
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    import app.main as m
    m = importlib.reload(m)
    from fastapi.testclient import TestClient
    return TestClient(m.app)


def test_public_mode_requires_auth(monkeypatch, tmp_path):
    c = _client(monkeypatch, tmp_path, SCAN_MODE="public", PQ_USER="", PQ_PASS="")
    r = c.post("/api/scans", json={"targets": "example.com"})
    assert r.status_code == 403
    assert "PQ_USER" in r.json()["detail"]


def test_config_exposes_policy(monkeypatch, tmp_path):
    c = _client(monkeypatch, tmp_path, SCAN_MODE="private", PQ_USER="", PQ_PASS="",
                SCAN_ALLOW_DOMAINS="example.com", SCAN_ALLOW="10.0.0.0/8")
    j = c.get("/api/config").json()
    assert j["mode"] == "private" and j["allow_domains"] == ["example.com"] and j["allow"] == ["10.0.0.0/8"]


def test_default_allowlist_excludes_loopback(monkeypatch):
    """Issue #24: uten SCAN_ALLOW skal loopback ikke kunne skannes."""
    monkeypatch.delenv("SCAN_ALLOW", raising=False)
    nets = engine.allowlist()
    for ip in ("127.0.0.1", "127.0.10.11", "::1"):
        assert not any(__import__("ipaddress").ip_address(ip) in n for n in nets), ip
        assert not engine.check_target("h", ip, nets, [], "private")[0]
        assert not engine.check_target("h", ip, nets, [], "public")[0]
    assert engine.check_target("h", "10.1.2.3", nets, [], "private")[0]
    assert engine.check_target("h", "fd12::1", nets, [], "private")[0]
    # eksplisitt tillatt (demo) virker fortsatt
    monkeypatch.setenv("SCAN_ALLOW", "127.0.10.0/24")
    assert engine.check_target("h", "127.0.10.11", engine.allowlist(), [], "private")[0]


def test_dns_checks_use_scanned_domains_not_allowlist(monkeypatch):
    """DNSSEC/DKIM skal gjelde domenene som ble skannet, ikke SCAN_ALLOW_DOMAINS (feil funnet på NAS-test)."""
    monkeypatch.setenv("SCAN_ALLOW", "10.0.0.0/8")
    monkeypatch.setenv("SCAN_MODE", "private")
    monkeypatch.setenv("SCAN_ALLOW_DOMAINS", "example.com")
    _, info = engine.build_targets("10.0.0.5", ["web"], "", True, lambda m: None)
    assert info["domains"] == []
    monkeypatch.setattr(engine.dnscheck, "discover", lambda name, res: {})
    _, info = engine.build_targets("intern.test", ["web"], "", True, lambda m: None)
    assert info["domains"] == ["intern.test"]
