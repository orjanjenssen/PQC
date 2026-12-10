"""Verter som godtar TCP på alle porter (DDoS-vern/SYN-proxy) skal ikke gi mange «ikke verifiserbar»-tjenester."""
from __future__ import annotations

from app.scanner import engine


def _svc(ip, port, probe="tls", explicit=False):
    return {"host": "h.test", "ip": ip, "port": port, "probe": probe, "channel": "web",
            "transport": "tcp", "explicit": explicit}


def test_accept_all_dropped_but_real_and_explicit_kept(monkeypatch):
    ports = [22, 25, 110, 143, 443, 993]
    svcs = [_svc("203.0.113.5", p) for p in ports] + [_svc("203.0.113.5", 8443, explicit=True)]
    svcs += [_svc("203.0.113.9", p) for p in ports]  # vanlig vert: tilfeldige porter er lukket
    monkeypatch.setattr(engine, "build_targets", lambda *a, **k: (list(svcs), {"domains": [], "skipped": []}))
    monkeypatch.setattr(engine, "tcp_open",
                        lambda ip, port, timeout=1.5: ip == "203.0.113.5" or port in ports)

    def probe(s, enum=False):
        ok = s["port"] == 443
        return {**s, "kex_state": "hybrid" if ok else "unverifiable", "errors": [] if ok else ["timeout"]}
    monkeypatch.setattr(engine, "run_probe", probe)

    res = engine.run_scan("x", ["web"], "", False, lambda *a: None)
    got = {(s["ip"], s["port"]) for s in res["services"]}
    assert ("203.0.113.5", 443) in got            # svarte -> beholdes
    assert ("203.0.113.5", 8443) in got           # eksplisitt oppgitt -> beholdes
    assert not any(ip == "203.0.113.5" and p in (22, 25, 110, 143, 993) for ip, p in got)
    assert {p for ip, p in got if ip == "203.0.113.9"} == set(ports)  # vanlig vert urørt
    skipped = res["domain_info"]["skipped"]
    assert any("godtar TCP på alle porter" in x and "203.0.113.5" in x for x in skipped)


def test_few_open_ports_not_checked(monkeypatch):
    calls = []
    monkeypatch.setattr(engine, "tcp_open", lambda ip, port, timeout=1.5: calls.append(port) or True)
    assert engine._accept_all_hosts([_svc("203.0.113.7", 443), _svc("203.0.113.7", 22)]) == set()
    assert calls == []
