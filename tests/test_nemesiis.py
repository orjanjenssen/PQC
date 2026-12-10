"""Rådgivning for CVE-2026-142748 (NemesIIS): passiv, score-nøytral, aldri en sårbarhetspåstand."""
from __future__ import annotations

from app.scanner import scoring


def _svc(sid, **kw):
    return {"id": sid, "host": "h.test", "ip": "10.0.0.1", "port": 443, "probe": "tls",
            "channel": "web", "transport": "tcp", "protocol": "tls", "kex_state": "hybrid",
            "versions": {"TLS 1.3": True}, "chain": [], **kw}


def test_signal_tiers():
    assert scoring.nemesiis_signal(_svc("S", x_aspnet_version="4.0.30319")) == "aspnet"
    assert scoring.nemesiis_signal(_svc("S", x_powered_by="ASP.NET")) == "aspnet"
    assert scoring.nemesiis_signal(_svc("S", server_header="Microsoft-IIS/10.0")) == "iis"
    assert scoring.nemesiis_signal(_svc("S", server_header="nginx")) is None
    assert scoring.nemesiis_signal(_svc("S")) is None


def test_advisory_listed_but_score_unchanged():
    base = _svc("S001")
    iis = _svc("S002", server_header="Microsoft-IIS/10.0", x_powered_by="ASP.NET")
    a = scoring.analyze({"services": [base, iis], "domain_info": {}}, lang="nb")
    f = {x["key"]: x for x in a["findings"]}
    assert "iis_nemesiis" in f
    assert f["iis_nemesiis"]["kind"] == "advisory"
    assert f["iis_nemesiis"]["targets"] == ["S002"]
    # Score-nøytral: samme to tjenester uten IIS-header gir samme totalscore
    plain = scoring.analyze({"services": [_svc("S001"), _svc("S002")], "domain_info": {}}, lang="nb")
    assert a["score"] == plain["score"]
    # Rådgivning teller ikke som «aktuell sårbarhet»
    assert f["iis_nemesiis"]["kind"] != "vuln"


def test_advisory_sorts_right_after_vuln():
    # no_tls (vuln) + iis (advisory) -> vuln først, så advisory
    v = _svc("S001", no_tls="MySQL uten TLS", kex_state="unverifiable", probe="mysql", channel="db", port=3306)
    iis = _svc("S002", server_header="Microsoft-IIS/10.0")
    a = scoring.analyze({"services": [v, iis], "domain_info": {}}, lang="nb")
    kinds = [x["kind"] for x in a["findings"] if x["kind"] in ("vuln", "advisory")]
    assert kinds.index("vuln") < kinds.index("advisory")
