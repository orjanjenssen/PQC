"""Leverandørnøytral gjenkjenning og scoring/funn på norsk og engelsk (issue #15)."""
from __future__ import annotations

from datetime import date

import pytest

from app.scanner import findings, scoring, vendors


@pytest.mark.parametrize("text,vendor", [
    ("SSH-2.0-Cisco-1.25", "Cisco"),
    ("SSH-2.0-ROSSSH", "MikroTik"),
    ("SSH-2.0-HUAWEI-1.5", "Huawei"),
    ("FortiGate-60F", "Fortinet"),
    ("CN=PAN-OS management", "Palo Alto Networks"),
    ("CN=Check Point Gaia", "Check Point"),
    ("BIG-IP", "F5"),
    ("Server: NetScaler", "NetScaler (Citrix)"),
    ("CN=HIKVISION-DS-2CD", "Hikvision"),
    ("iDRAC9", None),  # «idrac» som del av ord matcher ikke
    ("CN=idrac-abc", "Dell"),
])
def test_detect(text, vendor):
    r = vendors.detect(text)
    assert (r[0] if r else None) == vendor


@pytest.mark.parametrize("text", ["enterprise portal", "promise", "Elif5 router", "policy"])
def test_no_false_positive_on_substrings(text):
    assert vendors.detect(text) is None


def test_own_stack():
    assert vendors.own_stack("SSH-2.0-OpenSSH_10.0") == "OpenSSH"
    assert vendors.own_stack("nginx/1.27") == "nginx"
    assert vendors.own_stack("Microsoft-IIS/10.0") == "Microsoft IIS"
    assert vendors.own_stack("SSH-2.0-Cisco-1.25") is None


def _scan():
    leaf = {"subject": "portal.example.com", "issuer": "portal.example.com", "self_signed": True, "is_ca": False,
            "key": {"type": "RSA", "bits": 1024, "label": "RSA-1024"}, "sig_hash": "sha256", "sig_alg": "x",
            "not_before": "2026-01-01", "not_after": "2030-01-01", "lifetime_days": 1460, "days_left": 1000,
            "expired": False, "sans": []}
    return {"services": [
        {"id": "S001", "host": "fw", "ip": "10.0.0.1", "port": 443, "probe": "tls", "channel": "web",
         "kex_state": "classical", "kex_group": "secp256r1", "server_header": "FortiGate",
         "versions": {"TLS 1.3": False, "TLS 1.2": True, "TLS 1.1": True, "TLS 1.0": True, "SSLv3": False},
         "chain": [leaf]},
        {"id": "S002", "host": "jump", "ip": "10.0.0.2", "port": 22, "probe": "ssh", "channel": "ssh",
         "kex_state": "hybrid", "kex_group": "mlkem768x25519-sha256", "vendor": "OpenSSH",
         "banner": "SSH-2.0-OpenSSH_10.0", "kex": ["mlkem768x25519-sha256"]},
    ], "domain_info": {"domains": {}}}


@pytest.mark.parametrize("lang", ["nb", "en"])
def test_analyze_languages(lang):
    a = scoring.analyze(_scan(), date(2026, 12, 9), lang)
    assert a["lang"] == lang
    keys = {f["key"] for f in a["findings"]}
    assert {"legacy_tls", "weak_rsa", "no_tls13", "self_signed", "hybrid_ok"} <= keys
    f = next(f for f in a["findings"] if f["key"] == "legacy_tls")
    assert f["title"] == findings.text("legacy_tls", lang)[0]
    platforms = [x["platform"] for x in f["examples"]]
    assert "nginx" in platforms and any(p.startswith("Cisco") for p in platforms)
    assert f["cisco"] == "ip http tls-version TLSv1.2"  # bakoverkompatibelt felt
    if lang == "en":
        assert a["band"]["label"].endswith("risk")
        assert a["dimensions"][1]["label"] == "Harvest now, decrypt later"


def test_vendor_detected_is_neutral():
    a_scan = _scan()
    scoring.analyze(a_scan, date(2026, 12, 9))
    s1, s2 = a_scan["services"]
    assert s1["vendor_detected"] == "Fortinet"
    assert s2["vendor_detected"] is None  # OpenSSH er egen stakk, ikke leverandørboks


def test_all_finding_texts_exist_in_both_languages():
    for key in findings.META:
        for lang in ("nb", "en"):
            assert key in findings.TEXT[lang], (lang, key)
    assert set(findings.TEXT["nb"]) == set(findings.TEXT["en"])


def test_no_org_specific_text():
    import json
    blob = json.dumps([findings.TEXT, findings.META, scoring.L, scoring.BASELINE, scoring.UNVERIFIABLE],
                      ensure_ascii=False).lower()
    for word in ("kystverket", "footprints", "check point"):
        assert word not in blob
