"""Issue #7: CNSA 2.0 / 1.0-samsvar som eget merke (påvirker ikke scoren)."""
from __future__ import annotations

import warnings
from datetime import date

from app.scanner import cnsa, scoring, tls

from .stubs import SSLServer

warnings.filterwarnings("ignore", category=DeprecationWarning)


def cert(label, typ="ECDSA", bits=384, h="sha384"):
    return {"key": {"type": typ, "bits": bits, "label": label}, "sig_hash": h, "lifetime_days": 90,
            "expired": False, "days_left": 60, "self_signed": False, "is_ca": False}


def tls_svc(**kw):
    s = {"id": "S001", "host": "a", "ip": "10.0.0.1", "port": 443, "probe": "tls", "channel": "web",
         "transport": "tcp", "kex_state": "classical", "kex_group": "secp384r1",
         "versions": {"TLS 1.3": True, "TLS 1.2": False, "TLS 1.1": False, "TLS 1.0": False, "SSLv3": False},
         "hybrid_probe": {"cipher": "TLS_AES_256_GCM_SHA384"},
         "accepted_groups": {"TLS 1.3": ["secp384r1"]}, "chain": [cert("ECDSA P-384"), cert("ECDSA P-384")]}
    s.update(kw)
    return s


def codes(c):
    return {d["code"] for d in c["deviations"]}


class TestTls:
    def test_cnsa1_p384_full(self):
        c = cnsa.evaluate(tls_svc())
        assert c == {"2.0": False, "1.0": True, "complete": True, "deviations": c["deviations"]}
        assert codes(c) == {"group", "cert_key"}

    def test_cnsa2_mlkem1024_mldsa87(self):
        c = cnsa.evaluate(tls_svc(kex_state="hybrid", kex_group="SecP384r1MLKEM1024",
                                  accepted_groups={"TLS 1.3": ["SecP384r1MLKEM1024", "MLKEM1024"]},
                                  chain=[cert("ML-DSA-87", "ML-DSA", 0, "ML-DSA-87")]))
        assert c["2.0"] and c["1.0"] and c["deviations"] == []

    def test_x25519mlkem768_is_hybrid_but_not_cnsa(self):
        c = cnsa.evaluate(tls_svc(kex_state="hybrid", kex_group="X25519MLKEM768",
                                  accepted_groups={"TLS 1.3": ["X25519MLKEM768", "secp384r1"]}))
        assert not c["1.0"]
        assert {"code": "group", "level": 0, "alg": "X25519MLKEM768"}.items() <= c["deviations"][0].items()
        assert any(d["code"] == "group" and d["level"] == 1 and d["alg"] == "secp384r1" for d in c["deviations"])

    def test_p256_cert_aes128_sha256_tls12(self):
        c = cnsa.evaluate(tls_svc(versions={"TLS 1.3": True, "TLS 1.2": True},
                                  hybrid_probe={"cipher": "TLS_AES_128_GCM_SHA256"},
                                  chain=[cert("ECDSA P-256", bits=256, h="sha256")]))
        assert not c["1.0"]
        assert {"tls12", "cipher", "cert_key", "cert_hash"} <= codes(c)

    def test_rsa3072_ok_rsa2048_not(self):
        ok = cnsa.evaluate(tls_svc(chain=[cert("RSA-3072", "RSA", 3072)]))
        bad = cnsa.evaluate(tls_svc(chain=[cert("RSA-2048", "RSA", 2048)]))
        assert ok["1.0"] and not bad["1.0"]

    def test_old_tls_and_rsa_kx(self):
        c = cnsa.evaluate(tls_svc(versions={"TLS 1.0": True, "TLS 1.2": True}, accepted_groups=None,
                                  kex_group="RSA-nøkkeltransport (ingen FS)", rsa_kx=["TLS 1.2: AES256-GCM-SHA384"],
                                  hybrid_probe=None, tls12_cipher="AES256-GCM-SHA384",
                                  chain=[cert("RSA-4096", "RSA", 4096)]))
        assert not c["1.0"] and "old_tls" in codes(c)
        assert not c["complete"]  # uten gruppekartlegging

    def test_dhe_size(self):
        big = cnsa.evaluate(tls_svc(accepted_groups=None, kex_group="DHE", dh_bits=4096))
        small = cnsa.evaluate(tls_svc(accepted_groups=None, kex_group="DHE", dh_bits=2048))
        unknown = cnsa.evaluate(tls_svc(accepted_groups=None, kex_group="DHE"))
        assert big["1.0"] and not small["1.0"] and not unknown["1.0"]
        assert "dh_unknown" in codes(unknown)

    def test_unverifiable_is_none(self):
        assert cnsa.evaluate({"probe": "tls", "kex_state": "unverifiable"}) is None


class TestSsh:
    BASE = {"probe": "ssh", "kex_state": "hybrid",
            "kex": ["mlkem1024nistp384-sha384", "ecdh-sha2-nistp384", "ext-info-s", "kex-strict-s-v00@openssh.com"],
            "hostkey": ["ecdsa-sha2-nistp384"], "hostkeys": [{"type": "ecdsa-sha2-nistp384", "bits": 384}],
            "enc_s2c": ["aes256-gcm@openssh.com", "aes256-ctr"], "enc_c2s": ["aes256-gcm@openssh.com"],
            "mac_s2c": ["hmac-sha2-512-etm@openssh.com"], "mac_c2s": ["hmac-sha2-512"]}

    def test_rfc9212_profile_is_cnsa1(self):
        c = cnsa.evaluate(dict(self.BASE))
        assert c["1.0"] and not c["2.0"] and c["complete"]

    def test_cisco_default_mix_is_not_cnsa(self):
        c = cnsa.evaluate(dict(self.BASE, kex=["mlkem768x25519-sha256", "ecdh-sha2-nistp256"],
                               hostkey=["rsa-sha2-256"], enc_s2c=["aes128-gcm@openssh.com"]))
        assert not c["1.0"]
        assert {"ssh_kex", "ssh_hostkey", "ssh_enc"} <= codes(c)

    def test_rsa_hostkey_size(self):
        c = cnsa.evaluate(dict(self.BASE, hostkey=["rsa-sha2-512"], hostkeys=[{"type": "ssh-rsa", "bits": 2048}]))
        assert not c["1.0"]


class TestIke:
    def test_group20_aes256gcm_sha384(self):
        c = cnsa.evaluate({"probe": "ike", "kex_state": "classical",
                           "chosen": {"encr": "AES-GCM-16-256", "prf": "PRF-HMAC-SHA2-384", "integ": None,
                                      "dh": "ECP-384 (gr.20)", "addke": None}})
        assert c["1.0"] and not c["2.0"] and not c["complete"]

    def test_mlkem1024_addke_gives_cnsa2(self):
        c = cnsa.evaluate({"probe": "ike", "kex_state": "hybrid",
                           "chosen": {"encr": "AES-GCM-16-256", "prf": "PRF-HMAC-SHA2-512", "integ": None,
                                      "dh": "ECP-384 (gr.20)", "addke": "ML-KEM-1024"}})
        assert c["2.0"]

    def test_group19_and_weak(self):
        c = cnsa.evaluate({"probe": "ike", "kex_state": "classical",
                           "chosen": {"encr": "AES-CBC-128", "prf": "PRF-HMAC-SHA2-256", "integ": "HMAC-SHA2-256-128",
                                      "dh": "ECP-256 (gr.19)", "addke": None},
                           "weak_accepted": {"encr": "3DES", "dh": "MODP-1024 (gr.2)"}})
        assert not c["1.0"]
        assert {"ike_dh", "ike_encr", "ike_prf", "ike_integ", "ike_weak"} <= codes(c)


def test_score_unchanged_finding_summary_and_lang():
    good = tls_svc(id="S001")
    bad = tls_svc(id="S002", chain=[cert("ECDSA P-256", bits=256, h="sha256")])
    a = scoring.analyze({"services": [good, bad]}, date(2026, 12, 9))
    import app.scanner.cnsa as m
    orig = m.evaluate
    try:
        m.evaluate = lambda s, lang="nb": None
        a0 = scoring.analyze({"services": [tls_svc(id="S001"), tls_svc(id="S002", chain=bad["chain"])]},
                             date(2026, 12, 9))
    finally:
        m.evaluate = orig
    assert a["score"] == a0["score"]
    assert a["cnsa"] == {"evaluated": 2, "cnsa2": 0, "cnsa1": 1, "none": 1, "partial": 0}
    f = next(f for f in a["findings"] if f["key"] == "cnsa_gap")
    assert f["kind"] == "info" and f["targets"] == ["S002"]
    svc = tls_svc(id="S002", chain=bad["chain"])
    scoring.analyze({"services": [svc]}, date(2026, 12, 9), "en")
    assert any(x["text"] == "Not CNSA – certificate key: ECDSA P-256" for x in svc["cnsa"]["deviations"])


def test_real_server_gets_cnsa_and_dh_bits(tmp_path):
    import ssl
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import dh

    from app.scanner.ike import RFC5114
    p, g, q = RFC5114[23]  # kjent 2048-bit gruppe – raskere enn å generere parametre
    pem = dh.DHParameterNumbers(p, g, q).parameters().parameter_bytes(serialization.Encoding.PEM,
                                                           serialization.ParameterFormat.PKCS3)
    (tmp_path / "dh.pem").write_bytes(pem)

    def cfg(c):
        c.maximum_version = ssl.TLSVersion.TLSv1_2
        c.set_ciphers("DHE-RSA-AES256-GCM-SHA384")
        c.load_dh_params(str(tmp_path / "dh.pem"))
    with SSLServer(cfg) as srv:
        r = tls.scan_tls("127.0.0.1", srv.port, sni="pq.test", timeout=3)
    assert r["kex_group"] == "DHE" and r["dh_bits"] == 2048
    r.update({"id": "S001", "host": "a", "ip": "127.0.0.1", "port": srv.port, "probe": "tls", "channel": "web"})
    scoring.analyze({"services": [r]}, date(2026, 12, 9))
    assert not r["cnsa"]["1.0"] and "dh_small" in codes(r["cnsa"])


def test_real_mldsa87_certificate():
    """Ekte ML-DSA-87-sertifikat (cryptography >= 47) skal gjenkjennes og gi CNSA 2.0 for sertifikatdelen."""
    import datetime

    import pytest
    mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.x509.oid import NameOID
    k = mldsa.MLDSA87PrivateKey.generate()
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pq.test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(1)
         .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30)).sign(k, None))
    d = tls.describe_cert(c.public_bytes(serialization.Encoding.DER))
    assert d["key"] == {"type": "ML-DSA", "bits": 0, "label": "ML-DSA-87"}
    ev = cnsa.evaluate(tls_svc(kex_group="MLKEM1024", accepted_groups={"TLS 1.3": ["MLKEM1024"]}, chain=[d]))
    assert ev["2.0"] and ev["deviations"] == []
