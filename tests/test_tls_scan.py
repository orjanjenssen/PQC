"""scan_tls() mot ekte lokale TLS-servere (Pythons ssl/OpenSSL). Dekker issue #1."""
from __future__ import annotations

import ssl
import warnings

import pytest

from app.scanner import tls

from .stubs import SSLServer

warnings.filterwarnings("ignore", category=DeprecationWarning)


def tls12_only(ciphers=None, curve=None, min_version=ssl.TLSVersion.TLSv1_2):
    def cfg(ctx):
        ctx.minimum_version = min_version
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        if ciphers:
            ctx.set_ciphers(ciphers)
        if curve:
            ctx.set_ecdh_curve(curve)
    return cfg


def scan(srv):
    return tls.scan_tls("127.0.0.1", srv.port, sni="pq.test", timeout=3)


class TestTls12Only:
    def test_ecdhe_p384_reported(self):
        with SSLServer(tls12_only("ECDHE-RSA-AES256-GCM-SHA384", "secp384r1")) as srv:
            r = scan(srv)
        assert r["kex_state"] == "classical"
        assert r["kex_group"] == "secp384r1"
        assert r["versions"]["TLS 1.3"] is False and r["versions"]["TLS 1.2"] is True
        assert r["tls12_cipher"] == "ECDHE-RSA-AES256-GCM-SHA384"
        assert r["hybrid_probe"]["version"] == "TLS 1.2"

    def test_ecdhe_p256_reported(self):
        with SSLServer(tls12_only("ECDHE-RSA-AES128-GCM-SHA256", "prime256v1")) as srv:
            r = scan(srv)
        assert r["kex_group"] == "secp256r1"

    def test_static_rsa_key_transport(self):
        with SSLServer(tls12_only("AES128-GCM-SHA256")) as srv:
            r = scan(srv)
        assert r["kex_state"] == "classical"
        assert r["kex_group"] == "RSA-nøkkeltransport (ingen FS)"
        assert r.get("rsa_kx") == ["TLS 1.2: AES128-GCM-SHA256 (RSA kx)"]

    def test_dhe(self, tmp_path):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import dh
        pem = dh.generate_parameters(2, 1024).parameter_bytes(serialization.Encoding.PEM,
                                                               serialization.ParameterFormat.PKCS3)
        (tmp_path / "dh.pem").write_bytes(pem)

        def cfg(ctx):
            tls12_only("DHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0")(ctx)
            ctx.load_dh_params(str(tmp_path / "dh.pem"))
        with SSLServer(cfg) as srv:
            r = scan(srv)
        assert r["kex_state"] == "classical"
        assert r["kex_group"] == "DHE"


class TestTls13Unchanged:
    def test_classical_tls13_when_hybrid_unavailable(self):
        # Server uten PQ-grupper: TLS 1.3 med klassisk gruppe
        def cfg(ctx):
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.set_ecdh_curve("secp384r1")
        with SSLServer(cfg, key_type="ec") as srv:
            r = scan(srv)
        assert r["versions"]["TLS 1.3"] is True
        assert r["kex_state"] == "classical"
        assert r["kex_group"] == "secp384r1"

    @pytest.mark.skipif(ssl.OPENSSL_VERSION_INFO < (3, 5), reason="krever OpenSSL 3.5+ (X25519MLKEM768 som standard)")
    def test_hybrid_openssl35(self):
        with SSLServer(lambda c: None, key_type="ec") as srv:
            r = scan(srv)
        assert r["kex_state"] == "hybrid"
        assert r["kex_group"] == "X25519MLKEM768"


def test_tls12_kex_label():
    assert tls.tls12_kex_label({"group": 0x0018, "cipher": 0xC030}) == "secp384r1"
    assert tls.tls12_kex_label({"group": None, "cipher": 0x009C}) == "RSA-nøkkeltransport (ingen FS)"
    assert tls.tls12_kex_label({"group": None, "cipher": 0x009E}) == "DHE"
    assert tls.tls12_kex_label({"group": 0x9999, "cipher": 0xC030}) == "0x9999"
