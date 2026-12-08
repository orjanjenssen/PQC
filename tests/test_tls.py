"""Tester for TLS-proben: parse_server_hello, ClientHello-bygging og probe_hybrid mot lokal stub."""
from __future__ import annotations

import os
import struct

import pytest

from app.scanner import tls

from .stubs import TCPStub, recv_exact

X25519MLKEM768 = 0x11EC
MLKEM768_EK_LEN = 1184          # FIPS 203: 384*k + 32, k=3
X25519_LEN = 32
MLKEM768_CT_LEN = 1088          # serverens key_share for X25519MLKEM768 = ct || x25519


# ------------------------------------------------------------ hjelpere
def ext(t: int, data: bytes) -> bytes:
    return struct.pack(">HH", t, len(data)) + data


def server_hello_body(*, legacy=0x0303, random=None, sid=b"", cipher=0x1301, exts=None) -> bytes:
    random = random if random is not None else os.urandom(32)
    body = struct.pack(">H", legacy) + random + bytes([len(sid)]) + sid + struct.pack(">H", cipher) + b"\x00"
    if exts is not None:
        body += struct.pack(">H", len(exts)) + exts
    return body


def sv13() -> bytes:
    return ext(0x002B, b"\x03\x04")


def key_share_sh(group: int, key: bytes) -> bytes:
    return ext(0x0033, struct.pack(">HH", group, len(key)) + key)


def parse_client_hello(rec: bytes) -> dict:
    """Minimal ClientHello-parser for å inspisere hva proben sender."""
    assert rec[0] == 0x16, "forventet handshake-record"
    hs = rec[5:]
    assert hs[0] == 0x01, "forventet ClientHello"
    body = hs[4:4 + int.from_bytes(hs[1:4], "big")]
    o = 2 + 32
    o += 1 + body[o]
    clen = struct.unpack_from(">H", body, o)[0]
    ciphers = [struct.unpack_from(">H", body, o + 2 + i)[0] for i in range(0, clen, 2)]
    o += 2 + clen
    o += 1 + body[o]
    elen = struct.unpack_from(">H", body, o)[0]; o += 2
    end = o + elen
    exts = {}
    while o < end:
        t, ln = struct.unpack_from(">HH", body, o)
        exts[t] = body[o + 4:o + 4 + ln]
        o += 4 + ln
    shares = []
    if 0x0033 in exts:
        ks = exts[0x0033]
        p = 2
        while p < len(ks):
            g, ln = struct.unpack_from(">HH", ks, p)
            shares.append((g, ks[p + 4:p + 4 + ln]))
            p += 4 + ln
    groups = []
    if 0x000A in exts:
        gl = exts[0x000A]
        groups = [struct.unpack_from(">H", gl, 2 + i)[0] for i in range(0, struct.unpack_from(">H", gl, 0)[0], 2)]
    return {"ciphers": ciphers, "exts": exts, "shares": shares, "groups": groups, "hs_len": len(hs)}


def tls_record(hs_type: int, body: bytes, ver=0x0303) -> bytes:
    hs = bytes([hs_type]) + len(body).to_bytes(3, "big") + body
    return b"\x16" + struct.pack(">HH", ver, len(hs)) + hs


# ------------------------------------------------------------ parse_server_hello
class TestParseServerHello:
    def test_tls13_hybrid_x25519mlkem768(self):
        key = os.urandom(MLKEM768_CT_LEN + X25519_LEN)
        b = server_hello_body(sid=os.urandom(32), cipher=0x1301,
                              exts=sv13() + key_share_sh(X25519MLKEM768, key))
        r = tls.parse_server_hello(b)
        assert r["version"] == 0x0304
        assert r["group"] == X25519MLKEM768
        assert tls.GROUP_NAMES[r["group"]] == "X25519MLKEM768"
        assert r["group"] in tls.HYBRID_GROUPS
        assert r["key_share_len"] == 1120
        assert r["cipher"] == 0x1301
        assert r["hrr"] is False

    def test_tls13_classical_x25519(self):
        b = server_hello_body(exts=key_share_sh(0x001D, os.urandom(32)) + sv13())  # rekkefølge uviktig
        r = tls.parse_server_hello(b)
        assert (r["version"], r["group"], r["key_share_len"]) == (0x0304, 0x001D, 32)
        assert r["group"] not in tls.HYBRID_GROUPS

    def test_hello_retry_request(self):
        # HRR: spesiell random, key_share inneholder bare valgt gruppe (2 byte)
        b = server_hello_body(random=tls.HRR_RANDOM, exts=sv13() + ext(0x0033, struct.pack(">H", X25519MLKEM768)))
        r = tls.parse_server_hello(b)
        assert r["hrr"] is True
        assert r["group"] == X25519MLKEM768
        assert r["key_share_len"] == 0

    @pytest.mark.parametrize("version", [0x0300, 0x0301, 0x0302, 0x0303])
    def test_legacy_without_extensions(self, version):
        r = tls.parse_server_hello(server_hello_body(legacy=version, cipher=0xC02F))
        assert r == {"version": version, "cipher": 0xC02F, "hrr": False, "group": None}

    def test_tls12_with_unrelated_extensions(self):
        exts = ext(0xFF01, b"\x00") + ext(0x0017, b"") + ext(0x000B, b"\x01\x00")
        r = tls.parse_server_hello(server_hello_body(cipher=0x009C, exts=exts))
        assert r["version"] == 0x0303 and r["group"] is None and r["cipher"] == 0x009C

    def test_unknown_extensions_are_skipped(self):
        exts = ext(0x1234, os.urandom(17)) + sv13() + ext(0xABCD, b"") + key_share_sh(0x11ED, os.urandom(10))
        r = tls.parse_server_hello(server_hello_body(exts=exts))
        assert r["group"] == 0x11ED and r["version"] == 0x0304

    def test_truncated_extension_does_not_read_past_end(self):
        # Utvidelseslengden lover mer enn som finnes: parseren skal ikke krasje eller finne fantomgruppe
        good = sv13()
        b = server_hello_body(exts=good)[:-1]
        r = tls.parse_server_hello(b)
        assert r["group"] is None

    def test_too_short_raises(self):
        with pytest.raises(Exception):
            tls.parse_server_hello(b"\x03\x03" + b"\x00" * 10)

    def test_sh_version_swallows_garbage(self):
        assert tls._sh_version(b"\x00") == 0


# ------------------------------------------------------------ ClientHello
class TestClientHello:
    def test_mlkem768_encaps_key_valid(self):
        ek = tls.mlkem768_encaps_key()
        assert len(ek) == MLKEM768_EK_LEN
        # FIPS 203 §7.2 modulus-sjekk: alle 768 12-bits koeffisienter < q
        coeffs = []
        for i in range(0, 1152, 3):
            a, b, c = ek[i:i + 3]
            coeffs += [a | ((b & 0x0F) << 8), (b >> 4) | (c << 4)]
        assert len(coeffs) == 768
        assert max(coeffs) < 3329

    def test_hybrid_key_share_layout(self):
        shares = [(X25519MLKEM768, tls.mlkem768_encaps_key() + tls.x25519_pub())]
        ch = parse_client_hello(tls.build_client_hello("example.com", groups=[X25519MLKEM768, 0x001D],
                                                       key_shares=shares))
        assert ch["groups"][0] == X25519MLKEM768
        assert [(g, len(k)) for g, k in ch["shares"]] == [(X25519MLKEM768, MLKEM768_EK_LEN + X25519_LEN)]
        assert ch["exts"][0x002B] == b"\x04\x03\x04\x03\x03"
        assert b"example.com" in ch["exts"][0x0000]

    def test_no_sni_for_ip(self):
        ch = parse_client_hello(tls.build_client_hello("10.0.0.1"))
        assert 0x0000 not in ch["exts"]

    @pytest.mark.parametrize("version", [0x0300, 0x0301, 0x0302, 0x0303, 0x0304])
    def test_avoids_f5_length_bug(self, version):
        for sni in ("a.no", "x" * 60 + ".example.com", None):
            ch = parse_client_hello(tls.build_client_hello(sni, version=version))
            assert not (256 <= ch["hs_len"] < 512), ch["hs_len"]


# ------------------------------------------------------------ probe_hybrid mot lokal stub
def _tls_stub(server_group: int, server_key: bytes, *, hrr=False):
    def handler(conn, cap):
        hdr = recv_exact(conn, 5)
        rec = hdr + recv_exact(conn, struct.unpack(">H", hdr[3:5])[0])
        cap["client_hello"] = parse_client_hello(rec)
        if hrr:
            body = server_hello_body(random=tls.HRR_RANDOM, sid=os.urandom(32),
                                     exts=sv13() + ext(0x0033, struct.pack(">H", server_group)))
        else:
            body = server_hello_body(sid=os.urandom(32), exts=sv13() + key_share_sh(server_group, server_key))
        conn.sendall(tls_record(2, body))
        # Deretter ville resten vært kryptert; send søppel for å sikre at proben stopper etter ServerHello
        conn.sendall(b"\x17\x03\x03\x00\x10" + os.urandom(16))
    return handler


class TestProbeHybridStub:
    def test_server_selects_x25519mlkem768(self):
        with TCPStub(_tls_stub(X25519MLKEM768, os.urandom(MLKEM768_CT_LEN + X25519_LEN))) as s:
            r = tls.probe_hybrid("127.0.0.1", s.port, "pq.test", timeout=3)
        assert s.error is None
        assert r["group"] == X25519MLKEM768 and r["version"] == 0x0304 and not r["hrr"]
        assert r["key_share_len"] == 1120
        ch = s.captured["client_hello"]
        assert ch["groups"][0] == X25519MLKEM768
        assert ch["shares"][0][0] == X25519MLKEM768

    def test_server_selects_classical(self):
        with TCPStub(_tls_stub(0x001D, os.urandom(32))) as s:
            r = tls.probe_hybrid("127.0.0.1", s.port, "pq.test", timeout=3)
        assert r["group"] == 0x001D

    def test_hrr_to_secp384r1mlkem1024(self):
        with TCPStub(_tls_stub(0x11ED, b"", hrr=True)) as s:
            r = tls.probe_hybrid("127.0.0.1", s.port, "pq.test", timeout=3)
        assert r["hrr"] is True and r["group"] == 0x11ED

    def test_alert_raises(self):
        def handler(conn, cap):
            recv_exact(conn, 5)
            conn.sendall(b"\x15\x03\x03\x00\x02\x02\x28")  # fatal handshake_failure
        with TCPStub(handler) as s:
            with pytest.raises(tls.TLSAlert) as ei:
                tls.probe_hybrid("127.0.0.1", s.port, "pq.test", timeout=3)
        assert ei.value.desc == 40
