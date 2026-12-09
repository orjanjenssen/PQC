"""Tester for IKEv2-proben: ike.parse_response og full scan_ike mot lokal UDP-stub."""
from __future__ import annotations

import os
import struct

import pytest

from app.scanner import ike

from .stubs import UDPStub

SA, KE, NONCE, NOTIFY = 33, 34, 40, 41
IKE_SA_INIT = 34


# ------------------------------------------------------------ håndbygde svar (uavhengig av ike.build_sa_init)
def transform(ttype, tid, keylen=None, last=False) -> bytes:
    attrs = struct.pack(">HH", 0x800E, keylen) if keylen else b""
    return struct.pack(">BBHBBH", 0 if last else 3, 0, 8 + len(attrs), ttype, 0, tid) + attrs


def proposal(num, transforms) -> bytes:
    body = b"".join(transform(*t, last=(i == len(transforms) - 1)) for i, t in enumerate(transforms))
    return struct.pack(">BBHBBBB", 0, 0, 8 + len(body), num, 1, 0, len(transforms)) + body


def notify(ntype, data=b"") -> bytes:
    return struct.pack(">BBH", 0, 0, ntype) + data


def message(payloads, *, spi_i=None, spi_r=None, exchange=IKE_SA_INIT) -> bytes:
    """payloads: [(type, body)] -> komplett IKEv2-melding."""
    spi_i = spi_i or os.urandom(8)
    spi_r = spi_r if spi_r is not None else os.urandom(8)
    out = b""
    for i, (_, body) in enumerate(payloads):
        nxt = payloads[i + 1][0] if i + 1 < len(payloads) else 0
        out += struct.pack(">BBH", nxt, 0, 4 + len(body)) + body
    first = payloads[0][0] if payloads else 0
    return spi_i + spi_r + struct.pack(">BBBBII", first, 0x20, exchange, 0x20, 0, 28 + len(out)) + out


def ke(group, length=64) -> bytes:
    return struct.pack(">HH", group, 0) + os.urandom(length)


HYBRID_SA = [(ike.ENCR, ike.ENCR_AES_GCM16, 256), (ike.PRF, ike.PRF_SHA512), (ike.DH, 19), (ike.ADDKE1, 36)]


# ------------------------------------------------------------ parse_response
class TestParseResponse:
    def test_hybrid_mlkem768_selected(self):
        spi_r = bytes.fromhex("0102030405060708")
        msg = message([(SA, proposal(1, HYBRID_SA)), (KE, ke(19)), (NONCE, os.urandom(32)),
                       (NOTIFY, notify(ike.N_FRAG_SUPPORTED)), (NOTIFY, notify(ike.N_INTERMEDIATE))], spi_r=spi_r)
        r = ike.parse_response(msg)
        assert r["exchange"] == IKE_SA_INIT
        assert r["spi_r"] == spi_r.hex()
        assert r["proposal_num"] == 1
        assert r["chosen"] == {ike.ENCR: (20, 256), ike.PRF: (7, None), ike.DH: (19, None), ike.ADDKE1: (36, None)}
        assert r["ke_group"] == 19
        assert r["notifies"] == [ike.N_FRAG_SUPPORTED, ike.N_INTERMEDIATE]
        d = ike._describe(r["chosen"])
        assert d["addke"] == "ML-KEM-768" and d["encr"] == "AES-GCM-16-256" and d["dh"] == "ECP-256 (gr.19)"

    @pytest.mark.parametrize("tid,name", [(35, "ML-KEM-512"), (36, "ML-KEM-768"), (37, "ML-KEM-1024")])
    def test_mlkem_transform_ids(self, tid, name):
        r = ike.parse_response(message([(SA, proposal(2, [(ike.ENCR, 12, 256), (ike.DH, 20), (ike.ADDKE1, tid)]))]))
        assert ike._describe(r["chosen"])["addke"] == name
        assert r["proposal_num"] == 2

    def test_classical_without_addke(self):
        sa = [(ike.ENCR, ike.ENCR_AES_CBC, 256), (ike.PRF, ike.PRF_SHA256), (ike.INTEG, ike.INTEG_SHA256_128),
              (ike.DH, 14)]
        r = ike.parse_response(message([(SA, proposal(3, sa)), (KE, ke(14, 256))]))
        assert ike.ADDKE1 not in r["chosen"]
        d = ike._describe(r["chosen"])
        assert d["addke"] is None and d["dh"] == "MODP-2048 (gr.14)" and d["integ"] == "HMAC-SHA2-256-128"
        assert r["ke_group"] == 14

    def test_invalid_ke_payload(self):
        r = ike.parse_response(message([(NOTIFY, notify(ike.N_INVALID_KE, struct.pack(">H", 20)))], spi_r=b"\0" * 8))
        assert r["notifies"] == [ike.N_INVALID_KE]
        assert r["want_group"] == 20
        assert r["chosen"] == {}

    def test_cookie(self):
        cookie = os.urandom(20)
        r = ike.parse_response(message([(NOTIFY, notify(ike.N_COOKIE, cookie))], spi_r=b"\0" * 8))
        assert r["cookie"] == cookie

    def test_no_proposal_chosen(self):
        r = ike.parse_response(message([(NOTIFY, notify(ike.N_NO_PROPOSAL))]))
        assert r["notifies"] == [ike.N_NO_PROPOSAL] and r["chosen"] == {}

    def test_notify_with_spi(self):
        # Notify med protokoll-ID og SPI-størrelse 4: data starter etter SPI-en
        body = struct.pack(">BBH", 1, 4, ike.N_INVALID_KE) + b"\xAA\xBB\xCC\xDD" + struct.pack(">H", 31)
        r = ike.parse_response(message([(NOTIFY, body)]))
        assert r["want_group"] == 31

    def test_unknown_payloads_skipped(self):
        vendor_id = (43, b"CISCO-DELETE-REASON")
        r = ike.parse_response(message([vendor_id, (SA, proposal(1, HYBRID_SA)), (KE, ke(19)), vendor_id]))
        assert r["chosen"][ike.ADDKE1] == (36, None)

    def test_too_short_raises(self):
        with pytest.raises(ValueError):
            ike.parse_response(b"\x00" * 27)

    def test_header_only(self):
        r = ike.parse_response(message([]))
        assert r["notifies"] == [] and r["chosen"] == {}

    def test_parses_own_request_proposal(self):
        # Rundtur: første forslag i vår egen IKE_SA_INIT skal inneholde ADDKE1 = ML-KEM-768
        pkt = ike.build_sa_init(os.urandom(8), ike._proposals([19, 20], True), 19, None)
        r = ike.parse_response(pkt)
        assert r["chosen"][ike.ADDKE1] == (36, None)
        assert r["ke_group"] == 19
        assert len(pkt) == struct.unpack(">I", pkt[24:28])[0]


# ------------------------------------------------------------ scan_ike mot UDP-stub
def _responder(*, cookie=None, want_group=None, sa=HYBRID_SA):
    """Simulert IKEv2-responder: (valgfri) COOKIE -> (valgfri) INVALID_KE -> SA. Svak-probe -> NO_PROPOSAL."""
    def handler(data, st):
        spi_i = data[:8]
        req = ike.parse_response(data)
        is_weak = req["chosen"].get(ike.DH, (0,))[0] in (1, 2, 5)
        if is_weak:
            return message([(NOTIFY, notify(ike.N_NO_PROPOSAL))], spi_i=spi_i, spi_r=b"\0" * 8)
        if cookie and req.get("cookie") != cookie:
            return message([(NOTIFY, notify(ike.N_COOKIE, cookie))], spi_i=spi_i, spi_r=b"\0" * 8)
        if want_group and req.get("ke_group") != want_group:
            return message([(NOTIFY, notify(ike.N_INVALID_KE, struct.pack(">H", want_group)))],
                           spi_i=spi_i, spi_r=b"\0" * 8)
        st["final_request"] = req
        chosen_sa = [(t[0], want_group, *t[2:]) if t[0] == ike.DH and want_group else t for t in sa]
        return message([(SA, proposal(1, chosen_sa)), (KE, ke(want_group or 19)), (NONCE, os.urandom(32)),
                        (NOTIFY, notify(ike.N_FRAG_SUPPORTED))], spi_i=spi_i)
    return handler


class TestScanIkeStub:
    def test_hybrid_with_cookie_and_invalid_ke(self):
        cookie = os.urandom(16)
        with UDPStub(_responder(cookie=cookie, want_group=20)) as s:
            r = ike.scan_ike("127.0.0.1", s.port, timeout=1)
        assert r["kex_state"] == "hybrid"
        assert r["kex_group"] == "ECP-384 (gr.20) + ML-KEM-768"
        assert r["chosen"]["addke"] == "ML-KEM-768"
        assert r["fragmentation"] is True and r["intermediate"] is False
        assert "weak_accepted" not in r
        assert s.state["final_request"]["cookie"] == cookie
        assert s.state["final_request"]["ke_group"] == 20

    def test_classical(self):
        sa = [(ike.ENCR, ike.ENCR_AES_GCM16, 256), (ike.PRF, ike.PRF_SHA256), (ike.DH, 19)]
        with UDPStub(_responder(sa=sa)) as s:
            r = ike.scan_ike("127.0.0.1", s.port, timeout=1)
        assert r["kex_state"] == "classical" and r["kex_group"] == "ECP-256 (gr.19)"

    def test_weak_group_accepted(self):
        def handler(data, st):
            req = ike.parse_response(data)
            if req["chosen"].get(ike.DH, (0,))[0] == 2:
                sa = [(ike.ENCR, ike.ENCR_3DES), (ike.PRF, ike.PRF_SHA1), (ike.INTEG, ike.INTEG_SHA1_96), (ike.DH, 2)]
                return message([(SA, proposal(1, sa)), (KE, ke(2, 128))], spi_i=data[:8])
            return message([(NOTIFY, notify(ike.N_NO_PROPOSAL))], spi_i=data[:8])
        with UDPStub(handler) as s:
            r = ike.scan_ike("127.0.0.1", s.port, timeout=1)
        assert r["kex_state"] == "unverifiable"
        assert any("NO_PROPOSAL_CHOSEN" in e for e in r["errors"])
        assert r["weak_accepted"]["dh"] == "MODP-1024 (gr.2)"
        assert r["weak_accepted"]["encr"] == "3DES"

    @pytest.mark.parametrize("group,name", [(24, "MODP-2048/256 (gr.24)"), (23, "MODP-2048/224 (gr.23)"),
                                            (22, "MODP-1024/160 (gr.22)")])
    def test_rfc5114_group_accepted(self, group, name):
        """Responder som bare godtar en RFC 5114-gruppe: INVALID_KE -> proben bytter gruppe (issue #5)."""
        def handler(data, st):
            req = ike.parse_response(data)
            st.setdefault("ke_groups", []).append(req.get("ke_group"))
            if req["chosen"].get(ike.ADDKE1) or ike.ENCR_3DES not in [t for t, *_ in _encrs(data)]:
                return message([(NOTIFY, notify(ike.N_NO_PROPOSAL))], spi_i=data[:8])  # moderne forslag avvises
            if req.get("ke_group") != group:
                return message([(NOTIFY, notify(ike.N_INVALID_KE, struct.pack(">H", group)))], spi_i=data[:8], spi_r=b"\0" * 8)
            sa = [(ike.ENCR, ike.ENCR_AES_CBC, 128), (ike.PRF, ike.PRF_SHA256), (ike.INTEG, ike.INTEG_SHA256_128), (ike.DH, group)]
            return message([(SA, proposal(1, sa)), (KE, ke(2, len(ike.ke_data(group))))], spi_i=data[:8])
        with UDPStub(handler) as s:
            r = ike.scan_ike("127.0.0.1", s.port, timeout=1)
        assert r["weak_accepted"]["dh"] == name
        assert group in s.state["ke_groups"]

    @pytest.mark.parametrize("group,size", [(22, 128), (23, 256), (24, 256)])
    def test_rfc5114_ke_is_valid_subgroup_element(self, group, size):
        p, g, q = ike.RFC5114[group]
        y = int.from_bytes(ike.ke_data(group), "big")
        assert len(ike.ke_data(group)) == size
        assert 1 < y < p - 1 and pow(y, q, p) == 1  # RFC 6989-sjekk på respondersiden

    def test_weak_probe_offers_all_deprecated_groups(self):
        assert set(ike.WEAK_GROUPS) == {1, 2, 5, 22, 23, 24}
        offered = {tid for prop in ike._proposals(ike.WEAK_GROUPS, False, weak=True) for t, tid, _ in prop if t == ike.DH}
        assert offered == set(ike.WEAK_GROUPS)

    def test_no_answer(self):
        with UDPStub(lambda d, st: None) as s:
            r = ike.scan_ike("127.0.0.1", s.port, timeout=0.3)
        assert r["kex_state"] == "unverifiable"
        assert len(s.state["requests"]) == 2  # original + én retransmisjon


def _encrs(data):
    """ENCR-transformer i første forslag i en IKE_SA_INIT-forespørsel (for stubber)."""
    out, off, nxt = [], 28, data[16]
    while nxt and off + 4 <= len(data):
        plen = struct.unpack(">H", data[off + 2:off + 4])[0]
        if nxt == SA:
            body = data[off + 4:off + plen]
            ntr, t_off = body[7], 8 + body[6]
            for _ in range(ntr):
                tlen = struct.unpack(">H", body[t_off + 2:t_off + 4])[0]
                ttype, tid = body[t_off + 4], struct.unpack(">H", body[t_off + 6:t_off + 8])[0]
                if ttype == ike.ENCR:
                    out.append((tid,))
                t_off += tlen
        nxt, off = data[off], off + plen
    return [(tid,) for (tid,) in out]
