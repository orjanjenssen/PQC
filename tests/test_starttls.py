"""STARTTLS-varianter mot lokale servere: IMAP, POP3, FTP, LDAP, XMPP, PostgreSQL, MySQL, RDP (issue #16)."""
from __future__ import annotations

import ssl
import struct

import pytest

from app.scanner import engine, tls, util

from .stubs import SSLServer, TCPStub, recv_exact


def readline(c):
    b = b""
    while not b.endswith(b"\n"):
        b += recv_exact(c, 1)
    return b


def until(c, marker):
    b = b""
    while marker not in b:
        b += recv_exact(c, 1)
    return b


def pre_imap(c):
    c.sendall(b"* OK IMAP4rev1 ready\r\n"); assert readline(c).startswith(b"a1 STARTTLS"); c.sendall(b"a1 OK Begin TLS\r\n")


def pre_pop3(c):
    c.sendall(b"+OK POP3 ready\r\n"); assert readline(c).startswith(b"STLS"); c.sendall(b"+OK Begin TLS\r\n")


def pre_ftp(c):
    c.sendall(b"220-Welcome\r\n220 ready\r\n"); assert readline(c).startswith(b"AUTH TLS"); c.sendall(b"234 AUTH TLS OK\r\n")


def pre_ldap(c, code=0):
    req = recv_exact(c, 2); req += recv_exact(c, req[1])
    assert util.LDAP_STARTTLS_OID in req
    c.sendall(bytes([0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, code, 0x04, 0x00, 0x04, 0x00]))


def pre_xmpp(c):
    hdr = until(c, b"version='1.0'>")
    assert b"to='pq.test'" in hdr
    c.sendall(b"<?xml version='1.0'?><stream:stream from='pq.test' id='1' version='1.0' "
              b"xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>"
              b"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls>"
              b"</stream:features>")
    until(c, b"/>")
    c.sendall(b"<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")


def pre_postgres(c, answer=b"S"):
    assert struct.unpack(">II", recv_exact(c, 8)) == (8, 80877103)
    c.sendall(answer)


def mysql_greeting(caps=0x0800 | 0x0200 | 0x8000):
    payload = (b"\x0a" + b"8.0.36\x00" + struct.pack("<I", 7) + b"abcdefgh" + b"\x00" + struct.pack("<H", caps)
               + b"\x21" + struct.pack("<H", 2) + struct.pack("<H", 0) + b"\x15" + b"\x00" * 10 + b"ijklmnopqrst\x00")
    return len(payload).to_bytes(3, "little") + b"\x00" + payload


def pre_mysql(c):
    c.sendall(mysql_greeting())
    hdr = recv_exact(c, 4)
    body = recv_exact(c, int.from_bytes(hdr[:3], "little"))
    assert hdr[3] == 1 and struct.unpack_from("<I", body)[0] & 0x0800


def rdp_cc(neg_type=0x02, value=0x01):
    x224 = b"\xd0\x00\x00\x12\x34\x00" + bytes([neg_type, 0, 8, 0]) + struct.pack("<I", value)
    tpdu = bytes([len(x224)]) + x224
    return b"\x03\x00" + struct.pack(">H", 4 + len(tpdu)) + tpdu


def pre_rdp(c):
    hdr = recv_exact(c, 4); body = recv_exact(c, struct.unpack(">H", hdr[2:4])[0] - 4)
    assert body[1] == 0xE0 and struct.unpack_from("<I", body, 11)[0] == 0x03
    c.sendall(rdp_cc())


PRE = {"imap": pre_imap, "pop3": pre_pop3, "ftp": pre_ftp, "ldap": pre_ldap, "xmpp": pre_xmpp,
       "postgres": pre_postgres, "mysql": pre_mysql, "rdp": pre_rdp}


def tls12(ctx):
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ecdh_curve("secp384r1")


@pytest.mark.parametrize("proto", sorted(PRE))
def test_scan_tls_over_starttls(proto):
    with SSLServer(tls12, preamble=PRE[proto]) as srv:
        r = tls.scan_tls("127.0.0.1", srv.port, sni="pq.test", timeout=3, starttls=proto)
    assert r["kex_state"] == "classical", r["errors"]
    assert r["kex_group"] == "secp384r1"
    assert r["versions"]["TLS 1.2"] is True
    assert r.get("chain") and r["chain"][0]["key"]["label"] == "RSA-2048"


def _expect_error(handler, proto, match):
    with TCPStub(handler) as s:
        sock = util.connect("127.0.0.1", s.port, 3)
        with pytest.raises(ConnectionError, match=match):
            util.STARTTLS[proto](sock, "pq.test")
        sock.close()


def test_postgres_without_tls():
    _expect_error(lambda c, cap: pre_postgres(c, b"N"), "postgres", "TLS")


def test_ldap_starttls_refused():
    _expect_error(lambda c, cap: pre_ldap(c, 2), "ldap", "resultCode 2")


def test_mysql_without_ssl_capability():
    _expect_error(lambda c, cap: c.sendall(mysql_greeting(0x0200 | 0x8000)), "mysql", "tilbyr ikke TLS")


def test_rdp_negotiation_failure():
    def h(c, cap):
        hdr = recv_exact(c, 4); recv_exact(c, struct.unpack(">H", hdr[2:4])[0] - 4)
        c.sendall(rdp_cc(0x03, 0x05))
    _expect_error(h, "rdp", "forhandling feilet")


def test_imap_bad_greeting():
    _expect_error(lambda c, cap: c.sendall(b"* BYE go away\r\n"), "imap", "IMAP-hilsen")


def test_engine_profiles_and_schemes(monkeypatch):
    monkeypatch.setenv("SCAN_ALLOW", "10.0.0.0/8")
    monkeypatch.setenv("SCAN_MODE", "private")
    svcs, _ = engine.build_targets("10.0.0.9", ["db", "iot", "voip", "remote", "mgmt", "dns", "file"], "", False,
                                   lambda m: None)
    by_port = {s["port"]: (s["probe"], s["channel"]) for s in svcs}
    assert by_port[5432] == ("postgres", "db") and by_port[3306] == ("mysql", "db")
    assert by_port[8883] == ("tls", "iot") and by_port[5061] == ("tls", "voip")
    assert by_port[3389] == ("rdp", "remote") and by_port[830] == ("ssh", "mgmt")
    assert by_port[853] == ("tls", "dns") and by_port[21] == ("ftp", "file")
    svcs, _ = engine.build_targets("postgres://10.0.0.9 mqtts://10.0.0.10 rdp://10.0.0.11:13389", ["web"], "",
                                   False, lambda m: None)
    got = {(s["ip"], s["port"], s["probe"], s["channel"]) for s in svcs}
    assert got == {("10.0.0.9", 5432, "postgres", "db"), ("10.0.0.10", 8883, "tls", "iot"),
                   ("10.0.0.11", 13389, "rdp", "remote")}


def test_extra_ports_with_probe():
    p = engine.parse_extra_ports("15432/postgres, 1389/ldap, 8080, 2222")
    assert p[15432] == ("postgres", "db") and p[1389] == ("ldap", "ldaps")
    assert p[8080] == ("tls", "web") and p[2222] == ("ssh", "ssh")


def _ftp_no_tls(c, cap):
    c.sendall(b"220 ready\r\n")
    try:
        while True:
            readline(c)
            c.sendall(b"502 Unknown command received.\r\n")
    except Exception:
        pass


def test_no_tls_is_cleartext_finding_not_silent():
    """Tjeneste som svarer uten TLS (FTP 502 på AUTH TLS, MySQL uten CLIENT_SSL) skal bli
    funnet «no_tls», ikke «svarte ikke på probe» (feil funnet på NAS-test)."""
    from app.scanner import scoring
    with TCPStub(_ftp_no_tls) as s:
        r_ftp = tls.scan_tls("127.0.0.1", s.port, timeout=3, starttls="ftp")
    with TCPStub(lambda c, cap: c.sendall(mysql_greeting(0x0200 | 0x8000))) as s:
        r_my = tls.scan_tls("127.0.0.1", s.port, timeout=3, starttls="mysql")
    for r in (r_ftp, r_my):
        assert r["kex_state"] == "unverifiable" and r["no_tls"], r
    assert "AUTH TLS avvist" in r_ftp["no_tls"]
    svcs = []
    for i, (r, port, ch) in enumerate(((r_ftp, 21, "file"), (r_my, 3306, "db")), 1):
        svcs.append({**r, "id": f"S{i:03d}", "host": "10.0.0.9", "ip": "10.0.0.9", "port": port,
                     "probe": "tls", "channel": ch, "transport": "tcp"})
    a = scoring.analyze({"services": svcs, "domain_info": {}}, lang="nb")
    keys = {f["key"]: f for f in a["findings"]}
    assert "no_tls" in keys and keys["no_tls"]["kind"] == "vuln" and keys["no_tls"]["count"] == 2
    assert "unverifiable" not in keys
    assert not any("svarte ikke" in u["area"] for u in a["unverifiable"])
