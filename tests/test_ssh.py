"""Tester for SSH-proben: read_kexinit (og klassifisering i scan_ssh) mot lokal stub-server."""
from __future__ import annotations

import os
import struct

import pytest

from app.scanner import ssh

from .stubs import TCPStub, recv_exact

OPENSSH10_KEX = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
                 "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256",
                 "ext-info-s", "kex-strict-s-v00@openssh.com"]


def namelist(xs) -> bytes:
    b = ",".join(xs).encode()
    return struct.pack(">I", len(b)) + b


def kexinit_packet(kex, hostkey=("ssh-ed25519",), enc=("aes256-gcm@openssh.com",), mac=("hmac-sha2-256",),
                   msg=20) -> bytes:
    payload = bytes([msg]) + os.urandom(16)
    for lst in (kex, hostkey, enc, enc, mac, mac, ("none",), ("none",), (), ()):
        payload += namelist(lst)
    payload += b"\x00" + b"\x00" * 4
    pad = 8 - ((4 + 1 + len(payload)) % 8)
    if pad < 4:
        pad += 8
    plen = 1 + len(payload) + pad
    return struct.pack(">IB", plen, pad) + payload + os.urandom(pad)


def ssh_stub(banner: bytes, packet: bytes, pre_lines=()):
    def handler(conn, cap):
        for line in pre_lines:
            conn.sendall(line)
        conn.sendall(banner)
        # les klientens versjonsstreng
        buf = b""
        while not buf.endswith(b"\n"):
            buf += recv_exact(conn, 1)
        cap["client_banner"] = buf
        conn.sendall(packet)
    return handler


class TestReadKexinit:
    def test_openssh10_mlkem(self):
        pkt = kexinit_packet(OPENSSH10_KEX, hostkey=("rsa-sha2-512", "ssh-ed25519"))
        with TCPStub(ssh_stub(b"SSH-2.0-OpenSSH_10.0\r\n", pkt)) as s:
            r = ssh.read_kexinit("127.0.0.1", s.port, timeout=3)
        assert s.error is None
        assert s.captured["client_banner"].startswith(b"SSH-2.0-PQsjekk")
        assert r["banner"] == "SSH-2.0-OpenSSH_10.0"
        assert r["kex"] == OPENSSH10_KEX
        assert r["hostkey"] == ["rsa-sha2-512", "ssh-ed25519"]
        assert r["enc_c2s"] == r["enc_s2c"] == ["aes256-gcm@openssh.com"]
        assert r["mac_c2s"] == ["hmac-sha2-256"]
        assert r["comp_c2s"] == ["none"]
        assert set(r) == {"banner", *ssh.FIELDS}

    def test_lines_before_banner_are_skipped(self):
        pkt = kexinit_packet(["curve25519-sha256"])
        pre = [b"Velkommen til example.com\r\n", b"Uautorisert bruk forbudt\r\n"]
        with TCPStub(ssh_stub(b"SSH-2.0-Cisco-1.25\r\n", pkt, pre)) as s:
            r = ssh.read_kexinit("127.0.0.1", s.port, timeout=3)
        assert r["banner"] == "SSH-2.0-Cisco-1.25"
        assert r["kex"] == ["curve25519-sha256"]

    def test_empty_namelists(self):
        pkt = kexinit_packet(["curve25519-sha256"], mac=())
        with TCPStub(ssh_stub(b"SSH-2.0-x\r\n", pkt)) as s:
            r = ssh.read_kexinit("127.0.0.1", s.port, timeout=3)
        assert r["mac_c2s"] == [] and r["mac_s2c"] == []

    def test_not_kexinit_raises(self):
        pkt = kexinit_packet(["curve25519-sha256"], msg=1)  # SSH_MSG_DISCONNECT
        with TCPStub(ssh_stub(b"SSH-2.0-x\r\n", pkt)) as s:
            with pytest.raises(ConnectionError, match="KEXINIT"):
                ssh.read_kexinit("127.0.0.1", s.port, timeout=3)

    def test_oversized_packet_rejected(self):
        with TCPStub(ssh_stub(b"SSH-2.0-x\r\n", struct.pack(">I", 1_000_000) + b"\x04")) as s:
            with pytest.raises(ConnectionError, match="pakkelengde"):
                ssh.read_kexinit("127.0.0.1", s.port, timeout=3)

    def test_no_banner_raises(self):
        def handler(conn, cap):
            buf = b""
            while not buf.endswith(b"\n"):
                buf += recv_exact(conn, 1)
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\n")
        with TCPStub(handler) as s:
            with pytest.raises(ConnectionError, match="banner"):
                ssh.read_kexinit("127.0.0.1", s.port, timeout=3)


class TestScanSshClassification:
    def _scan(self, banner, **kw):
        with TCPStub(ssh_stub(banner, kexinit_packet(**kw))) as s:
            return ssh.scan_ssh("127.0.0.1", s.port, timeout=3, hostkeys=False)

    def test_hybrid(self):
        r = self._scan(b"SSH-2.0-OpenSSH_10.0\r\n", kex=OPENSSH10_KEX)
        assert r["kex_state"] == "hybrid"
        assert r["kex_group"] == "mlkem768x25519-sha256"
        assert r["vendor"] == "OpenSSH"
        assert r["weak_kex"] == []

    @pytest.mark.parametrize("kex", [
        ["mlkem768nistp256-sha256", "ecdh-sha2-nistp256"],              # Cisco-dokumentasjonens servereksempel
        ["mlkem768x25519-sha256", "mlkem768nistp256-sha256", "ecdh-sha2-nistp384"],
        ["mlkem1024nistp384-sha384", "ecdh-sha2-nistp256"],             # CNSA 2.0-nivå
        ["mlkem1024nistp384-sha384", "mlkem768nistp256-sha256", "mlkem768x25519-sha256"],  # kun PQC (ingen klassisk reserve)
    ])
    def test_cisco_pqc_kex_names(self, kex):
        """Navnene fra Ciscos «Post Quantum Cryptography for SSHv2 sessions» skal gi hybrid."""
        r = self._scan(b"SSH-2.0-Cisco-1.25\r\n", kex=kex)
        assert r["kex_state"] == "hybrid"
        assert r["kex_group"] == kex[0]
        assert set(r["pq_kex"]) == {k for k in kex if k.startswith("mlkem")}
        assert r["vendor"] == "Cisco" and r["weak_kex"] == []

    def test_classical_cisco_with_weak_algorithms(self):
        r = self._scan(b"SSH-2.0-Cisco-1.25\r\n",
                       kex=["diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"],
                       hostkey=("ssh-rsa",), enc=("aes128-cbc", "3des-cbc", "aes128-ctr"),
                       mac=("hmac-sha1", "hmac-sha2-256"))
        assert r["kex_state"] == "classical"
        assert r["kex_group"] == "diffie-hellman-group14-sha1"
        assert r["vendor"] == "Cisco"
        assert r["weak_kex"] == ["diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"]
        assert r["weak_enc"] == ["3des-cbc"]
        assert r["cbc_enc"] == ["aes128-cbc"]
        assert r["weak_mac"] == ["hmac-sha1"]
        assert r["weak_hostkey"] == ["ssh-rsa (RSA med SHA-1-signaturer)"]

    def test_unreachable_is_unverifiable(self):
        import socket
        tmp = socket.socket()
        tmp.bind(("127.0.0.1", 0))
        port = tmp.getsockname()[1]
        tmp.close()  # ingen lytter -> connection refused
        r = ssh.scan_ssh("127.0.0.1", port, timeout=1, hostkeys=False)
        assert r["kex_state"] == "unverifiable" and r["errors"]


def test_missing_hostkey_reason_is_reported():
    """Når vertsnøkkelen ikke kan hentes (her: bare chacha20, som klientbiblioteket mangler),
    skal årsaken stå i «errors» i stedet for å forsvinne stille."""
    with TCPStub(ssh_stub(b"SSH-2.0-OpenSSH_9.8\r\n",
                          kexinit_packet(kex=OPENSSH10_KEX, enc=("chacha20-poly1305@openssh.com",)))) as s:
        r = ssh.scan_ssh("127.0.0.1", s.port, timeout=3, hostkeys=True)
    assert r["kex_state"] == "hybrid"
    assert r["hostkeys"] == []
    assert any(e.startswith("vertsnøkkel") for e in r["errors"])


def test_hostkey_stops_after_refused_connection():
    """Lukker serveren forbindelsen før banner, skal proben stoppe etter første forsøk (ikke hamre)."""
    calls = []

    def h(conn, cap):
        calls.append(1)
        conn.close()

    with TCPStub(h) as s:
        errs = []
        assert ssh.hostkey_details("127.0.0.1", s.port, timeout=2, errors=errs) == []
    assert len(calls) == 1
    assert len(errs) == 1 and "lukket nye forbindelser" in errs[0]
