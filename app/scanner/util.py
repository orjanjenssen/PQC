"""Felles hjelpefunksjoner for probene."""
from __future__ import annotations

import ipaddress
import socket
import struct


class NoTLS(ConnectionError):
    """Tjenesten svarte i sin egen protokoll, men tilbyr eller godtar ikke TLS (klartekst)."""


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("forbindelsen ble lukket")
        buf += chunk
    return buf


def recv_line(sock: socket.socket, limit: int = 4096) -> bytes:
    buf = b""
    while not buf.endswith(b"\n"):
        c = sock.recv(1)
        if not c:
            break
        buf += c
        if len(buf) > limit:
            break
    return buf


def u16(b: bytes, o: int) -> int:
    return struct.unpack_from(">H", b, o)[0]


def u24(b: bytes, o: int) -> int:
    return int.from_bytes(b[o:o + 3], "big")


def connect(host: str, port: int, timeout: float) -> socket.socket:
    s = socket.create_connection((host, port), timeout=timeout)
    s.settimeout(timeout)
    return s


# --------------------------------------------------------------- STARTTLS
# Hver funksjon tar (sock, host) og fører forbindelsen fram til punktet der TLS-håndtrykket
# starter. Feil gir ConnectionError med kort forklaring.
def smtp_starttls(sock: socket.socket, host: str = "") -> str:
    """Kjør SMTP-dialog fram til STARTTLS. Returnerer banner."""
    banner = _smtp_read(sock)
    if not banner.startswith("220"):
        raise ConnectionError(f"uventet SMTP-banner: {banner[:60]}")
    sock.sendall(b"EHLO pqsjekk.local\r\n")
    ehlo = _smtp_read(sock)
    if "STARTTLS" not in ehlo.upper():
        raise NoTLS("serveren tilbyr ikke STARTTLS")
    sock.sendall(b"STARTTLS\r\n")
    resp = _smtp_read(sock)
    if not resp.startswith("220"):
        raise NoTLS(f"STARTTLS avvist: {resp[:60]}")
    return banner.splitlines()[0][4:] if banner else ""


def _smtp_read(sock: socket.socket) -> str:
    out = []
    while True:
        line = recv_line(sock).decode("latin-1")
        if not line:
            break
        out.append(line.rstrip())
        if len(line) < 4 or line[3] != "-":
            break
    return "\n".join(out)


def _line(sock) -> str:
    return recv_line(sock).decode("latin-1", "replace").strip()


def imap_starttls(sock, host=""):
    g = _line(sock)
    if not g.startswith("* OK"):
        raise ConnectionError(f"uventet IMAP-hilsen: {g[:60]}")
    sock.sendall(b"a1 STARTTLS\r\n")
    for _ in range(20):
        line = _line(sock)
        if line.startswith("a1 "):
            if line.startswith("a1 OK"):
                return g
            raise NoTLS(f"STARTTLS avvist: {line[:60]}")
        if not line:
            break
    raise ConnectionError("ingen svar på IMAP STARTTLS")


def pop3_starttls(sock, host=""):
    g = _line(sock)
    if not g.startswith("+OK"):
        raise ConnectionError(f"uventet POP3-hilsen: {g[:60]}")
    sock.sendall(b"STLS\r\n")
    r = _line(sock)
    if not r.startswith("+OK"):
        raise NoTLS(f"STLS avvist: {r[:60]}")
    return g


def ftp_starttls(sock, host=""):
    g = _smtp_read(sock)  # samme flerlinjeformat (220-…/220 …)
    if not g.startswith("220"):
        raise ConnectionError(f"uventet FTP-hilsen: {g[:60]}")
    sock.sendall(b"AUTH TLS\r\n")
    r = _smtp_read(sock)
    if not r.startswith("234"):
        raise NoTLS(f"AUTH TLS avvist: {r[:60]}")
    return g


LDAP_STARTTLS_OID = b"1.3.6.1.4.1.1466.20037"


def ldap_starttls(sock, host=""):
    """LDAPv3 ExtendedRequest StartTLS (RFC 4511 §4.14)."""
    req = b"\x80" + bytes([len(LDAP_STARTTLS_OID)]) + LDAP_STARTTLS_OID
    op = b"\x77" + bytes([len(req)]) + req
    msg = b"\x02\x01\x01" + op
    sock.sendall(b"\x30" + bytes([len(msg)]) + msg)
    hdr = recv_exact(sock, 2)
    if hdr[0] != 0x30:
        raise ConnectionError("ugyldig LDAP-svar")
    ln = hdr[1]
    if ln & 0x80:
        ln = int.from_bytes(recv_exact(sock, ln & 0x7F), "big")
    if ln > 4096:
        raise ConnectionError("ugyldig LDAP-svarlengde")
    body = recv_exact(sock, ln)
    i = body.find(b"\x78")
    j = body.find(b"\x0a\x01", i if i >= 0 else 0)
    if i < 0 or j < 0 or j + 2 >= len(body):
        raise ConnectionError("LDAP: ikke et ExtendedResponse")
    code = body[j + 2]
    if code != 0:
        raise NoTLS(f"LDAP StartTLS avvist (resultCode {code})")
    return "LDAP"


def xmpp_starttls(sock, host=""):
    dom = (host or "localhost").encode("idna")
    sock.sendall(b"<?xml version='1.0'?><stream:stream to='" + dom + b"' xmlns='jabber:client' "
                 b"xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>")
    buf = b""
    while b"</stream:features>" not in buf:
        c = sock.recv(4096)
        if not c:
            raise ConnectionError("XMPP-strømmen ble lukket")
        buf += c
        if len(buf) > 65536:
            raise ConnectionError("XMPP: for stort svar")
    if b"urn:ietf:params:xml:ns:xmpp-tls" not in buf:
        raise NoTLS("XMPP-serveren tilbyr ikke STARTTLS")
    sock.sendall(b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
    r = b""
    while b">" not in r:
        c = sock.recv(1024)
        if not c:
            break
        r += c
    if b"<proceed" not in r:
        raise NoTLS("XMPP STARTTLS avvist")
    return "XMPP"


def postgres_starttls(sock, host=""):
    sock.sendall(struct.pack(">II", 8, 80877103))  # SSLRequest
    r = recv_exact(sock, 1)
    if r != b"S":
        raise NoTLS("PostgreSQL tilbyr ikke TLS (svarte 'N')")
    return "PostgreSQL"


def mysql_starttls(sock, host=""):
    hdr = recv_exact(sock, 4)
    ln = int.from_bytes(hdr[:3], "little")
    if ln > 65535:
        raise ConnectionError("ugyldig MySQL-hilsen")
    pkt = recv_exact(sock, ln)
    if not pkt or pkt[0] == 0xFF:
        raise ConnectionError("MySQL avviste forbindelsen")
    if pkt[0] != 10:
        raise ConnectionError(f"ukjent MySQL-protokoll {pkt[0]}")
    end = pkt.index(b"\x00", 1)
    version = pkt[1:end].decode("latin-1", "replace")
    o = end + 1 + 4 + 8 + 1
    caps = struct.unpack_from("<H", pkt, o)[0]
    if not caps & 0x0800:  # CLIENT_SSL
        raise NoTLS("MySQL-serveren tilbyr ikke TLS")
    flags = 0x0800 | 0x0200 | 0x8000  # SSL | PROTOCOL_41 | SECURE_CONNECTION
    payload = struct.pack("<IIB", flags, 16 * 1024 * 1024, 33) + b"\x00" * 23
    sock.sendall(len(payload).to_bytes(3, "little") + b"\x01" + payload)
    return f"MySQL {version}"


def rdp_starttls(sock, host=""):
    """X.224 Connection Request med RDP_NEG_REQ (TLS | CredSSP), deretter TLS."""
    neg = b"\x01\x00\x08\x00" + struct.pack("<I", 0x03)
    x224 = b"\xe0\x00\x00\x00\x00\x00" + neg
    tpdu = bytes([len(x224)]) + x224
    sock.sendall(b"\x03\x00" + struct.pack(">H", 4 + len(tpdu)) + tpdu)
    hdr = recv_exact(sock, 4)
    if hdr[0] != 3:
        raise ConnectionError("ikke RDP (TPKT mangler)")
    body = recv_exact(sock, struct.unpack(">H", hdr[2:4])[0] - 4)
    if len(body) < 2 or body[1] & 0xF0 != 0xD0:
        raise ConnectionError("RDP: ingen Connection Confirm")
    if len(body) >= 15:
        typ = body[7]
        if typ == 0x03:
            raise ConnectionError(f"RDP: forhandling feilet (kode {struct.unpack_from('<I', body, 11)[0]})")
        proto = struct.unpack_from("<I", body, 11)[0]
        if typ == 0x02 and proto == 0:
            raise NoTLS("RDP: serveren valgte standard RDP-sikkerhet uten TLS")
    return "RDP"


STARTTLS = {"smtp": smtp_starttls, "imap": imap_starttls, "pop3": pop3_starttls, "ftp": ftp_starttls,
            "ldap": ldap_starttls, "xmpp": xmpp_starttls, "postgres": postgres_starttls,
            "mysql": mysql_starttls, "rdp": rdp_starttls}
