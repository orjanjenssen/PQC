"""Felles hjelpefunksjoner for probene."""
from __future__ import annotations

import ipaddress
import socket
import struct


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
def smtp_starttls(sock: socket.socket) -> str:
    """Kjør SMTP-dialog fram til STARTTLS. Returnerer banner."""
    banner = _smtp_read(sock)
    if not banner.startswith("220"):
        raise ConnectionError(f"uventet SMTP-banner: {banner[:60]}")
    sock.sendall(b"EHLO pqsjekk.local\r\n")
    ehlo = _smtp_read(sock)
    if "STARTTLS" not in ehlo.upper():
        raise ConnectionError("serveren tilbyr ikke STARTTLS")
    sock.sendall(b"STARTTLS\r\n")
    resp = _smtp_read(sock)
    if not resp.startswith("220"):
        raise ConnectionError(f"STARTTLS avvist: {resp[:60]}")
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


STARTTLS = {"smtp": smtp_starttls}
