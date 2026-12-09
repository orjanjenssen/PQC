"""Små lokale stub-servere (TCP/UDP på 127.0.0.1, tilfeldig port) for parsertestene."""
from __future__ import annotations

import socket
import threading


class TCPStub:
    """Godtar én forbindelse og kjører handler(conn) i egen tråd."""

    def __init__(self, handler):
        self.handler = handler
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.sock.settimeout(5)
        self.port = self.sock.getsockname()[1]
        self.error: BaseException | None = None
        self.captured: dict = {}
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        try:
            conn, _ = self.sock.accept()
            conn.settimeout(5)
            with conn:
                self.handler(conn, self.captured)
        except BaseException as e:  # noqa: BLE001
            self.error = e

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.thread.join(5)
        self.sock.close()


class UDPStub:
    """Svarer på hvert datagram med handler(data, state) -> bytes | None."""

    def __init__(self, handler):
        self.handler = handler
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.state: dict = {"requests": []}
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                return
            self.state["requests"].append(data)
            resp = self.handler(data, self.state)
            if resp:
                self.sock.sendto(resp, addr)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self.thread.join(2)
        self.sock.close()


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        c = conn.recv(n - len(buf))
        if not c:
            raise ConnectionError("lukket")
        buf += c
    return buf


class SSLServer:
    """Ekte TLS-server (Pythons ssl/OpenSSL) som godtar mange forbindelser.

    configure(ctx) får en SSLContext med sertifikat lastet og kan begrense versjoner,
    chiffer og kurver. Svarer på HTTP-forespørsel med en Server-header.
    """

    def __init__(self, configure=None, key_type="rsa", preamble=None):
        import datetime
        import os
        import ssl
        import tempfile

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        from cryptography.x509.oid import NameOID

        key = rsa.generate_private_key(65537, 2048) if key_type == "rsa" else ec.generate_private_key(ec.SECP384R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pq.test")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=30)).sign(key, hashes.SHA256()))
        self._dir = tempfile.TemporaryDirectory()
        cp, kp = os.path.join(self._dir.name, "c.pem"), os.path.join(self._dir.name, "k.pem")
        with open(cp, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        with open(kp, "wb") as f:
            f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
        self.preamble = preamble
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cp, kp)
        if configure:
            configure(self.ctx)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _one(self, conn):
        try:
            conn.settimeout(3)
            if self.preamble:
                self.preamble(conn)
            s = self.ctx.wrap_socket(conn, server_side=True)
            if s.recv(4096):
                s.sendall(b"HTTP/1.1 200 OK\r\nServer: pq-test\r\nContent-Length: 0\r\n\r\n")
            s.close()
        except Exception:  # noqa: BLE001 – proben avbryter håndtrykk med vilje
            pass
        finally:
            conn.close()

    def _run(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._one, args=(conn,), daemon=True).start()

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self.thread.join(2)
        self.sock.close()
        self._dir.cleanup()
