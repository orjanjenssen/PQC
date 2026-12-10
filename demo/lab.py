"""PQ-sjekk demo-lab: simulerte enheter på 127.0.10.x for visning og opplæring (issue #14).

Kjører KUN i demo-containeren (docker-compose.demo.yml). Ingen trafikk forlater containeren.
TLS-tjenestene bruker containerens ekte OpenSSL 3.5, så «hybrid» er en ekte X25519MLKEM768-forhandling.
SSH og IKEv2 er protokollstubber som svarer som ekte enheter ville gjort.

  python -m demo.lab            # starter labben og legger inn én demo-skann når appen svarer
"""
from __future__ import annotations

import base64
import datetime
import json
import logging
import os
import socket
import ssl
import struct
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path
import warnings

import paramiko
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from app.scanner import ike

DOMAIN = "demo.test"  # RFC 2606: reservert, kolliderer aldri med ekte navn
HOSTS = {
    "vpn-hub01": "127.0.10.11",   # VPN-hub med ML-KEM i IKEv2 + hybrid TLS og SSH
    "rtr-branch02": "127.0.10.12",  # avdelingsruter: klassisk IKEv2 med PPK, godtar gruppe 24, SSH med SHA-1/CBC
    "fw-edge01": "127.0.10.13",   # brannmur: admin-GUI med TLS 1.0, selvsignert 10 år
    "sw-core01": "127.0.10.14",   # kjernesvitsj: klassisk SSH, web-admin uten TLS 1.3
    "portal": "127.0.10.15",      # webportal: hybrid PQ (ekte OpenSSL 3.5)
    "legacy-web": "127.0.10.16",  # gammel webserver: RSA-1024, TLS 1.0
    "jump01": "127.0.10.17",      # hoppserver: OpenSSH 10 (mlkem768x25519-sha256)
    "mail01": "127.0.10.18",      # e-post: SMTP/IMAP med STARTTLS, hybrid
    "db01": "127.0.10.19",        # PostgreSQL med STARTTLS, kun TLS 1.2
    "iot-gw01": "127.0.10.20",    # IoT-gateway: MQTTS, lang sertifikatlevetid
    "ldap01": "127.0.10.21",      # katalog: LDAPS, klassisk TLS 1.3
}
PROFILES = ["web", "ssh", "vpn", "mail", "db", "iot", "ldap"]
SCAN_NAME = "DEMO – simulert nettverk"
TMP = tempfile.mkdtemp(prefix="pqdemo-")
# Proben avviser bevisst enkelte vertsnøkkeltyper; paramiko logger det som feil. Ikke støy i containerloggen.
logging.getLogger("paramiko").setLevel(logging.CRITICAL)
warnings.filterwarnings("ignore", category=DeprecationWarning)  # TLS 1.0 er med vilje i demoen


def fqdn(h):
    return f"{h}.{DOMAIN}"


# ------------------------------------------------------------------ sertifikater
def cert(cn, key, days, issuer_cn=None, org=None):
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, cn)]
    if org:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, org))
    name = x509.Name(attrs)
    iss = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)]) if issuer_cn else name
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(iss).public_key(key.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=20))
         .not_valid_after(now + datetime.timedelta(days=days))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), False).sign(key, hashes.SHA256()))
    cp, kp = os.path.join(TMP, cn + ".crt"), os.path.join(TMP, cn + ".key")
    with open(cp, "wb") as f:
        f.write(c.public_bytes(serialization.Encoding.PEM))
    with open(kp, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    return cp, kp


def ctx_hybrid(cn, issuer="Demo Intern CA"):
    """OpenSSL 3.5-standard: X25519MLKEM768 foretrukket, TLS 1.2–1.3."""
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.minimum_version = ssl.TLSVersion.TLSv1_2
    c.load_cert_chain(*cert(cn, ec.generate_private_key(ec.SECP256R1()), 90, issuer_cn=issuer))
    return c


def ctx_classic13(cn, curve="secp384r1", days=365, issuer="Demo Intern CA"):
    """TLS 1.2–1.3, men bare klassisk ECDHE (ingen ML-KEM)."""
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.minimum_version = ssl.TLSVersion.TLSv1_2
    c.set_ecdh_curve(curve)
    c.load_cert_chain(*cert(cn, ec.generate_private_key(ec.SECP384R1()), days, issuer_cn=issuer))
    return c


def ctx_legacy(cn, bits=2048, days=3650, min_v=ssl.TLSVersion.TLSv1, org=None, issuer=None):
    """TLS 1.0–1.2, RSA, selvsignert med lang levetid – typisk eldre administrasjonsgrensesnitt."""
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.set_ciphers("ALL:@SECLEVEL=0")
    c.minimum_version = min_v
    c.maximum_version = ssl.TLSVersion.TLSv1_2
    c.load_cert_chain(*cert(cn, rsa.generate_private_key(65537, bits), days, org=org, issuer_cn=issuer))
    return c


# ------------------------------------------------------------------ TCP-tjenere
def _listen(ip, port, proto=socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET, proto)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, port))
    if proto == socket.SOCK_STREAM:
        s.listen(64)
    return s


def serve(ip, port, handler):
    s = _listen(ip, port)

    def one(c):
        try:
            c.settimeout(5)
            handler(c)
        except Exception:  # noqa: BLE001 – en demo-tjeneste skal aldri krasje labben
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass

    def loop():
        while True:
            c, _ = s.accept()
            threading.Thread(target=one, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()


def _readline(c, limit=4096):
    b = b""
    while not b.endswith(b"\n") and len(b) < limit:
        ch = c.recv(1)
        if not ch:
            break
        b += ch
    return b


def tls(ctx, server_hdr=None, preamble=None):
    def h(c):
        if preamble:
            preamble(c)
        s = ctx.wrap_socket(c, server_side=True)
        if s.recv(4096) and server_hdr is not None:
            s.sendall(f"HTTP/1.1 200 OK\r\nServer: {server_hdr}\r\nContent-Length: 0\r\n\r\n".encode())
        s.close()
    return h


def pre_smtp(c):
    c.sendall(b"220 mail01.demo.test ESMTP Postfix\r\n")
    while True:
        line = _readline(c).upper()
        if line.startswith((b"EHLO", b"HELO")):
            c.sendall(b"250-mail01.demo.test\r\n250-STARTTLS\r\n250 8BITMIME\r\n")
        elif line.startswith(b"STARTTLS"):
            c.sendall(b"220 2.0.0 Ready to start TLS\r\n")
            return
        else:
            raise ConnectionError("uventet SMTP-kommando")


def pre_imap(c):
    c.sendall(b"* OK [CAPABILITY IMAP4rev1 STARTTLS] Dovecot ready.\r\n")
    tag = _readline(c).split(b" ")[0]
    c.sendall(tag + b" OK Begin TLS negotiation now.\r\n")


def pre_postgres(c):
    hdr = c.recv(8)
    if struct.unpack(">II", hdr) != (8, 80877103):
        raise ConnectionError("ikke SSLRequest")
    c.sendall(b"S")


# ------------------------------------------------------------------ SSH
def _namelist(xs):
    b = ",".join(xs).encode()
    return struct.pack(">I", len(b)) + b


def kexinit(kex, hostkey=("ssh-ed25519", "rsa-sha2-512"), enc=("aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"),
            mac=("hmac-sha2-256-etm@openssh.com",)):
    payload = bytes([20]) + os.urandom(16)
    for lst in (kex, hostkey, enc, enc, mac, mac, ("none",), ("none",), (), ()):
        payload += _namelist(lst)
    payload += b"\x00" + b"\x00" * 4
    pad = 8 - ((4 + 1 + len(payload)) % 8)
    pad += 8 if pad < 4 else 0
    return struct.pack(">IB", 1 + len(payload) + pad, pad) + payload + os.urandom(pad)


def ssh_kexinit(banner, kex):
    """Sender banner + KEXINIT (det proben leser). Brukes for algoritmer paramiko ikke kan (ML-KEM)."""
    def h(c):
        c.sendall(banner)
        _readline(c)
        c.sendall(kexinit(kex))
        time.sleep(0.5)
    return h


class _SSHServer(paramiko.ServerInterface):
    pass


def ssh_paramiko(banner, kex, ciphers, macs, key):
    """Ekte SSH-nøkkelutveksling (paramiko), så vertsnøkkelen kan hentes. Ingen innlogging tillates."""
    def h(c):
        t = paramiko.Transport(c)
        t.local_version = banner
        o = t.get_security_options()
        o.kex = [k for k in kex if k in t._kex_info] or o.kex
        o.ciphers = [x for x in ciphers if x in paramiko.Transport._cipher_info]
        o.digests = [x for x in macs if x in paramiko.Transport._mac_info]
        t.add_server_key(key)
        t.start_server(server=_SSHServer())
        time.sleep(1.5)
        t.close()
    return h


# ------------------------------------------------------------------ IKEv2
SA, KE, NONCE, NOTIFY = 33, 34, 40, 41


def _transform(ttype, tid, keylen=None, last=False):
    attrs = struct.pack(">HH", 0x800E, keylen) if keylen else b""
    return struct.pack(">BBHBBH", 0 if last else 3, 0, 8 + len(attrs), ttype, 0, tid) + attrs


def _proposal(transforms):
    body = b"".join(_transform(*t, last=(i == len(transforms) - 1)) for i, t in enumerate(transforms))
    return struct.pack(">BBHBBBB", 0, 0, 8 + len(body), 1, 1, 0, len(transforms)) + body


def _notify(ntype, data=b""):
    return struct.pack(">BBH", 0, 0, ntype) + data


def _message(payloads, spi_i, spi_r=None):
    spi_r = spi_r if spi_r is not None else os.urandom(8)
    out = b""
    for i, (_, body) in enumerate(payloads):
        nxt = payloads[i + 1][0] if i + 1 < len(payloads) else 0
        out += struct.pack(">BBH", nxt, 0, 4 + len(body)) + body
    return spi_i + spi_r + struct.pack(">BBBBII", payloads[0][0], 0x20, 34, 0x20, 0, 28 + len(out)) + out


def ike_responder(ip, main_sa, main_group, weak=None, notifies=(), ppk=False):
    """main_sa: valgt forslag for moderne forespørsler. weak: (sa, gruppe) som godtas i svak-proben, ellers avvises.
    ppk: svar USE_PPK (RFC 8784) når initiator ber om det – som en ruter med «ppk manual» i keyringen."""
    s = _listen(ip, 500, socket.SOCK_DGRAM)

    def loop():
        while True:
            data, addr = s.recvfrom(65535)
            try:
                req = ike.parse_response(data)
            except Exception:  # noqa: BLE001
                continue
            spi = data[:8]
            is_weak = req["chosen"].get(ike.DH, (0,))[0] in ike.WEAK_GROUPS
            if is_weak:
                if not weak:
                    r = _message([(NOTIFY, _notify(ike.N_NO_PROPOSAL))], spi, b"\0" * 8)
                elif req.get("ke_group") != weak[1]:
                    r = _message([(NOTIFY, _notify(ike.N_INVALID_KE, struct.pack(">H", weak[1])))], spi, b"\0" * 8)
                else:
                    r = _message([(SA, _proposal(weak[0])), (KE, struct.pack(">HH", weak[1], 0) + ike.ke_data(weak[1])),
                                  (NONCE, os.urandom(32))], spi)
            elif req.get("ke_group") != main_group:
                r = _message([(NOTIFY, _notify(ike.N_INVALID_KE, struct.pack(">H", main_group)))], spi, b"\0" * 8)
            else:
                pl = [(SA, _proposal(main_sa)), (KE, struct.pack(">HH", main_group, 0) + ike.ke_data(main_group)),
                      (NONCE, os.urandom(32))] + [(NOTIFY, _notify(n)) for n in notifies]
                if ppk and ike.N_USE_PPK in req["notifies"]:
                    pl.append((NOTIFY, _notify(ike.N_USE_PPK)))
                r = _message(pl, spi)
            s.sendto(r, addr)
    threading.Thread(target=loop, daemon=True).start()


# ------------------------------------------------------------------ oppsett
def start():
    H = HOSTS
    rsa1024 = paramiko.RSAKey.generate(1024)
    rsa2048 = paramiko.RSAKey.generate(2048)

    # VPN-hub: IKEv2 med ML-KEM-768 som ADDKE1 (RFC 9370), hybrid TLS og SSH
    ike_responder(H["vpn-hub01"], [(ike.ENCR, ike.ENCR_AES_GCM16, 256), (ike.PRF, ike.PRF_SHA384), (ike.DH, 20),
                                   (ike.ADDKE1, 36)], 20, notifies=(ike.N_FRAG_SUPPORTED, ike.N_INTERMEDIATE))
    serve(H["vpn-hub01"], 443, tls(ctx_hybrid(fqdn("vpn-hub01")), "Cisco"))
    serve(H["vpn-hub01"], 22, ssh_kexinit(b"SSH-2.0-Cisco-1.25\r\n",
                                          ["mlkem768nistp256-sha256", "mlkem768x25519-sha256", "ecdh-sha2-nistp384",
                                           "ecdh-sha2-nistp256"]))  # som Ciscos eksempel: hybrid først, klassisk reserve
    # Avdelingsruter: klassisk IKEv2 med PPK (RFC 8784, #4), godtar også RFC 5114-gruppe 24 (#5); SSH med SHA-1 og CBC
    ike_responder(H["rtr-branch02"], [(ike.ENCR, ike.ENCR_AES_CBC, 256), (ike.PRF, ike.PRF_SHA256),
                                      (ike.INTEG, ike.INTEG_SHA256_128), (ike.DH, 14)], 14,
                  weak=([(ike.ENCR, ike.ENCR_AES_CBC, 128), (ike.PRF, ike.PRF_SHA256),
                         (ike.INTEG, ike.INTEG_SHA256_128), (ike.DH, 24)], 24), ppk=True)
    serve(H["rtr-branch02"], 22, ssh_paramiko("SSH-2.0-Cisco-1.25",
                                              ["diffie-hellman-group14-sha1", "diffie-hellman-group14-sha256"],
                                              ["aes128-cbc", "aes256-ctr", "3des-cbc"], ["hmac-sha1", "hmac-sha2-256"],
                                              rsa2048))
    # Brannmur: admin-GUI på 443 med TLS 1.0, RSA-2048 selvsignert i 10 år; IKEv2 klassisk ECP-256
    serve(H["fw-edge01"], 443, tls(ctx_legacy(fqdn("fw-edge01"), org="Fortinet"), "FortiGate"))
    ike_responder(H["fw-edge01"], [(ike.ENCR, ike.ENCR_AES_GCM16, 256), (ike.PRF, ike.PRF_SHA256), (ike.DH, 19)], 19)
    # Kjernesvitsj: klassisk SSH med RSA-1024-vertsnøkkel, web-admin TLS 1.2 på 9443
    serve(H["sw-core01"], 22, ssh_paramiko("SSH-2.0-Cisco-1.25", ["ecdh-sha2-nistp256", "diffie-hellman-group14-sha256"],
                                           ["aes256-ctr", "aes128-ctr"], ["hmac-sha2-256"], rsa1024))
    serve(H["sw-core01"], 9443, tls(ctx_legacy(fqdn("sw-core01"), min_v=ssl.TLSVersion.TLSv1_2), "cisco-IOS"))
    # Webportal: ekte hybrid TLS (OpenSSL 3.5)
    serve(H["portal"], 443, tls(ctx_hybrid(fqdn("portal"), "Demo Public CA R3"), "nginx"))
    # Gammel webserver: RSA-1024, TLS 1.0
    serve(H["legacy-web"], 443, tls(ctx_legacy(fqdn("legacy-web"), bits=1024, days=800), "Microsoft-IIS/8.5"))
    # Hoppserver: OpenSSH 10
    serve(H["jump01"], 22, ssh_kexinit(b"SSH-2.0-OpenSSH_10.0\r\n",
                                       ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256"]))
    # E-post: SMTP og IMAP med STARTTLS, hybrid
    mail = ctx_hybrid(fqdn("mail01"), "Demo Public CA R3")
    serve(H["mail01"], 25, tls(mail, preamble=pre_smtp))
    serve(H["mail01"], 587, tls(mail, preamble=pre_smtp))
    serve(H["mail01"], 143, tls(mail, preamble=pre_imap))
    serve(H["mail01"], 993, tls(mail))
    # Database: PostgreSQL med STARTTLS (SSLRequest), bare TLS 1.2
    serve(H["db01"], 5432, tls(ctx_legacy(fqdn("db01"), days=365, min_v=ssl.TLSVersion.TLSv1_2,
                                          issuer="Demo Intern CA"), preamble=pre_postgres))
    # IoT-gateway: MQTTS med 5 års sertifikat fra leverandør-CA
    serve(H["iot-gw01"], 8883, tls(ctx_classic13(fqdn("iot-gw01"), "prime256v1", 1825, "Moxa Device CA")))
    # Katalog: LDAPS med klassisk TLS 1.3
    serve(H["ldap01"], 636, tls(ctx_classic13(fqdn("ldap01"))))


# ------------------------------------------------------------------ demo-skann
def seed(base="http://127.0.0.1:8080", wait=120):
    """Legger inn én demo-skann når appen svarer, hvis den ikke finnes fra før."""
    hdr = {"Content-Type": "application/json"}
    user, pw = os.environ.get("PQ_USER", ""), os.environ.get("PQ_PASS", "")
    if user and pw:
        hdr["Authorization"] = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()

    def call(path, body=None):
        req = urllib.request.Request(base + path, data=json.dumps(body).encode() if body else None, headers=hdr)
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.load(r)

    for _ in range(wait):
        try:
            call("/healthz")
            break
        except Exception:  # noqa: BLE001
            time.sleep(1)
    else:
        print("demo: appen svarte ikke, hopper over demo-skann", flush=True)
        return
    if any(s["name"] == SCAN_NAME for s in call("/api/scans")):
        return
    r = call("/api/scans", {"name": SCAN_NAME, "targets": "\n".join(fqdn(h) for h in HOSTS),
                            "profiles": PROFILES, "extra_ports": "", "discover": False})
    print(f"demo: skann startet /scan/{r['id']}", flush=True)
    # Observert trafikk (#11): importer eksempel-Zeek-logger når skannet er ferdig
    for _ in range(wait * 2):
        time.sleep(1)
        if call(f"/api/scans/{r['id']}").get("status") in ("done", "failed"):
            break
    for name in ("ssl.log", "ssh.log"):
        try:
            data = (Path(__file__).parent / "zeek" / name).read_bytes()
            req = urllib.request.Request(f"{base}/api/scans/{r['id']}/traffic", data=data, method="POST",
                                         headers={**hdr, "Content-Type": "application/octet-stream"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                print(f"demo: importerte {name}: {json.load(resp)['added']} poster", flush=True)
        except Exception as e:  # noqa: BLE001
            print(f"demo: import av {name} feilet: {e}", flush=True)


def hosts_lines():
    return "\n".join(f"{ip} {fqdn(h)}" for h, ip in HOSTS.items())


if __name__ == "__main__":
    if "--hosts" in sys.argv:  # for /etc/hosts eller compose extra_hosts
        print(hosts_lines())
        sys.exit(0)
    start()
    print(f"demo: {len(HOSTS)} simulerte enheter på 127.0.10.11–{HOSTS['ldap01']}", flush=True)
    if "--no-seed" not in sys.argv:
        threading.Thread(target=seed, daemon=True).start()
    while True:
        time.sleep(3600)
