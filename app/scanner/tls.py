"""TLS-probe.

Vi bygger ClientHello selv i stedet for å bruke OpenSSL-klienten. Da trenger
ikke verten OpenSSL 3.5, og vi kan tilby nøyaktig de gruppene vi vil teste:

  * Hybrid-probe: tilbyr X25519MLKEM768 (+ andre PQ-grupper) med ekte key_share
    og leser hvilken gruppe serveren velger i ServerHello / HelloRetryRequest.
  * Versjonsprober: SSLv3, TLS 1.0, 1.1, 1.2 og 1.3 hver for seg.
  * Sertifikatkjeden hentes med Pythons ssl-modul (vanlig klassisk håndtrykk).

Vi fullfører aldri hybrid-håndtrykket: ServerHello forteller alt vi trenger.
"""
from __future__ import annotations

import os
import secrets
import socket
import ssl
import struct
import time
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa, dsa, x25519
from cryptography.hazmat.primitives import serialization

from .util import STARTTLS, NoTLS, connect, is_ip, recv_exact, u16, u24

GROUP_NAMES = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1",
    0x001D: "x25519", 0x001E: "x448",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096",
    0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
}
HYBRID_GROUPS = {0x11EB, 0x11EC, 0x11ED}
PURE_PQ_GROUPS = {0x0200, 0x0201, 0x0202}
DRAFT_GROUPS = {0x6399}

VERSIONS = {0x0300: "SSLv3", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
# Navn fra Python ssl (ss.version()) -> våre versjonsetiketter
VERSIONS_STD = {"SSLv3": "SSLv3", "TLSv1": "TLS 1.0", "TLSv1.1": "TLS 1.1", "TLSv1.2": "TLS 1.2", "TLSv1.3": "TLS 1.3"}

CIPHERS_13 = [0x1301, 0x1302, 0x1303]
CIPHERS_LEGACY = [
    0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0x009E, 0x009F,
    0xC023, 0xC027, 0xC024, 0xC028, 0xC009, 0xC013, 0xC00A, 0xC014,
    0x009C, 0x009D, 0x003C, 0x003D, 0x002F, 0x0035, 0x0033, 0x0039,
    0x000A, 0xC012, 0x0016, 0x0005, 0x0004,
]
CIPHER_NAMES = {
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384", 0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256", 0xC02F: "ECDHE-RSA-AES128-GCM-SHA256",
    0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384", 0xC030: "ECDHE-RSA-AES256-GCM-SHA384",
    0xCCA9: "ECDHE-ECDSA-CHACHA20-POLY1305", 0xCCA8: "ECDHE-RSA-CHACHA20-POLY1305",
    0x009E: "DHE-RSA-AES128-GCM-SHA256", 0x009F: "DHE-RSA-AES256-GCM-SHA384",
    0xC023: "ECDHE-ECDSA-AES128-SHA256", 0xC027: "ECDHE-RSA-AES128-SHA256",
    0xC024: "ECDHE-ECDSA-AES256-SHA384", 0xC028: "ECDHE-RSA-AES256-SHA384",
    0xC009: "ECDHE-ECDSA-AES128-SHA", 0xC013: "ECDHE-RSA-AES128-SHA",
    0xC00A: "ECDHE-ECDSA-AES256-SHA", 0xC014: "ECDHE-RSA-AES256-SHA",
    0x009C: "AES128-GCM-SHA256 (RSA kx)", 0x009D: "AES256-GCM-SHA384 (RSA kx)",
    0x003C: "AES128-SHA256 (RSA kx)", 0x003D: "AES256-SHA256 (RSA kx)",
    0x002F: "AES128-SHA (RSA kx)", 0x0035: "AES256-SHA (RSA kx)",
    0x0033: "DHE-RSA-AES128-SHA", 0x0039: "DHE-RSA-AES256-SHA",
    0x000A: "DES-CBC3-SHA (3DES)", 0xC012: "ECDHE-RSA-DES-CBC3-SHA (3DES)", 0x0016: "EDH-RSA-DES-CBC3-SHA (3DES)",
    0x0005: "RC4-SHA", 0x0004: "RC4-MD5",
}
WEAK_CIPHERS = {0x000A, 0xC012, 0x0016, 0x0005, 0x0004}
RSA_KX_CIPHERS = {0x009C, 0x009D, 0x003C, 0x003D, 0x002F, 0x0035, 0x000A, 0x0005, 0x0004}

SIGALGS = [0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806,
           0x0401, 0x0501, 0x0601, 0x0904, 0x0905, 0x0906, 0x0201, 0x0203]

HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")


# ------------------------------------------------------------ byggeklosser
def _ext(t: int, data: bytes) -> bytes:
    return struct.pack(">HH", t, len(data)) + data


def _v8(b: bytes) -> bytes:
    return bytes([len(b)]) + b


def _v16(b: bytes) -> bytes:
    return struct.pack(">H", len(b)) + b


def _u16list(vals) -> bytes:
    return b"".join(struct.pack(">H", v) for v in vals)


def mlkem768_encaps_key() -> bytes:
    """Gyldig formatert ML-KEM-768 encapsulation key (FIPS 203 §7.2 modulus-sjekk
    passerer: alle koeffisienter < q). Vi trenger aldri dekapsulere."""
    q = 3329
    out = bytearray()
    for _ in range(384):  # 3 polynomer * 256 koeff. = 768 koeff. = 384 par à 3 byte
        a, b = secrets.randbelow(q), secrets.randbelow(q)
        out += bytes([a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4])
    return bytes(out) + os.urandom(32)  # + rho


def x25519_pub() -> bytes:
    return x25519.X25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def p256_pub() -> bytes:
    return ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def build_client_hello(sni: str | None, *, version: int = 0x0304, groups=None, key_shares=None,
                       ciphers=None) -> bytes:
    tls13 = version == 0x0304
    legacy = 0x0303 if tls13 else version
    if ciphers is None:
        ciphers = (CIPHERS_13 if tls13 else []) + CIPHERS_LEGACY
    if groups is None:
        groups = [0x001D, 0x0017, 0x0018, 0x0019]
    exts = b""
    if sni and not is_ip(sni):
        name = sni.encode("idna")
        exts += _ext(0x0000, _v16(b"\x00" + _v16(name)))
    exts += _ext(0x000B, b"\x01\x00")
    exts += _ext(0x000A, _v16(_u16list(groups)))
    if version >= 0x0303:
        exts += _ext(0x000D, _v16(_u16list(SIGALGS)))
    exts += _ext(0x0017, b"")
    exts += _ext(0xFF01, b"\x00")
    if tls13:
        exts += _ext(0x002B, _v8(b"\x03\x04\x03\x03"))
        exts += _ext(0x002D, b"\x01\x01")
        ks = b"".join(struct.pack(">H", g) + _v16(k) for g, k in (key_shares or []))
        exts += _ext(0x0033, _v16(ks))
    ciphers_b = _u16list(ciphers + [0x00FF])

    def body(e):
        return (struct.pack(">H", legacy) + os.urandom(32) + _v8(os.urandom(32)) +
                _v16(ciphers_b) + b"\x01\x00" + _v16(e))
    # Unngå 256-511 byte (kjent F5/eldre-boks-bug) med padding-utvidelse
    blen = len(body(exts)) + 4
    if 256 <= blen < 512:
        pad = 512 - blen - 4
        exts += _ext(0x0015, b"\x00" * max(pad, 1))
    b = body(exts)
    hs = b"\x01" + len(b).to_bytes(3, "big") + b
    rec_ver = min(legacy, 0x0301) if legacy >= 0x0301 else legacy
    return b"\x16" + struct.pack(">HH", rec_ver, len(hs)) + hs


# ------------------------------------------------------------ lesing
class TLSAlert(Exception):
    def __init__(self, level, desc):
        super().__init__(f"alert {level}/{desc}")
        self.level, self.desc = level, desc


def _read_record(sock):
    hdr = recv_exact(sock, 5)
    ctype, ver, ln = hdr[0], u16(hdr, 1), u16(hdr, 3)
    if ln > 18432:
        raise ConnectionError("ugyldig TLS-record")
    return ctype, ver, recv_exact(sock, ln)


def read_handshake(sock, want_until=(2,), max_msgs=8):
    """Les handshake-meldinger til en av typene i want_until (eller ServerHelloDone)."""
    buf = b""
    msgs = []
    deadline = time.time() + sock.gettimeout() if sock.gettimeout() else None
    while True:
        if deadline and time.time() > deadline:
            raise TimeoutError()
        ctype, _, data = _read_record(sock)
        if ctype == 0x15:
            raise TLSAlert(data[0] if data else 0, data[1] if len(data) > 1 else 0)
        if ctype != 0x16:
            if msgs:
                return msgs
            continue
        buf += data
        while len(buf) >= 4:
            mtype, mlen = buf[0], u24(buf, 1)
            if len(buf) < 4 + mlen:
                break
            msgs.append((mtype, buf[4:4 + mlen]))
            buf = buf[4 + mlen:]
            if mtype in want_until or mtype == 14 or len(msgs) >= max_msgs:
                return msgs
            # TLS 1.3: alt etter ServerHello er kryptert, stopp
            if mtype == 2 and _sh_version(msgs[-1][1]) == 0x0304:
                return msgs


def _sh_version(body: bytes) -> int:
    try:
        return parse_server_hello(body)["version"]
    except Exception:
        return 0


def parse_server_hello(body: bytes) -> dict:
    o = 0
    legacy = u16(body, o); o += 2
    rnd = body[o:o + 32]; o += 32
    sidlen = body[o]; o += 1 + sidlen
    cipher = u16(body, o); o += 2
    o += 1  # compression
    res = {"version": legacy, "cipher": cipher, "hrr": rnd == HRR_RANDOM, "group": None}
    if o + 2 <= len(body):
        elen = u16(body, o); o += 2
        end = min(o + elen, len(body))  # stol ikke på lengdefeltet fra serveren
        while o + 4 <= end:
            et, el = u16(body, o), u16(body, o + 2)
            if o + 4 + el > end:
                break  # avkuttet utvidelse – ignorer resten
            ed = body[o + 4:o + 4 + el]
            if et == 0x002B and el >= 2:
                res["version"] = u16(ed, 0)
            elif et == 0x0033 and el >= 2:
                res["group"] = u16(ed, 0)
                res["key_share_len"] = u16(ed, 2) if el >= 4 else 0
            o += 4 + el
    return res


def _parse_tls12_cert_msg(body: bytes) -> list[bytes]:
    total = u24(body, 0)
    o, certs = 3, []
    while o < 3 + total:
        ln = u24(body, o); o += 3
        certs.append(body[o:o + ln]); o += ln
    return certs


def _parse_ske_group(body: bytes, cipher: int) -> int | None:
    # ECDHE: curve_type(1)=3, named_curve(2)
    if body and body[0] == 3:
        return u16(body, 1)
    return None


def _parse_ske_dh_bits(body: bytes) -> int | None:
    # DHE: dh_p<1..2^16-1> først i ServerKeyExchange
    if len(body) < 3:
        return None
    p = body[2:2 + u16(body, 0)]
    return int.from_bytes(p, "big").bit_length() if p else None


def tls12_kex_label(info: dict) -> str:
    """Navn på nøkkelutvekslingen i et TLS <= 1.2-håndtrykk."""
    g = info.get("group")
    if g:
        return GROUP_NAMES.get(g, hex(g))
    if info.get("cipher") in RSA_KX_CIPHERS:
        return "RSA-nøkkeltransport (ingen FS)"
    return "DHE"


# ------------------------------------------------------------ prober
def _open(host, port, timeout, starttls, name=None):
    s = connect(host, port, timeout)
    if starttls:
        try:
            STARTTLS[starttls](s, name or host)
        except Exception:
            s.close()
            raise
    return s


def probe_hybrid(host, port, sni, timeout=6.0, starttls=None) -> dict:
    """Tilby PQ-grupper først. Returnerer valgt gruppe og klassifisering."""
    groups = [0x11EC, 0x11ED, 0x11EB, 0x0202, 0x0201, 0x001D, 0x0017, 0x0018, 0x0019]
    shares = [(0x11EC, mlkem768_encaps_key() + x25519_pub())]
    s = _open(host, port, timeout, starttls, sni)
    try:
        s.sendall(build_client_hello(sni, groups=groups, key_shares=shares))
        msgs = read_handshake(s)
    finally:
        s.close()
    sh = next((parse_server_hello(b) for t, b in msgs if t == 2), None)
    if not sh:
        raise ConnectionError("ingen ServerHello")
    return sh


def probe_classical13(host, port, sni, timeout=6.0, starttls=None) -> dict:
    """TLS 1.3 med bare klassiske grupper (x25519/P-256 key_share)."""
    s = _open(host, port, timeout, starttls, sni)
    try:
        s.sendall(build_client_hello(sni, groups=[0x001D, 0x0017, 0x0018],
                                     key_shares=[(0x001D, x25519_pub()), (0x0017, p256_pub())]))
        msgs = read_handshake(s)
    finally:
        s.close()
    sh = next((parse_server_hello(b) for t, b in msgs if t == 2), None)
    return sh or {}


def probe_version(host, port, sni, version, timeout=6.0, starttls=None) -> dict | None:
    """Prøv én eldre protokollversjon. Returnerer ServerHello-info eller None."""
    s = _open(host, port, timeout, starttls, sni)
    try:
        s.sendall(build_client_hello(sni, version=version))
        msgs = read_handshake(s, want_until=(12,))
    except (TLSAlert, ConnectionError, socket.timeout, TimeoutError, OSError):
        return None
    finally:
        s.close()
    sh = next((parse_server_hello(b) for t, b in msgs if t == 2), None)
    if not sh or sh["version"] != version:
        return None
    for t, b in msgs:
        if t == 11 and version <= 0x0303:
            sh["certs"] = _parse_tls12_cert_msg(b)
        if t == 12:
            if CIPHER_NAMES.get(sh["cipher"], "").startswith("DHE-"):
                sh["dh_bits"] = _parse_ske_dh_bits(b)
            else:
                sh["group"] = _parse_ske_group(b, sh["cipher"])
    return sh


# ------------------------------------------------------------ sertifikat
def _key_info(pub) -> dict:
    if isinstance(pub, rsa.RSAPublicKey):
        return {"type": "RSA", "bits": pub.key_size, "label": f"RSA-{pub.key_size}"}
    if isinstance(pub, ec.EllipticCurvePublicKey):
        n = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}.get(pub.curve.name, pub.curve.name)
        return {"type": "ECDSA", "bits": pub.key_size, "label": f"ECDSA {n}"}
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return {"type": "Ed25519", "bits": 256, "label": "Ed25519"}
    if isinstance(pub, ed448.Ed448PublicKey):
        return {"type": "Ed448", "bits": 456, "label": "Ed448"}
    if isinstance(pub, dsa.DSAPublicKey):
        return {"type": "DSA", "bits": pub.key_size, "label": f"DSA-{pub.key_size}"}
    n = type(pub).__name__  # cryptography >= 47 kjenner ML-DSA (MLDSA44/65/87PublicKey)
    if n.startswith("MLDSA") and n[5:7].isdigit():
        return {"type": "ML-DSA", "bits": 0, "label": f"ML-DSA-{n[5:7]}"}
    return {"type": "ukjent", "bits": 0, "label": n}


def describe_cert(der: bytes) -> dict:
    c = x509.load_der_x509_certificate(der)
    try:
        key = _key_info(c.public_key())
    except Exception:  # f.eks. ML-DSA som cryptography ikke kjenner
        oid = c.public_key_algorithm_oid.dotted_string if hasattr(c, "public_key_algorithm_oid") else "?"
        key = {"type": "PQ/ukjent", "bits": 0, "label": f"OID {oid}"}
        mldsa = {"2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
                 "2.16.840.1.101.3.4.3.19": "ML-DSA-87"}
        if oid in mldsa:
            key = {"type": "ML-DSA", "bits": 0, "label": mldsa[oid]}
        elif oid.startswith("2.16.840.1.101.3.4.3.1"):
            key = {"type": "ML-DSA", "bits": 0, "label": "ML-DSA"}

    def cn(name):
        a = name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        return a[0].value if a else name.rfc4514_string()[:80]
    nb = c.not_valid_before_utc
    na = c.not_valid_after_utc
    now = datetime.now(timezone.utc)
    try:
        sans = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    except Exception:
        sans = []
    try:
        sig = c.signature_hash_algorithm.name if c.signature_hash_algorithm else c.signature_algorithm_oid._name
    except Exception:
        sig = c.signature_algorithm_oid.dotted_string
    try:
        bc = c.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except Exception:
        bc = False
    return {
        "subject": cn(c.subject), "issuer": cn(c.issuer),
        "self_signed": c.subject == c.issuer, "is_ca": bc,
        "key": key, "sig_hash": sig, "sig_alg": c.signature_algorithm_oid._name,
        "not_before": nb.isoformat(), "not_after": na.isoformat(),
        "lifetime_days": (na - nb).days, "days_left": (na - now).days,
        "expired": na < now, "sans": sans[:20],
    }


def fetch_chain(host, port, sni, timeout=6.0, starttls=None, http=True) -> dict:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    except (ssl.SSLError, ValueError):
        pass
    s = _open(host, port, timeout, starttls, sni)
    out = {}
    try:
        ss = ctx.wrap_socket(s, server_hostname=(sni if sni and not is_ip(sni) else None))
        out["negotiated_version"] = ss.version()
        out["negotiated_cipher"] = ss.cipher()[0] if ss.cipher() else None
        chain = []
        try:
            raw = ss.get_unverified_chain() or []
            for c in raw:
                chain.append(c if isinstance(c, (bytes, bytearray)) else c.public_bytes(ssl._ssl.ENCODING_DER))
        except Exception:
            leaf = ss.getpeercert(binary_form=True)
            chain = [leaf] if leaf else []
        out["chain"] = [describe_cert(c) for c in chain[:6]]
        if http and not starttls:
            try:
                req = f"HEAD / HTTP/1.1\r\nHost: {sni or host}\r\nUser-Agent: PQ-sjekk\r\nConnection: close\r\n\r\n"
                ss.sendall(req.encode())
                resp = ss.recv(4096).decode("latin-1", "replace")
                for line in resp.split("\r\n"):
                    low = line.lower()
                    if low.startswith("server:"):
                        out["server_header"] = line.split(":", 1)[1].strip()[:80]
                    elif low.startswith("x-aspnet-version:"):
                        out["x_aspnet_version"] = line.split(":", 1)[1].strip()[:40]
                    elif low.startswith("x-powered-by:"):
                        out["x_powered_by"] = line.split(":", 1)[1].strip()[:80]
            except Exception:
                pass
        ss.close()
    finally:
        s.close()
    return out


# ------------------------------------------------------------ samlet
# Grupper som kartlegges én om gangen (issue #8). Rekkefølge: PQ/hybrid, EC, FFDHE.
ENUM_GROUPS_13 = [0x11EC, 0x11EB, 0x11ED, 0x0200, 0x0201, 0x0202, 0x6399,
                  0x001D, 0x001E, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101, 0x0102]
# TLS 1.2: bare ECDHE-kurver (RFC 8422). FFDHE i 1.2 (RFC 7919) faller ofte stille tilbake til andre grupper.
ENUM_GROUPS_12 = [0x001D, 0x001E, 0x0017, 0x0018, 0x0019]
CIPHERS_ECDHE12 = [0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC009, 0xC013, 0xC00A, 0xC014,
                   0xC023, 0xC027, 0xC024, 0xC028]


def probe_group13(host, port, sni, group, timeout=6.0, starttls=None) -> bool:
    """TLS 1.3 med bare én gruppe i supported_groups og TOM key_share.
    Godtar serveren gruppen, svarer den HelloRetryRequest (eller ServerHello) som velger den.
    Uten key_share trengs ingen gyldig nøkkel, så alle grupper kan testes likt."""
    s = _open(host, port, timeout, starttls, sni)
    try:
        s.sendall(build_client_hello(sni, groups=[group], key_shares=[], ciphers=CIPHERS_13))
        msgs = read_handshake(s)
    except (TLSAlert, ConnectionError, socket.timeout, TimeoutError, OSError):
        return False
    finally:
        s.close()
    sh = next((parse_server_hello(b) for t, b in msgs if t == 2), None)
    return bool(sh and sh["version"] == 0x0304 and sh.get("group") == group)


def probe_group12(host, port, sni, group, timeout=6.0, starttls=None, cert_curve=None) -> bool:
    """TLS 1.2 med én kurve og bare ECDHE-chiffer; kurven leses fra ServerKeyExchange.
    I TLS 1.2 gjelder supported_groups også sertifikatets kurve (RFC 8422 5.1.1). Har serveren et
    ECDSA-sertifikat og avviser den rene listen, prøves [gruppe, sertifikatkurve] – og gruppen regnes
    bare som godtatt når ServerKeyExchange faktisk velger den."""
    if _probe_group12(host, port, sni, [group], timeout, starttls) == group:
        return True
    if cert_curve and cert_curve != group:
        return _probe_group12(host, port, sni, [group, cert_curve], timeout, starttls) == group
    return False


def _probe_group12(host, port, sni, groups, timeout, starttls) -> int | None:
    s = _open(host, port, timeout, starttls, sni)
    try:
        s.sendall(build_client_hello(sni, version=0x0303, groups=groups, ciphers=CIPHERS_ECDHE12))
        msgs = read_handshake(s, want_until=(12,))
    except (TLSAlert, ConnectionError, socket.timeout, TimeoutError, OSError):
        return None
    finally:
        s.close()
    sh = next((parse_server_hello(b) for t, b in msgs if t == 2), None)
    if not sh or sh["version"] != 0x0303:
        return None
    ske = next((b for t, b in msgs if t == 12), None)
    return _parse_ske_group(ske, sh["cipher"]) if ske else None


CERT_CURVES = {"ECDSA P-256": 0x0017, "ECDSA P-384": 0x0018, "ECDSA P-521": 0x0019}


def enumerate_groups(host, port, sni, *, tls13=True, tls12=True, timeout=6.0, starttls=None,
                     cert_curve=None) -> dict:
    """Kartlegg hvilke grupper serveren godtar. Én forbindelse per gruppe og versjon."""
    out = {}
    if tls13:
        out["TLS 1.3"] = [GROUP_NAMES[g] for g in ENUM_GROUPS_13
                          if _safe(probe_group13, host, port, sni, g, timeout, starttls)]
    if tls12:
        out["TLS 1.2"] = [GROUP_NAMES[g] for g in ENUM_GROUPS_12
                          if _safe(probe_group12, host, port, sni, g, timeout, starttls, cert_curve)]
    return out


def _safe(fn, *a) -> bool:
    try:
        return fn(*a)
    except Exception:  # noqa: BLE001 – en feilet probe betyr bare «ikke bekreftet»
        return False


def scan_tls(host, port, sni=None, timeout=6.0, starttls=None, enum_groups=False) -> dict:
    sni = sni or host
    r = {"protocol": "tls", "versions": {}, "errors": []}
    # 1) hybrid-probe
    try:
        sh = probe_hybrid(host, port, sni, timeout, starttls)
        g = sh.get("group")
        r["hybrid_probe"] = {"version": VERSIONS.get(sh["version"], hex(sh["version"])),
                             "group": GROUP_NAMES.get(g, hex(g) if g else None), "hrr": sh["hrr"],
                             "cipher": CIPHER_NAMES.get(sh["cipher"], hex(sh["cipher"]))}
        if sh["version"] == 0x0304:
            r["versions"]["TLS 1.3"] = True
            if g in HYBRID_GROUPS:
                r["kex_state"] = "hybrid"
            elif g in PURE_PQ_GROUPS:
                r["kex_state"] = "pq"
            elif g in DRAFT_GROUPS:
                r["kex_state"] = "draft"
            else:
                r["kex_state"] = "classical"
            r["kex_group"] = r["hybrid_probe"]["group"]
        # Svarte serveren med TLS <= 1.2 finnes ingen key_share i ServerHello.
        # Gruppen leses da fra ServerKeyExchange i versjonsprobene (steg 3).
    except TLSAlert as e:
        r["errors"].append(f"hybrid-probe: alert {e.desc}")
    except NoTLS as e:
        # Tjenesten svarte, men uten TLS: klartekst. Resten av probene ville gi samme svar.
        r["errors"].append(f"hybrid-probe: {e}")
        r["no_tls"] = str(e)[:120]
        r["kex_state"] = "unverifiable"
        return r
    except Exception as e:  # noqa: BLE001
        r["errors"].append(f"hybrid-probe: {e.__class__.__name__}: {e}")

    # 2) TLS 1.3 klassisk (hvis hybrid-proben feilet, f.eks. intolerant mellomboks)
    if "TLS 1.3" not in r["versions"]:
        try:
            sh = probe_classical13(host, port, sni, timeout, starttls)
            r["versions"]["TLS 1.3"] = sh.get("version") == 0x0304
            if sh.get("version") == 0x0304 and "kex_state" not in r:
                r["kex_state"] = "classical"
                r["kex_group"] = GROUP_NAMES.get(sh.get("group"), None)
                r["errors"].append("serveren tålte ikke stor PQ-ClientHello, men svarer på klassisk TLS 1.3")
        except Exception:
            r["versions"]["TLS 1.3"] = False

    # 3) eldre versjoner
    tls12_info = None
    for v in (0x0303, 0x0302, 0x0301, 0x0300):
        try:
            res = probe_version(host, port, sni, v, timeout, starttls)
        except Exception:
            res = None
        r["versions"][VERSIONS[v]] = bool(res)
        if res and tls12_info is None:
            tls12_info = res  # høyeste eldre versjon som svarte
        if res and res.get("cipher") in WEAK_CIPHERS:
            r.setdefault("weak_ciphers", []).append(f"{VERSIONS[v]}: {CIPHER_NAMES.get(res['cipher'])}")
        if res and res.get("cipher") in RSA_KX_CIPHERS:
            r.setdefault("rsa_kx", []).append(f"{VERSIONS[v]}: {CIPHER_NAMES.get(res['cipher'])}")

    if "kex_state" not in r and tls12_info:
        r["kex_state"] = "classical"
        r["kex_group"] = tls12_kex_label(tls12_info)
        r["tls12_cipher"] = CIPHER_NAMES.get(tls12_info["cipher"], hex(tls12_info["cipher"]))
    if tls12_info and tls12_info.get("dh_bits"):
        r["dh_bits"] = tls12_info["dh_bits"]
    if "kex_state" not in r and "hybrid_probe" in r:
        # Serveren svarte (TLS <= 1.2), men versjonsprobene ga ingen gruppe
        r["kex_state"] = "classical"
        r["kex_group"] = None

    # 4) sertifikatkjede
    try:
        r.update(fetch_chain(host, port, sni, timeout, starttls))
    except Exception as e:  # noqa: BLE001
        r["errors"].append(f"sertifikat: {e.__class__.__name__}: {e}")
        if tls12_info and tls12_info.get("certs"):
            r["chain"] = [describe_cert(c) for c in tls12_info["certs"][:6]]

    # 4b) Egenbygd ClientHello kan bli avvist av strenge stakker (f.eks. Schannel/IIS gir alert 50,
    # decode_error, på ukjente extensions), mens standardbibliotekets klassiske håndtrykk i fetch_chain
    # lyktes. Da SVARTE serveren – den er klassisk, ikke «uverifiserbar». Speil forhandlet versjon.
    nv = r.get("negotiated_version")
    if nv and nv in VERSIONS_STD:
        r["versions"][VERSIONS_STD[nv]] = True
    if "kex_state" not in r and nv:
        r["kex_state"] = "classical"
        r["kex_group"] = None
        if r.get("negotiated_cipher"):
            r["tls12_cipher"] = r["negotiated_cipher"]
        r["hello_rejected"] = True
        r["errors"].append(
            f"egenbygd ClientHello avvist; klassisk håndtrykk via standardbiblioteket lyktes "
            f"({nv} {r.get('negotiated_cipher') or ''}). Hybrid PQ kunne ikke testes mot denne serveren.")

    # 5) kartlegg alle grupper (valgfritt, issue #8)
    if enum_groups and (r["versions"].get("TLS 1.3") or r["versions"].get("TLS 1.2")):
        leaf_key = r["chain"][0]["key"]["label"] if r.get("chain") else None
        r["accepted_groups"] = enumerate_groups(host, port, sni, tls13=bool(r["versions"].get("TLS 1.3")),
                                                tls12=bool(r["versions"].get("TLS 1.2")),
                                                timeout=timeout, starttls=starttls,
                                                cert_curve=CERT_CURVES.get(leaf_key))
        acc13 = r["accepted_groups"].get("TLS 1.3", [])
        if r.get("kex_state") == "classical" and any(GROUP_NAMES[g] in acc13 for g in HYBRID_GROUPS):
            # Serveren kan hybrid, men valgte klassisk da begge ble tilbudt (serverpreferanse)
            r["hybrid_not_preferred"] = True

    if "kex_state" not in r:
        r["kex_state"] = "unverifiable"
    return r
