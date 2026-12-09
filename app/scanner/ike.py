"""IKEv2-probe (UDP/500).

Sender IKE_SA_INIT med tre forslag:
  1. AES-GCM-256 + ADDKE1 = ML-KEM-768/1024   (RFC 9370 + draft-ietf-ipsecme-ikev2-mlkem)
  2. AES-CBC-256/HMAC-SHA2 + ADDKE1 = ML-KEM    (samme, for bokser uten GCM)
  3. Klassisk fallback uten ADDKE
Responderen velger ett forslag. Valgt ADDKE-transform => hybrid.
Håndterer COOKIE og INVALID_KE_PAYLOAD. En egen probe sjekker om svake
DH-grupper (2/5) godtas. Ingen autentisering skjer; responderen kaster
halvåpne SA-er etter sin vanlige timeout.
"""
from __future__ import annotations

import os
import socket
import struct

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519

# Transform-typer
ENCR, PRF, INTEG, DH = 1, 2, 3, 4
ADDKE1 = 6
# ID-er
ENCR_AES_CBC, ENCR_AES_GCM16, ENCR_3DES = 12, 20, 3
PRF_SHA1, PRF_SHA256, PRF_SHA384, PRF_SHA512 = 2, 5, 6, 7
INTEG_SHA1_96, INTEG_SHA256_128, INTEG_SHA384_192, INTEG_SHA512_256 = 2, 12, 13, 14
ML_KEM = {35: "ML-KEM-512", 36: "ML-KEM-768", 37: "ML-KEM-1024"}

DH_NAMES = {1: "MODP-768 (gr.1)", 2: "MODP-1024 (gr.2)", 5: "MODP-1536 (gr.5)", 14: "MODP-2048 (gr.14)",
            15: "MODP-3072 (gr.15)", 16: "MODP-4096 (gr.16)", 19: "ECP-256 (gr.19)", 20: "ECP-384 (gr.20)",
            21: "ECP-521 (gr.21)", 22: "MODP-1024/160 (gr.22)", 23: "MODP-2048/224 (gr.23)",
            24: "MODP-2048/256 (gr.24)", 31: "Curve25519 (gr.31)", 32: "Curve448 (gr.32)"}
ENCR_NAMES = {3: "3DES", 12: "AES-CBC", 20: "AES-GCM-16", 13: "AES-CTR", 28: "ChaCha20-Poly1305"}
PRF_NAMES = {2: "PRF-HMAC-SHA1", 5: "PRF-HMAC-SHA2-256", 6: "PRF-HMAC-SHA2-384", 7: "PRF-HMAC-SHA2-512"}
INTEG_NAMES = {2: "HMAC-SHA1-96", 12: "HMAC-SHA2-256-128", 13: "HMAC-SHA2-384-192", 14: "HMAC-SHA2-512-256"}

N_INVALID_KE, N_NO_PROPOSAL, N_COOKIE = 17, 14, 16390
N_FRAG_SUPPORTED, N_INTERMEDIATE, N_INVALID_SYNTAX = 16430, 16438, 7
N_USE_PPK = 16435  # RFC 8784: Post-quantum Preshared Key (statusnotify, ukjente ignoreres av respondere)
NOTIFY_NAMES = {16435: "USE_PPK", 14: "NO_PROPOSAL_CHOSEN", 17: "INVALID_KE_PAYLOAD", 7: "INVALID_SYNTAX",
                9: "INVALID_MESSAGE_ID", 4: "INVALID_IKE_SPI", 24: "AUTHENTICATION_FAILED"}

MODP_LEN = {1: 96, 2: 128, 5: 192, 14: 256, 15: 384, 16: 512}
ECP = {19: ec.SECP256R1, 20: ec.SECP384R1, 21: ec.SECP521R1}
# RFC 5114 (gr. 22–24): MODP med primordens-undergruppe; (p, g, q). Hentet fra OpenSSL (dh_rfc5114:1–3) og
# kontrollert: p og q primtall, q | p-1, g^q mod p = 1. NSA PP-26-4956 ber om at disse fjernes.
RFC5114 = {
    22: (0xB10B8F96A080E01DDE92DE5EAE5D54EC52C99FBCFB06A3C69A6A9DCA52D23B616073E28675A23D189838EF1E2EE652C013ECB4AEA906112324975C3CD49B83BFACCBDD7D90C4BD7098488E9C219A73724EFFD6FAE5644738FAA31A4FF55BCCC0A151AF5F0DC8B4BD45BF37DF365C1A65E68CFDA76D4DA708DF1FB2BC2E4A4371,
         0xA4D1CBD5C3FD34126765A442EFB99905F8104DD258AC507FD6406CFF14266D31266FEA1E5C41564B777E690F5504F213160217B4B01B886A5E91547F9E2749F4D7FBD7D3B9A92EE1909D0D2263F80A76A6A24C087A091F531DBF0A0169B6A28AD662A4D18E73AFA32D779D5918D08BC8858F4DCEF97C2A24855E6EEB22B3B2E5,
         0xF518AA8781A8DF278ABA4E7D64B7CB9D49462353),
    23: (0xAD107E1E9123A9D0D660FAA79559C51FA20D64E5683B9FD1B54B1597B61D0A75E6FA141DF95A56DBAF9A3C407BA1DF15EB3D688A309C180E1DE6B85A1274A0A66D3F8152AD6AC2129037C9EDEFDA4DF8D91E8FEF55B7394B7AD5B7D0B6C12207C9F98D11ED34DBF6C6BA0B2C8BBC27BE6A00E0A0B9C49708B3BF8A317091883681286130BC8985DB1602E714415D9330278273C7DE31EFDC7310F7121FD5A07415987D9ADC0A486DCDF93ACC44328387315D75E198C641A480CD86A1B9E587E8BE60E69CC928B2B9C52172E413042E9B23F10B0E16E79763C9B53DCF4BA80A29E3FB73C16B8E75B97EF363E2FFA31F71CF9DE5384E71B81C0AC4DFFE0C10E64F,
         0xAC4032EF4F2D9AE39DF30B5C8FFDAC506CDEBE7B89998CAF74866A08CFE4FFE3A6824A4E10B9A6F0DD921F01A70C4AFAAB739D7700C29F52C57DB17C620A8652BE5E9001A8D66AD7C17669101999024AF4D027275AC1348BB8A762D0521BC98AE247150422EA1ED409939D54DA7460CDB5F6C6B250717CBEF180EB34118E98D119529A45D6F834566E3025E316A330EFBB77A86F0C1AB15B051AE3D428C8F8ACB70A8137150B8EEB10E183EDD19963DDD9E263E4770589EF6AA21E7F5F2FF381B539CCE3409D13CD566AFBB48D6C019181E1BCFE94B30269EDFE72FE9B6AA4BD7B5A0F1C71CFFF4C19C418E1F6EC017981BC087F2A7065B384B890D3191F2BFA,
         0x801C0D34C58D93FE997177101F80535A4738CEBCBF389A99B36371EB),
    24: (0x87A8E61DB4B6663CFFBBD19C651959998CEEF608660DD0F25D2CEED4435E3B00E00DF8F1D61957D4FAF7DF4561B2AA3016C3D91134096FAA3BF4296D830E9A7C209E0C6497517ABD5A8A9D306BCF67ED91F9E6725B4758C022E0B1EF4275BF7B6C5BFC11D45F9088B941F54EB1E59BB8BC39A0BF12307F5C4FDB70C581B23F76B63ACAE1CAA6B7902D52526735488A0EF13C6D9A51BFA4AB3AD8347796524D8EF6A167B5A41825D967E144E5140564251CCACB83E6B486F6B3CA3F7971506026C0B857F689962856DED4010ABD0BE621C3A3960A54E710C375F26375D7014103A4B54330C198AF126116D2276E11715F693877FAD7EF09CADB094AE91E1A1597,
         0x3FB32C9B73134D0B2E77506660EDBD484CA7B18F21EF205407F4793A1A0BA12510DBC15077BE463FFF4FED4AAC0BB555BE3A6C1B0C6B47B1BC3773BF7E8C6F62901228F8C28CBB18A55AE31341000A650196F931C77A57F2DDF463E5E9EC144B777DE62AAAB8A8628AC376D282D6ED3864E67982428EBC831D14348F6F2F9193B5045AF2767164E1DFC967C1FB3F2E55A4BD1BFFE83B9C80D052B985D182EA0ADB2A3B7313D3FE14C8484B1E052588B9B7D2BBD2DF016199ECD06E1557CD0915B3353BBB64E0EC377FD028370DF92B52C7891428CDC67EB6184B523D1DB246C32F63078490F00EF8D647D148D47954515E2327CFEF98C582664B4C0F6CC41659,
         0x8CF83642A709A097B447997640129DA299B1A47D1EB3750BA308B0FE64F5FBD3),
}
# Svak-proben: utdaterte grupper (1/2/5) og RFC 5114-gruppene (22–24)
WEAK_GROUPS = [2, 5, 1, 24, 23, 22]


def ke_data(group: int) -> bytes:
    if group in ECP:
        pub = ec.generate_private_key(ECP[group]()).public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        return pub[1:]  # x || y uten 0x04
    if group == 31:
        return x25519.X25519PrivateKey.generate().public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if group in RFC5114:
        # Ekte offentlig verdi g^x mod p, slik at respondere som sjekker undergruppen (RFC 6989) godtar den
        p, g, q = RFC5114[group]
        x = 2 + int.from_bytes(os.urandom(64), "big") % (q - 3)
        return pow(g, x, p).to_bytes((p.bit_length() + 7) // 8, "big")
    if group in MODP_LEN:
        # Tilfeldig verdi < p (alle MODP-primtall begynner med 0xFFFF...)
        return bytes([0x7F]) + os.urandom(MODP_LEN[group] - 1)
    raise ValueError(f"DH-gruppe {group} ikke støttet i proben")


def _transform(ttype, tid, keylen=None, last=False):
    attrs = struct.pack(">HH", 0x800E, keylen) if keylen else b""
    return struct.pack(">BBHBBH", 0 if last else 3, 0, 8 + len(attrs), ttype, 0, tid) + attrs


def _proposal(num, transforms, last=False):
    body = b"".join(_transform(*t[:3], last=(i == len(transforms) - 1)) for i, t in enumerate(transforms))
    return struct.pack(">BBHBBBB", 0 if last else 2, 0, 8 + len(body), num, 1, 0, len(transforms)) + body


def _payload(next_type, body):
    return struct.pack(">BBH", next_type, 0, 4 + len(body)) + body


def build_sa_init(spi_i: bytes, proposals, group: int, cookie: bytes | None, extra_notifies=()):
    sa_body = b"".join(_proposal(i + 1, p, last=(i == len(proposals) - 1)) for i, p in enumerate(proposals))
    ke_body = struct.pack(">HH", group, 0) + ke_data(group)
    nonce = os.urandom(32)
    chain = []  # (type, body)
    if cookie:
        chain.append((41, struct.pack(">BBH", 0, 0, N_COOKIE) + cookie))
    chain += [(33, sa_body), (34, ke_body), (40, nonce)]
    for n in extra_notifies:
        chain.append((41, struct.pack(">BBH", 0, 0, n)))
    out = b""
    for i, (t, b) in enumerate(chain):
        nxt = chain[i + 1][0] if i + 1 < len(chain) else 0
        out += _payload(nxt, b)
    hdr = spi_i + b"\x00" * 8 + struct.pack(">BBBBII", chain[0][0], 0x20, 34, 0x08, 0, 28 + len(out))
    return hdr + out


def parse_response(data: bytes) -> dict:
    if len(data) < 28:
        raise ValueError("for kort IKE-svar")
    nxt = data[16]
    exch = data[18]
    o = 28
    res = {"exchange": exch, "notifies": [], "chosen": {}, "spi_r": data[8:16].hex()}
    while nxt and o + 4 <= len(data):
        ptype = nxt
        nxt, _, plen = struct.unpack_from(">BBH", data, o)
        body = data[o + 4:o + plen]
        if ptype == 41 and len(body) >= 4:
            ntype = struct.unpack_from(">H", body, 2)[0]
            spisz = body[1]
            ndata = body[4 + spisz:]
            res["notifies"].append(ntype)
            if ntype == N_INVALID_KE and len(ndata) >= 2:
                res["want_group"] = struct.unpack(">H", ndata[:2])[0]
            if ntype == N_COOKIE:
                res["cookie"] = ndata
        elif ptype == 33:
            # første (eneste) forslag
            po = 0
            _, _, plen2, pnum, proto, spisz, ntr = struct.unpack_from(">BBHBBBB", body, po)
            res["proposal_num"] = pnum
            to = po + 8 + spisz
            for _ in range(ntr):
                _, _, tlen, ttype, _, tid = struct.unpack_from(">BBHBBH", body, to)
                attrs = body[to + 8:to + tlen]
                kl = struct.unpack(">H", attrs[2:4])[0] if len(attrs) >= 4 and attrs[:2] == b"\x80\x0e" else None
                res["chosen"].setdefault(ttype, (tid, kl))
                to += tlen
        elif ptype == 34 and len(body) >= 2:
            res["ke_group"] = struct.unpack(">H", body[:2])[0]
        o += plen
    return res


def _exchange(host, port, pkt, timeout):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    addr = socket.getaddrinfo(host, port, fam, socket.SOCK_DGRAM)[0][4]
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        for _ in range(2):  # én retransmisjon
            s.sendto(pkt, addr)
            try:
                data, _ = s.recvfrom(65535)
                return data
            except socket.timeout:
                continue
        return None
    finally:
        s.close()


def _run(host, port, proposals, groups, timeout, notifies):
    spi = os.urandom(8)
    group = groups[0]
    cookie = None
    for _ in range(4):
        pkt = build_sa_init(spi, proposals, group, cookie, notifies)
        data = _exchange(host, port, pkt, timeout)
        if data is None:
            return None
        r = parse_response(data)
        if "cookie" in r and cookie is None:
            cookie = r["cookie"]
            continue
        if "want_group" in r and r["want_group"] != group and r["want_group"] in groups:
            group = r["want_group"]
            continue
        r["sent_group"] = group
        return r
    return r


def _proposals(dh_groups, with_mlkem: bool, weak=False):
    dh = [(DH, g, None) for g in dh_groups]
    add = [(ADDKE1, 36, None), (ADDKE1, 37, None), (ADDKE1, 35, None)] if with_mlkem else []
    if weak:
        return [[(ENCR, ENCR_AES_CBC, 128), (ENCR, ENCR_3DES, None), (PRF, PRF_SHA1, None), (PRF, PRF_SHA256, None),
                 (INTEG, INTEG_SHA1_96, None), (INTEG, INTEG_SHA256_128, None)] + dh]
    gcm = [(ENCR, ENCR_AES_GCM16, 256), (ENCR, ENCR_AES_GCM16, 128),
           (PRF, PRF_SHA512, None), (PRF, PRF_SHA384, None), (PRF, PRF_SHA256, None)]
    cbc = [(ENCR, ENCR_AES_CBC, 256), (ENCR, ENCR_AES_CBC, 128),
           (PRF, PRF_SHA512, None), (PRF, PRF_SHA384, None), (PRF, PRF_SHA256, None),
           (INTEG, INTEG_SHA512_256, None), (INTEG, INTEG_SHA384_192, None), (INTEG, INTEG_SHA256_128, None)]
    props = []
    if with_mlkem:
        props += [gcm + dh + add, cbc + dh + add]
    props += [gcm + dh, cbc + dh]
    return props


def _describe(chosen: dict) -> dict:
    def g(t, names):
        if t not in chosen:
            return None
        tid, kl = chosen[t]
        n = names.get(tid, str(tid))
        return f"{n}-{kl}" if kl and t == ENCR else n
    add = chosen.get(ADDKE1)
    return {"encr": g(ENCR, ENCR_NAMES), "prf": g(PRF, PRF_NAMES), "integ": g(INTEG, INTEG_NAMES),
            "dh": g(DH, DH_NAMES), "addke": ML_KEM.get(add[0], str(add[0])) if add else None,
            "dh_id": chosen.get(DH, (None,))[0]}


def scan_ike(host: str, port: int = 500, timeout: float = 3.0) -> dict:
    r = {"protocol": "ike", "errors": []}
    groups = [19, 20, 21, 31, 14]
    notifies = (N_FRAG_SUPPORTED, N_INTERMEDIATE, N_USE_PPK)
    try:
        resp = _run(host, port, _proposals(groups, True), groups, timeout, notifies)
    except Exception as e:  # noqa: BLE001
        r["errors"].append(f"{e.__class__.__name__}: {e}")
        resp = None
    if resp is None:
        r["kex_state"] = "unverifiable"
        r["errors"].append("ingen svar på IKE_SA_INIT (lukket, filtrert eller krever kjent peer)")
        return r
    r["notifies"] = [NOTIFY_NAMES.get(n, str(n)) for n in resp["notifies"]]
    r["intermediate"] = N_INTERMEDIATE in resp["notifies"]
    r["fragmentation"] = N_FRAG_SUPPORTED in resp["notifies"]
    # RFC 8784: responderen svarer USE_PPK bare når den støtter (og er satt opp med) PPK. Fravær beviser ikke
    # at PPK mangler – profilen velges ofte først i IKE_AUTH ut fra identitet, som proben ikke sender.
    r["ppk"] = N_USE_PPK in resp["notifies"]
    if resp["chosen"]:
        d = _describe(resp["chosen"])
        r["chosen"] = d
        r["kex_state"] = "hybrid" if d["addke"] else "classical"
        r["kex_group"] = f'{d["dh"]} + {d["addke"]}' if d["addke"] else d["dh"]
    elif N_NO_PROPOSAL in resp["notifies"]:
        r["kex_state"] = "unverifiable"
        r["errors"].append("NO_PROPOSAL_CHOSEN – responderen godtok ingen av våre moderne forslag")
    else:
        r["kex_state"] = "unverifiable"
        r["errors"].append("svar uten SA: " + ", ".join(r["notifies"]))

    # svake DH-grupper
    try:
        weak = _run(host, port, _proposals(WEAK_GROUPS, False, weak=True), WEAK_GROUPS, timeout, ())
        if weak and weak["chosen"]:
            r["weak_accepted"] = _describe(weak["chosen"])
    except Exception:
        pass
    return r
