"""CNSA 2.0 / CNSA 1.0-samsvar per tjeneste (issue #7).

Eget samsvarsmerke ved siden av risikoscoren – endrer ikke scoren. Grunnlag: NSA CNSA 2.0 (2022, oppdatert),
CNSA 1.0-profilene for TLS (RFC 9151) og SSH (RFC 9212), og vedlegget i NSA-advisory PP-26-4956.

Nivå per algoritme: 2 = godkjent i CNSA 2.0, 1 = bare CNSA 1.0, 0 = ikke godkjent.
Tjenestens nivå er laveste nivå blant algoritmene den bruker eller godtar. Symmetrisk krypto (AES-256)
og hash (SHA-384/512) er godkjent i begge og gir nivå 2.

Forbehold (vises i rapporten): skanneren ser bare det serveren viser utad. For TLS uten gruppekartlegging
(#8) vurderes bare forhandlet gruppe og chiffer; for IKEv2 bare valgt forslag (autentisering i IKE_AUTH sees ikke).
Slike vurderinger merkes «complete: False».
"""
from __future__ import annotations

from .. import i18n

# ---- TLS
TLS_GROUPS = {"MLKEM1024": 2, "SecP384r1MLKEM1024": 2,  # ML-KEM-1024 (hybrid med P-384: begge deler godkjent)
              "secp384r1": 1, "secp521r1": 1, "ffdhe3072": 1, "ffdhe4096": 1}
CERT_KEYS = {"ML-DSA-87": 2, "ECDSA P-384": 1, "ECDSA P-521": 1}
OK_HASHES = {"sha384", "sha512"}
WEAK_HASHES = {"md5", "sha1", "sha224", "sha256"}

# ---- SSH (RFC 9212 + mlkem1024nistp384-sha384 for CNSA 2.0)
SSH_KEX = {"mlkem1024nistp384-sha384": 2, "ecdh-sha2-nistp384": 1, "ecdh-sha2-nistp521": 1,
           "diffie-hellman-group15-sha512": 1, "diffie-hellman-group16-sha512": 1,
           "diffie-hellman-group18-sha512": 1}
SSH_HOSTKEY = {"ecdsa-sha2-nistp384": 1, "ecdsa-sha2-nistp521": 1, "rsa-sha2-512": 1}
SSH_ENC = {"aes256-gcm@openssh.com", "aes256-ctr"}
SSH_MAC = {"hmac-sha2-512", "hmac-sha2-512-etm@openssh.com"}
SSH_MARKERS = ("ext-info-", "kex-strict-")

# ---- IKEv2
IKE_DH = {"ECP-384 (gr.20)": 1, "ECP-521 (gr.21)": 1, "MODP-3072 (gr.15)": 1, "MODP-4096 (gr.16)": 1}
IKE_ENCR = {"AES-GCM-16-256", "AES-CBC-256"}
IKE_PRF = {"PRF-HMAC-SHA2-384", "PRF-HMAC-SHA2-512"}
IKE_INTEG = {None, "HMAC-SHA2-384-192", "HMAC-SHA2-512-256"}


class _Eval:
    def __init__(self):
        self.level = 2
        self.devs: list[tuple[int, str, str]] = []
        self.complete = True

    def add(self, lvl: int, code: str, alg: str = ""):
        self.level = min(self.level, lvl)
        if lvl < 2 and (lvl, code, alg) not in self.devs:
            self.devs.append((lvl, code, alg))


def _tls(s, e: _Eval):
    v = s.get("versions", {})
    for old in ("SSLv3", "TLS 1.0", "TLS 1.1"):
        if v.get(old):
            e.add(0, "old_tls", old)
    if v.get("TLS 1.2"):
        e.add(1, "tls12", "TLS 1.2")  # CNSA 2.0-profilen for TLS krever TLS 1.3

    # Nøkkelutveksling
    acc = s.get("accepted_groups")
    if acc:
        groups = sorted({g for gs in acc.values() for g in gs})
    else:
        e.complete = False
        groups = [s["kex_group"]] if s.get("kex_group") else []
    rsa_kx = bool(s.get("rsa_kx"))
    for g in groups:
        if g.startswith("RSA"):
            rsa_kx = True
        elif g == "DHE":
            bits = s.get("dh_bits") or 0
            e.add(1 if bits >= 3072 else 0, "dh_small" if bits else "dh_unknown", f"DHE-{bits}" if bits else "DHE")
        else:
            e.add(TLS_GROUPS.get(g, 0), "group", g)
    chain = s.get("chain") or []
    if rsa_kx:
        bits = chain[0]["key"]["bits"] if chain and chain[0]["key"]["type"] == "RSA" else 0
        e.add(1 if bits >= 3072 else 0, "rsa_kx", f"RSA-{bits}" if bits else "RSA")

    # Chiffer (bare forhandlede chiffer er kjent)
    ciphers = [x for x in ((s.get("hybrid_probe") or {}).get("cipher"), s.get("tls12_cipher")) if x]
    for c in ciphers:
        n = c.upper().replace("_", "-")
        if not ("AES-256-GCM" in n or "AES256-GCM" in n) or "SHA384" not in n:
            e.add(0, "cipher", c)
    for w in s.get("weak_ciphers") or []:
        e.add(0, "cipher", w.split(": ", 1)[-1])

    # Sertifikatkjede
    if not chain:
        e.complete = False
    for c in chain:
        k = c["key"]
        if k["type"] == "RSA":
            lvl = 1 if k["bits"] >= 3072 else 0
        else:
            lvl = CERT_KEYS.get(k["label"], 0)
        e.add(lvl, "cert_key", k["label"])
        h = str(c.get("sig_hash", "")).lower()
        if h in WEAK_HASHES:
            e.add(0, "cert_hash", h.upper())


def _ssh(s, e: _Eval):
    for a in s.get("kex", []):
        if not a.startswith(SSH_MARKERS):
            e.add(SSH_KEX.get(a, 0), "ssh_kex", a)
    rsa_bits = [k["bits"] for k in s.get("hostkeys", []) if k["type"] == "ssh-rsa"]
    if not s.get("hostkeys"):
        e.complete = False
    for a in s.get("hostkey", []):
        lvl = SSH_HOSTKEY.get(a, 0)
        if a == "rsa-sha2-512" and rsa_bits and min(rsa_bits) < 3072:
            e.add(0, "ssh_hostkey", f"{a} ({min(rsa_bits)} bit)")
            continue
        e.add(lvl, "ssh_hostkey", a)
    for a in sorted(set(s.get("enc_s2c", [])) | set(s.get("enc_c2s", []))):
        if a not in SSH_ENC:
            e.add(0, "ssh_enc", a)
    for a in sorted(set(s.get("mac_s2c", [])) | set(s.get("mac_c2s", []))):
        if a not in SSH_MAC:
            e.add(0, "ssh_mac", a)


def _ike(s, e: _Eval):
    e.complete = False  # bare valgt forslag; IKE_AUTH (signatur) sees ikke
    c = s.get("chosen") or {}
    dh = IKE_DH.get(c.get("dh"), 0)
    if dh and c.get("addke") == "ML-KEM-1024":
        dh = 2
    e.add(dh, "ike_dh", " + ".join(x for x in (c.get("dh"), c.get("addke")) if x) or "?")
    if c.get("encr") not in IKE_ENCR:
        e.add(0, "ike_encr", c.get("encr") or "?")
    if c.get("prf") not in IKE_PRF:
        e.add(0, "ike_prf", c.get("prf") or "?")
    if c.get("integ") not in IKE_INTEG:
        e.add(0, "ike_integ", c.get("integ"))
    if s.get("weak_accepted"):
        w = s["weak_accepted"]
        e.add(0, "ike_weak", f'{w.get("encr")} / {w.get("dh")}')


def evaluate(s: dict, lang: str = "nb") -> dict | None:
    """CNSA-vurdering for én tjeneste, eller None når tjenesten ikke kunne verifiseres."""
    if s.get("kex_state", "unverifiable") == "unverifiable":
        return None
    e = _Eval()
    if s.get("probe") == "ssh":
        _ssh(s, e)
    elif s.get("probe") == "ike":
        if not s.get("chosen"):
            return None
        _ike(s, e)
    else:
        _tls(s, e)
    R = i18n.section(lang, "report")
    T, P = R.get("cnsa_dev", {}), R.get("cnsa_level", {})
    # Slå sammen per (nivå, type): «Ikke CNSA – nøkkelutveksling: x25519, secp256r1». Nivå 0 (bryter 1.0) først.
    grouped: dict[tuple[int, str], list[str]] = {}
    for lvl, c, a in e.devs:
        grouped.setdefault((lvl, c), []).append(a)
    devs = [{"code": c, "level": lvl, "alg": ", ".join(algs),
             "text": f'{P.get(str(lvl), "")}{T.get(c, c).replace("{alg}", ", ".join(algs))}'}
            for (lvl, c), algs in sorted(grouped.items(), key=lambda x: x[0][0])]
    return {"2.0": e.level >= 2, "1.0": e.level >= 1, "complete": e.complete, "deviations": devs}


def summary(services) -> dict:
    ev = [s["cnsa"] for s in services if s.get("cnsa")]
    return {"evaluated": len(ev), "cnsa2": sum(1 for c in ev if c["2.0"]),
            "cnsa1": sum(1 for c in ev if c["1.0"] and not c["2.0"]),
            "none": sum(1 for c in ev if not c["1.0"]), "partial": sum(1 for c in ev if not c["complete"])}
