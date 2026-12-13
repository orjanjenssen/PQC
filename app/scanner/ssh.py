"""SSH-probe: les serverens KEXINIT (sendes ukryptert rett etter banner).

Vi sender bare vår versjonsstreng, leser banner + KEXINIT og lukker. Ingen
innlogging. Vertsnøkkelens størrelse hentes med paramiko (fullfører kun
nøkkelutvekslingen) hvis det lar seg gjøre.
"""
from __future__ import annotations

import logging
import socket
import struct

from . import vendors
from .util import connect, recv_exact, recv_line

# paramiko logger avviste vertsnøkkeltyper som tracebacks; feilen lagres allerede i resultatets «errors».
logging.getLogger("paramiko").setLevel(logging.CRITICAL)

PQ_KEX = {
    "mlkem768x25519-sha256": "hybrid",
    "mlkem768nistp256-sha256": "hybrid",
    "mlkem1024nistp384-sha384": "hybrid",
    "sntrup761x25519-sha512": "hybrid",
    "sntrup761x25519-sha512@openssh.com": "hybrid",
}
WEAK_KEX = {"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
            "diffie-hellman-group-exchange-sha1", "gss-group1-sha1-*", "rsa1024-sha1"}
WEAK_CIPHERS_PREFIX = ("3des", "arcfour", "blowfish", "cast128", "des")
CBC_SUFFIX = "-cbc"
WEAK_MAC = ("hmac-md5", "hmac-sha1", "umac-64", "hmac-ripemd")
WEAK_HOSTKEY = {"ssh-dss": "ssh-dss (DSA)", "ssh-rsa": "ssh-rsa (RSA med SHA-1-signaturer)"}

FIELDS = ["kex", "hostkey", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c", "comp_c2s", "comp_s2c"]


def read_kexinit(host: str, port: int, timeout: float = 6.0) -> dict:
    s = connect(host, port, timeout)
    try:
        s.sendall(b"SSH-2.0-PQsjekk_1.0\r\n")
        banner = b""
        for _ in range(20):  # server kan sende linjer før SSH-
            line = recv_line(s, 1024)
            if not line:
                raise ConnectionError("ingen SSH-banner")
            if line.startswith(b"SSH-"):
                banner = line.strip()
                break
        if not banner:
            raise ConnectionError("ingen SSH-banner")
        plen = struct.unpack(">I", recv_exact(s, 4))[0]
        if plen > 35000:
            raise ConnectionError("ugyldig pakkelengde")
        pkt = recv_exact(s, plen)
        padlen = pkt[0]
        payload = pkt[1:plen - padlen]
        if not payload or payload[0] != 20:
            raise ConnectionError(f"forventet KEXINIT, fikk melding {payload[:1].hex()}")
        o = 17
        lists = {}
        for f in FIELDS:
            ln = struct.unpack_from(">I", payload, o)[0]; o += 4
            lists[f] = [x for x in payload[o:o + ln].decode("ascii", "replace").split(",") if x]
            o += ln
        return {"banner": banner.decode("ascii", "replace"), **lists}
    finally:
        s.close()


def hostkey_details(host: str, port: int, timeout: float = 6.0, errors: list | None = None) -> list[dict]:
    """Prøv å hente selve vertsnøkkelen (type + bits) for hver nøkkeltype.

    Feil per forsøk legges i «errors» (hvis gitt), så det synes hvorfor nøkkelen mangler
    (f.eks. at serveren bare tilbyr chiffer klientbiblioteket ikke har)."""
    try:
        import paramiko
    except ImportError:
        return []
    found = []
    for pref in (["ssh-ed25519"], ["ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"],
                 ["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"]):
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
            t = paramiko.Transport(sock)
            t.banner_timeout = timeout
            opts = t.get_security_options()
            keys = [k for k in pref if k in t._preferred_keys]
            if not keys:
                t.close()
                continue
            opts.key_types = keys
            t.start_client(timeout=timeout)
            k = t.get_remote_server_key()
            found.append({"type": k.get_name(), "bits": k.get_bits()})
            t.close()
        except Exception as e:  # noqa: BLE001
            refused = isinstance(e, (ConnectionError, socket.timeout)) or "banner" in str(e).lower()
            if errors is not None:
                msg = f"vertsnøkkel {pref[0]}: {e.__class__.__name__}: {e}"[:200]
                if refused:
                    msg += (" – serveren lukket nye forbindelser; mulig begrensning av gjentatte forbindelser"
                            " fra samme kilde (f.eks. OpenSSH PerSourcePenalties/MaxStartups eller IP-blokkering)")
                if msg not in errors:
                    errors.append(msg)
            try:
                t.close()
            except Exception:
                pass
            if refused:
                break  # ikke hamre videre på en server som avviser oss
    return found


def scan_ssh(host: str, port: int, timeout: float = 6.0, hostkeys: bool = True) -> dict:
    r = {"protocol": "ssh", "errors": []}
    try:
        k = read_kexinit(host, port, timeout)
    except Exception as e:  # noqa: BLE001
        r["errors"].append(f"{e.__class__.__name__}: {e}")
        r["kex_state"] = "unverifiable"
        return r
    r.update(k)
    pq = [a for a in k["kex"] if a in PQ_KEX or "mlkem" in a or "sntrup" in a]
    r["pq_kex"] = pq
    r["kex_state"] = "hybrid" if pq else "classical"
    r["kex_group"] = pq[0] if pq else (k["kex"][0] if k["kex"] else None)
    r["weak_kex"] = [a for a in k["kex"] if a in WEAK_KEX]
    enc = set(k["enc_c2s"]) | set(k["enc_s2c"])
    r["weak_enc"] = sorted(a for a in enc if a.startswith(WEAK_CIPHERS_PREFIX))
    r["cbc_enc"] = sorted(a for a in enc if a.endswith(CBC_SUFFIX) and not a.startswith(WEAK_CIPHERS_PREFIX))
    mac = set(k["mac_c2s"]) | set(k["mac_s2c"])
    r["weak_mac"] = sorted(a for a in mac if a.startswith(WEAK_MAC))
    r["weak_hostkey"] = [WEAK_HOSTKEY[a] for a in k["hostkey"] if a in WEAK_HOSTKEY]
    v = vendors.detect(k["banner"])
    r["vendor"] = v[0] if v else vendors.own_stack(k["banner"])
    if hostkeys:
        hk_err: list[str] = []
        r["hostkeys"] = hostkey_details(host, port, timeout, hk_err)
        if not r["hostkeys"]:
            r["errors"].extend(hk_err)
    return r
