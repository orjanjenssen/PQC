"""Import av Zeek-logger (ssl.log / ssh.log) – observert trafikk som supplement til skanningen (issue #11).

Skanningen viser hva en tjeneste *kan* forhandle. Zeek-loggene viser hva klientene *faktisk* forhandler, og
dermed også klientsiden som skanneren ikke ser. Importen sammenstilles med tjenestene i et skann (IP + port).

Sikkerhet og personvern:
- Bare aggregater lagres (antall per tjeneste, gruppe, versjon); rålinjer forkastes etter parsing.
- Klient-IP lagres som prefiks (/24 eller /64) som standard (TRAFFIC_CLIENTS=prefix|full|none).
- Harde grenser: opplastingsstørrelse, utpakket størrelse (vern mot gzip-bomber), antall linjer og servere.
- Ingen nettverkstrafikk: importen skanner ingenting, heller ikke servere som bare finnes i loggen.

Formater: Zeek ASCII (TSV med #fields-header, standard) og JSON (én post per linje, LogAscii::use_json=T),
eventuelt gzip-komprimert (.log.gz fra loggrotering).
"""
from __future__ import annotations

import io
import ipaddress
import json
import os
import zlib
from collections import Counter

from .scanner import ssh as SSH
from .scanner import tls as TLS

MAX_BYTES = int(float(os.environ.get("TRAFFIC_MAX_MB", "100")) * 1024 * 1024)
MAX_LINES = 5_000_000
MAX_SERVERS = 5000
MAX_CLIENTS_PER_SERVER = 20
MAX_UNMATCHED = 50


class TrafficError(ValueError):
    """Ugyldig eller for stor fil. Meldingen er en språknøkkel (report.traffic.err_*)."""


def client_mode() -> str:
    m = os.environ.get("TRAFFIC_CLIENTS", "prefix").strip().lower()
    return m if m in ("prefix", "full", "none") else "prefix"


# ------------------------------------------------------------------ dekoding
def decompress(data: bytes) -> bytes:
    if data[:2] != b"\x1f\x8b":
        return data
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = io.BytesIO()
    buf = data
    while buf:
        chunk = d.decompress(buf, MAX_BYTES + 1 - out.tell())
        out.write(chunk)
        if out.tell() > MAX_BYTES:
            raise TrafficError("too_large")
        buf = d.unconsumed_tail
        if d.eof:
            break
    return out.getvalue()


def _norm_ip(v: str) -> str | None:
    try:
        return ipaddress.ip_address(v).compressed
    except ValueError:
        return None


def _mask(ip: str, mode: str) -> str | None:
    if mode == "none":
        return None
    if mode == "full":
        return ip
    a = ipaddress.ip_address(ip)
    return str(ipaddress.ip_network(f"{ip}/{24 if a.version == 4 else 64}", strict=False))


def records(text: str):
    """Gir (logtype, post) for hver linje. logtype = 'ssl' | 'ssh' | None (ukjent, hoppes over)."""
    fields, path, sep, unset, empty = None, None, "\t", "-", "(empty)"
    for n, line in enumerate(text.splitlines()):
        if n >= MAX_LINES:
            raise TrafficError("too_many_lines")
        if not line.strip():
            continue
        if line.startswith("#"):
            key, _, val = line[1:].partition(" " if line.startswith("#separator") else "\t")
            if key == "separator":
                sep = val.encode().decode("unicode_escape") if val.startswith("\\x") else val
            elif key == "fields":
                fields = val.split(sep)
            elif key == "path":
                path = val.strip()
            elif key == "unset_field":
                unset = val
            elif key == "empty_field":
                empty = val
            continue
        if line.lstrip().startswith("{"):
            try:
                rec = json.loads(line)
            except ValueError:
                yield None, None
                continue
            if not isinstance(rec, dict):
                yield None, None
                continue
            kind = "ssh" if "kex_alg" in rec else "ssl" if ("curve" in rec or "cipher" in rec) else None
            yield kind, rec
            continue
        if not fields:
            yield None, None
            continue
        vals = line.split(sep)
        rec = {k: (None if v in (unset, empty) else v) for k, v in zip(fields, vals)}
        kind = path if path in ("ssl", "ssh") else ("ssh" if "kex_alg" in rec else "ssl" if "curve" in rec else None)
        yield kind, rec


# ------------------------------------------------------------------ klassifisering
_NAMES = {v.lower(): v for v in TLS.GROUP_NAMES.values()}
VERSIONS = {"SSLv3": "SSLv3", "TLSv10": "TLS 1.0", "TLSv11": "TLS 1.1", "TLSv12": "TLS 1.2", "TLSv13": "TLS 1.3",
            "DTLSv10": "DTLS 1.0", "DTLSv12": "DTLS 1.2", "DTLSv13": "DTLS 1.3"}
LEGACY = {"SSLv3", "TLS 1.0", "TLS 1.1", "DTLS 1.0"}


def tls_group(curve: str | None, cipher: str | None) -> str | None:
    if curve:
        c = curve.strip()
        if c.lower().startswith("unknown-"):
            try:
                gid = int(c.split("-", 1)[1], 0)
                return TLS.GROUP_NAMES.get(gid, f"0x{gid:04x}")
            except ValueError:
                return c
        return _NAMES.get(c.lower(), c)
    if cipher:
        if "_RSA_WITH_" in cipher and "DHE" not in cipher:
            return "RSA"
        if "_DHE_" in cipher:
            return "DHE"
    return None


def tls_state(group: str | None) -> str:
    gid = next((k for k, v in TLS.GROUP_NAMES.items() if v == group), None)
    if gid in TLS.HYBRID_GROUPS:
        return "hybrid"
    if gid in TLS.PURE_PQ_GROUPS:
        return "pq"
    if gid in TLS.DRAFT_GROUPS:
        return "draft"
    return "classical" if group else "unknown"


def ssh_state(kex: str | None) -> str:
    if not kex:
        return "unknown"
    return "hybrid" if kex in SSH.PQ_KEX or "mlkem" in kex or "sntrup" in kex else "classical"


# ------------------------------------------------------------------ aggregering
def empty_summary() -> dict:
    return {"files": 0, "records": 0, "skipped": 0, "overflow": 0, "client_mode": client_mode(),
            "first_ts": None, "last_ts": None, "servers": {}}


def summarize(data: bytes, summary: dict | None = None) -> dict:
    """Parser én fil og legger tallene inn i et (eventuelt eksisterende) sammendrag."""
    if len(data) > MAX_BYTES:
        raise TrafficError("too_large")
    text = decompress(data).decode("utf-8", errors="replace")
    S = summary or empty_summary()
    mode = S.get("client_mode") or client_mode()
    got = 0
    for kind, rec in records(text):
        if kind is None:
            S["skipped"] += 1
            continue
        resp, orig = _norm_ip(str(rec.get("id.resp_h") or "")), _norm_ip(str(rec.get("id.orig_h") or ""))
        try:
            port = int(rec.get("id.resp_p"))
        except (TypeError, ValueError):
            port = None
        if not resp or not port or not 0 < port < 65536:
            S["skipped"] += 1
            continue
        if kind == "ssl":
            est = rec.get("established")
            if est in (False, "F", "false"):
                S["skipped"] += 1
                continue
            group = tls_group(rec.get("curve"), rec.get("cipher"))
            state, version = tls_state(group), VERSIONS.get(rec.get("version") or "", rec.get("version"))
            sni = rec.get("server_name")
        else:
            group = rec.get("kex_alg")
            state, version, sni = ssh_state(group), "SSH", None
        key = f"{resp}:{port}"
        srv = S["servers"].get(key)
        if srv is None:
            if len(S["servers"]) >= MAX_SERVERS:
                S["overflow"] += 1
                continue
            srv = S["servers"][key] = {"proto": kind, "n": 0, "states": {}, "groups": {}, "versions": {},
                                       "clients_classical": {}, "sni": None}
        srv["n"] += 1
        _inc(srv["states"], state)
        if group:
            _inc(srv["groups"], str(group)[:80])
        if version:
            _inc(srv["versions"], str(version)[:20])
        if sni and not srv["sni"]:
            srv["sni"] = str(sni)[:253]
        if state in ("classical", "draft") and orig:
            c = _mask(orig, mode)
            if c and (c in srv["clients_classical"] or len(srv["clients_classical"]) < MAX_CLIENTS_PER_SERVER):
                _inc(srv["clients_classical"], c)
        try:
            t = float(rec.get("ts"))  # epoch; ISO-tid (use_json med iso8601) gir ingen periode
        except (TypeError, ValueError):
            t = None
        if t:
            S["first_ts"] = min(S["first_ts"] or t, t)
            S["last_ts"] = max(S["last_ts"] or t, t)
        got += 1
    if got == 0:
        raise TrafficError("no_records")
    S["files"] += 1
    S["records"] += got
    S["last_added"] = got
    return S


def _inc(d: dict, k: str, n: int = 1):
    d[k] = d.get(k, 0) + n


# ------------------------------------------------------------------ sammenstilling med skann
def attach(result: dict, summary: dict | None) -> dict:
    """Legger observert trafikk på tjenestene (s['traffic']) og lager et sammendrag. Endrer ikke rådata på disk."""
    services = result.get("services", [])
    for s in services:
        s.pop("traffic", None)
    if not summary:
        result.pop("traffic", None)
        return result
    idx = {}
    for s in services:
        ip = _norm_ip(str(s.get("ip") or ""))
        if ip:
            idx[f'{ip}:{s["port"]}'] = s
    tot = Counter()
    unmatched = []
    for key, srv in summary["servers"].items():
        st = Counter(srv["states"])
        tot.update(st)
        s = idx.get(key)
        if s is None:
            unmatched.append({"server": key, "proto": srv["proto"], "n": srv["n"], "sni": srv.get("sni"),
                              "classical": st["classical"] + st["draft"], "hybrid": st["hybrid"] + st["pq"]})
            continue
        s["traffic"] = {"n": srv["n"], "hybrid": st["hybrid"] + st["pq"], "classical": st["classical"] + st["draft"],
                        "unknown": st["unknown"],
                        "groups": Counter(srv["groups"]).most_common(8),
                        "versions": Counter(srv["versions"]).most_common(6),
                        "legacy": sum(v for k, v in srv["versions"].items() if k in LEGACY),
                        "clients_classical": Counter(srv["clients_classical"]).most_common(10)}
    unmatched.sort(key=lambda x: -x["n"])
    result["traffic"] = {
        "files": summary["files"], "records": summary["records"], "skipped": summary["skipped"],
        "overflow": summary["overflow"], "client_mode": summary.get("client_mode"),
        "first_ts": summary["first_ts"], "last_ts": summary["last_ts"],
        "hybrid": tot["hybrid"] + tot["pq"], "classical": tot["classical"] + tot["draft"], "unknown": tot["unknown"],
        "matched": sum(1 for s in services if s.get("traffic")), "unmatched_count": len(unmatched),
        "unmatched": unmatched[:MAX_UNMATCHED],
    }
    return result

