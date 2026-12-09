"""Selvtest mot ekte servere – verifiserer probene fra VM-en (issue #6).

Kjøres inne i produksjonscontaineren (trenger ikke pytest):

    sudo docker compose exec pqsjekk python -m app.selfcheck
    sudo docker compose exec pqsjekk python -m app.selfcheck --ssh <host>[:port]

Standardmålet er www.cloudflare.com:443 (offentlig, støtter X25519MLKEM768). Skannepolicyen
(SCAN_ALLOW / SCAN_ALLOW_DOMAINS / SCAN_MODE) gjelder også her; et mål som policyen avviser,
testes ikke. Skriv ut sertifikatutsteder, så du ser om en TLS-inspiserende proxy svarte i stedet for målet.
"""
from __future__ import annotations

import argparse
import sys

from .scanner import dnscheck, engine, ssh, tls

TLS_TARGET = ("www.cloudflare.com", 443)
OK, FAIL, SKIP = "OK  ", "FEIL", "HOPP"


def _allowed(host: str) -> tuple[bool, str, str | None]:
    ips = dnscheck.resolve_host(host)
    if not ips:
        return False, "navnet kunne ikke slås opp", None
    ok, why = engine.check_target(host, ips[0], engine.allowlist(), engine.allow_domains(), engine.scan_mode())
    return ok, why, ips[0]


def check_tls(host: str, port: int) -> bool:
    ok, why, ip = _allowed(host)
    if not ok:
        print(f"[{SKIP}] TLS {host}:{port} – avvist av skannepolicy: {why}")
        print("       Tillat midlertidig med SCAN_ALLOW_DOMAINS=cloudflare.com (eller SCAN_MODE=public) i .env.")
        return False
    r = tls.scan_tls(ip, port, sni=host, timeout=8)
    leaf = (r.get("chain") or [{}])[0]
    good = r.get("kex_state") == "hybrid" and r.get("kex_group") == "X25519MLKEM768"
    print(f"[{OK if good else FAIL}] TLS {host}:{port} ({ip}) – tilstand={r.get('kex_state')} gruppe={r.get('kex_group')}"
          f" TLS1.3={r.get('versions', {}).get('TLS 1.3')}")
    print(f"       sertifikat: {leaf.get('subject')}  utstedt av: {leaf.get('issuer')}")
    print("       Sjekk at utstederen er en offentlig CA. Står det en intern proxy-CA, svarte proxyen og ikke målet.")
    if r.get("errors"):
        print("       feil:", "; ".join(r["errors"][:3]))
    return good


def check_ssh(target: str) -> bool:
    host, _, port = target.partition(":")
    ok, why, ip = _allowed(host)
    if not ok:
        print(f"[{SKIP}] SSH {target} – avvist av skannepolicy: {why}")
        return False
    r = ssh.scan_ssh(ip, int(port or 22), timeout=8, hostkeys=False)
    good = r.get("kex_state") == "hybrid" and "mlkem768x25519-sha256" in (r.get("pq_kex") or [])
    print(f"[{OK if good else FAIL}] SSH {target} ({ip}) – banner={r.get('banner')!r}")
    print(f"       PQ-KEX tilbudt: {', '.join(r.get('pq_kex') or []) or 'ingen'}")
    if not good:
        print("       Forventet mlkem768x25519-sha256 (OpenSSH 9.9+/10). Eldre OpenSSH har bare sntrup761x25519.")
    return good


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m app.selfcheck", description=__doc__.split("\n\n")[0])
    ap.add_argument("--tls", default=f"{TLS_TARGET[0]}:{TLS_TARGET[1]}", help="TLS-mål host:port (standard Cloudflare)")
    ap.add_argument("--ssh", help="SSH-mål host[:port] med OpenSSH 10 (valgfritt)")
    a = ap.parse_args(argv)
    host, _, port = a.tls.partition(":")
    results = [check_tls(host, int(port or 443))]
    if a.ssh:
        results.append(check_ssh(a.ssh))
    print("\nResultat:", "alt OK" if all(results) else "se FEIL/HOPP over")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
