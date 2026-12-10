# CLAUDE.md – PQ-sjekk

Selvhostet, leverandørnøytral Post-Quantum Readiness-skanner for alle virksomheter.
Skanner nettsider, servere, nettverksutstyr, IoT/OT, VPN og andre TLS/SSH/IKEv2-tjenester
og viser hvilke som forhandler hybrid post-kvante nøkkelutveksling.
UI og rapport på norsk (bokmål, standard) og engelsk. Ingen organisasjons- eller
leverandørspesifikke referanser i kode eller tekster.

## Prioriteringer (eierens krav)
1. **Sikkerhet først**, deretter funksjonalitet, deretter design.
2. Ikke fjern eller lås eksisterende funksjonalitet uten at det er bedt om.
3. Implementer direkte; ta alltid med deploy-kommandoer når noe endres.
4. Ikke hopp over steg eller gjør stille antakelser – si fra hvis noe er uklart.

## Arkitektur
```
app/
  main.py              FastAPI: REST-API, SQLite (/data/pqsjekk.db: scans, assets, mitigations, traffic), bakgrunnstråder, basic auth, CSP
  scanner/
    engine.py          Mål -> tjenester (allowlist SCAN_ALLOW, portprofiler, discovery) -> prober
    tls.py             Egenbygd ClientHello (X25519MLKEM768 m.fl.), versjonsprober, sertkjede via ssl,
                       valgfri gruppekartlegging (accepted_groups, TLS_ENUM_GROUPS=auto|on|off, issue #8)
    ssh.py             Leser KEXINIT etter banner; vertsnøkler via paramiko (ingen innlogging)
    ike.py             IKEv2 IKE_SA_INIT med ADDKE1=ML-KEM (RFC 9370), COOKIE/INVALID_KE, svak-gruppe-probe,
                       USE_PPK (RFC 8784) -> ppk-felt (issue #4)
    dnscheck.py        Underdomene-ordliste, MX, DNSSEC-algoritmer, DKIM-nøkkelstørrelse
    cnsa.py            CNSA 2.0/1.0-samsvar per tjeneste (eget merke, påvirker ikke score, issue #7)
    scoring.py         5 dimensjoner (vekter 21/40/13/13/13), matrise, inventar, 30/90/365-plan (nb/en)
    findings.py        Funn: tekster nb/en + konfigurasjonseksempler for flere plattformer
    vendors.py         Leverandørnøytral gjenkjenning (banner, Server-header, sertifikat)
    util.py            Socket-hjelpere, STARTTLS (SMTP, IMAP, POP3, FTP, LDAP, XMPP, PostgreSQL, MySQL, RDP)
  selfcheck.py         `python -m app.selfcheck`: verifiser probene mot ekte servere fra VM-en (respekterer policy)
  i18n.py              Språkfiler: oppdager app/locales/*.json, fallback-kjede, validerer språkkode
  locales/             nb.json (referanse), en.json – én fil per språk (ui, report, findings, itsm, csv). Se docs/sprak.md
  register.py          Systemregister (#9: eier/kritikalitet/produkt per vert) og POA&M (#10), eksport inventory.csv/poam
  traffic.py           Import av Zeek ssl.log/ssh.log (TSV/JSON/gzip) -> aggregater per tjeneste (issue #11), påvirker ikke score
  itsm.py              Sakseksport for 14 ITSM-systemer (tekst/Markdown/Jira + CSV-import), CSV-formelvern
  static/              index.html + app.css + app.js (tekster hentes fra /api/i18n/<språk>) (vanilla JS/SVG, ingen CDN – CSP: script-src 'self', ingen inline JS)
demo/                  Demo-lab (lab.py: 11 simulerte enheter på 127.0.10.x, ekte OpenSSL 3.5 for TLS) + Dockerfile/entrypoint;
                       startes med docker-compose.demo.yml (port 8081, eget volum, SCAN_ALLOW=127.0.10.0/24, DEMO-banner)
tests/                 pytest: parsere + prober mot lokale stub-servere; test_network.py kun med -m network
Dockerfile, docker-compose.yml, .env.example, requirements.txt, requirements-dev.txt, pytest.ini, README.md
```

### Nøkkelbeslutninger
- ClientHello bygges i Python slik at verten ikke trenger OpenSSL 3.5. Proben stopper etter
  ServerHello/HRR; valgt `key_share`-gruppe avgjør hybrid/klassisk.
- ML-KEM-768 encapsulation key genereres med gyldige koeffisienter (< q) så servere som gjør
  FIPS 203-modulus-sjekk ikke avviser.
- IKEv2 svak-probe: gruppe 1/2/5 og RFC 5114-gruppe 22–24 (`ike.WEAK_GROUPS`). For 22–24 sendes ekte g^x mod p
  (parametre fra OpenSSL dh_rfc5114, kontrollert matematisk) så respondere med RFC 6989-sjekk ikke avviser.
- IKEv2 ML-KEM transform-ID-er: 35/36/37 = ML-KEM-512/768/1024 (draft-ietf-ipsecme-ikev2-mlkem), transform-type 6 = ADDKE1.
- Score: 0–100, 100 = høyest risiko. Bånd: Lav 0–24, Middels 25–49, Forhøyet 50–69, Høy 70–100.
- All HTML fra serverdata escapes med `esc()` i app.js. Behold det. Tekster i i18n.js er statiske og kan inneholde HTML;
  verdier som settes inn i `t(key, vars)` må escapes av kalleren.
- Språk: ingen tekster hardkodes i Python eller JS. Alle tekster ligger i `app/locales/<kode>.json`; nb er referanse.
  Nye tekster legges i nb.json og en.json (tests/test_i18n.py feiler ellers). Nye språk = ny fil, delvis oversatt er ok
  (fallback). Analysen lagres på `DEFAULT_LANG` og regnes på nytt fra rådata ved `?lang=`.

## Status
Testet i utviklingsmiljø:
- TLS mot OpenSSL 3.0 s_server (RSA-1024/SHA-1/TLS 1.0, RSA-2048 TLS 1.2/1.3) og en stub som svarer X25519MLKEM768.
- SSH mot OpenSSH 9.6 (sntrup761x25519 gjenkjent som hybrid).
- IKEv2 mot simulert responder (cookie, INVALID_KE, ADDKE ML-KEM-768); pakken validert med scapy.
- API, basic auth, skannepolicy, ITSM-sak (14 systemer, tekst + CSV)/CSV/JSON-eksport, UI på nb/en med innstillinger (Playwright, ingen konsollfeil).
- `docker build` (python:3.13-slim, Docker 29.9 / Compose v5.7): bygger uten endringer i Dockerfile.
  Container kjører som uid 10001 (pq), HEALTHCHECK = healthy, /healthz uten auth, /api/* gir 401 uten auth.
  `docker compose config` validerer. NB: bak TLS-inspiserende proxy feiler `pip install` med
  CERTIFICATE_VERIFY_FAILED – bruk `BUILD_CA_FILE=/sti/ca.pem docker compose build` (valgfri BuildKit-secret `ca`,
  issue #13; testet med og uten fil). Ikke skru av verifisering.
- TLS-probe mot www.cloudflare.com:443 fra containeren (SCAN_ALLOW=0.0.0.0/0 kun i testcontaineren):
  ServerHello med X25519MLKEM768, TLS 1.3, `kex_state=hybrid`; full API-skann -> score 9 (Lav), CSV ok.
  **Forbehold:** testmiljøets egress-gateway terminerer TLS (sertkjeden var utstedt av «Egress Gateway CA»),
  så svaret kom fra gatewayens TLS-stakk, ikke Cloudflare. Det bekrefter at ClientHello/ServerHello-parsing
  fungerer mot en ekte hybrid-stakk. Gjentatt uten proxy, se neste punkt.
- **Verifisert på ekte maskinvare (issue #6, NAS x86_64, Docker 28.1 / Compose v2.35, hjemmenett uten TLS-proxy):**
  `python -m app.selfcheck` mot www.cloudflare.com:443 -> `kex_state=hybrid`, gruppe X25519MLKEM768, TLS 1.3,
  sertifikat utstedt av WE1 (offentlig CA). `--ssh` mot OpenSSH_10.0p2 (Debian trixie-container) -> hybrid,
  mlkem768x25519-sha256. Byggingen gikk uten `BUILD_CA_FILE`. Vertsport via `PQ_PORT` (8080 var opptatt).

- Produksjonsimaget (python:3.13-slim / Debian trixie) har OpenSSL 3.5.9.
- Demo-lab i container: 19 tjenester, score 48, hybrid via ekte OpenSSL 3.5, IKEv2 gr. 24-funn, PPK på rtr-branch02,
  TLS-gruppekartlegging og CNSA-merke, ingen konsollfeil.

**Ikke testet:**
- Ekte IOS XE 26.1 med `pqc mlkem768` (TLS, SSH og IKEv2; issue #2/#3).
- SMTP STARTTLS mot ekte e-postserver, DNSSEC/DKIM mot ekte soner.
- Zeek-import mot logger fra en ekte Zeek-installasjon (testdata er skrevet etter Zeeks dokumenterte format).
  Spesielt: hvilket navn Zeek-versjonen gir hybridgruppen i `curve` (navn eller `unknown-4588` – begge håndteres).

## Neste steg (forslag)
1. Bruk det **eksisterende** GitHub-repoet `PQC` (ikke opprett nytt). Klon det, sjekk hva som
   ligger der fra før, og flett inn denne koden uten å overskrive eksisterende filer uten å spørre.
   Commit og push til standardgrenen.
2. Kjør `docker build` og fiks eventuelle feil.
3. ~~Test mot en offentlig hybrid-server og OpenSSH 10~~ – gjort (#6): X25519MLKEM768 fra Cloudflare og mlkem768x25519-sha256 fra OpenSSH 10.0.
4. ~~pytest-tester for parserne~~ – gjort: `tests/` (273 tester, lokale TCP/UDP-stubber og ekte lokale TLS-servere, STARTTLS, policy, ITSM, i18n). `pytest -m network` for ekte servere.
5. Verifiser IKEv2-proben mot en IOS XE 26.1-ruter med `pqc mlkem768 optional`, sammenlign med `show crypto ikev2 sa detailed`.
   Testplan: `docs/testplan-ikev2-cisco.md` (T01–T20, rutere og svitsjer).

## Kjøre lokalt
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
SCAN_ALLOW=10.0.0.0/8,127.0.0.0/8 DATA_DIR=./data .venv/bin/uvicorn app.main:app --reload --port 8080
```

## Deploy
Repo: https://github.com/orjanjenssen/PQC (standardgren `main`). VM-sti: `/opt/pqc`.
```bash
sudo git clone https://github.com/orjanjenssen/PQC.git /opt/pqc
cd /opt/pqc && sudo cp .env.example .env && sudo chmod 600 .env && sudo nano .env   # SCAN_ALLOW, DNS_SERVERS, PQ_USER/PQ_PASS
sudo docker compose up -d --build
curl -u pq:<passord> http://localhost:8080/healthz
```
Oppdatering: `cd /opt/pqc && sudo git pull --ff-only && sudo docker compose up -d --build`

## Ikke gjør
- Ikke commit `.env`.
- Ikke sett `SCAN_ALLOW=0.0.0.0/0` i produksjon (det åpner også interne nett og metadata-adresser). Bruk `SCAN_MODE=public` eller `SCAN_ALLOW_DOMAINS` for offentlige mål.
- Ikke svekk `engine.check_target()` (SSRF-vern) eller kravet om innlogging i offentlig modus.
- Ikke legg inn eksterne CDN-er eller inline-script (bryter CSP og on-prem-kravet).
