# PQC
PQC-sjekker

## PQ-sjekk – on-prem Post-Quantum Readiness-skanner

Selvhostet, leverandørnøytral webapp som skanner nettsider, servere, nettverksutstyr, IoT/OT, VPN og andre
TLS-, SSH- og IKEv2-tjenester og viser hvilke som forhandler **hybrid post-kvante nøkkelutveksling**. Rapporten har
risikoscore over fem dimensjoner, funn med konfigurasjonseksempler for flere plattformer, risikomatrise,
kryptoinventar, CNSA-merke, systemregister med mitigeringsplan (POA&M) og tiltaksplan for 30/90/365 dager.
Valgfritt kan Zeek-logger vise hva klientene faktisk forhandler. Kjører kun internt; ingen data forlater serveren.
UI og rapport på norsk (bokmål) og engelsk.

### Hva sjekkes

| Kanal | Probe | PQ-kriterium |
|---|---|---|
| Web / admin / LDAPS / IMAPS (TLS) | Egenbygd ClientHello med X25519MLKEM768-key_share + versjonsprober SSLv3–TLS 1.3 + sertifikatkjede | Serveren velger `X25519MLKEM768`, `SecP256r1MLKEM768` eller `SecP384r1MLKEM1024` |
| STARTTLS: SMTP 25/587, IMAP 143, POP3 110, FTP 21, LDAP 389, XMPP 5222, PostgreSQL 5432, MySQL 3306, RDP 3389 | Protokollens egen oppgradering til TLS, deretter samme TLS-prober | Samme |
| IoT/OT, VoIP, administrasjon, databaser (TLS-porter) | Profiler: `iot` (MQTTS 8883, AMQPS 5671, OPC UA 4843 …), `voip` (SIP-TLS 5061), `mgmt` (NETCONF 830, Kubernetes 6443, gNMI 9339 …), `db`, `ldap`, `remote`, `file`, `dns` (DoT 853) | Samme |
| SSH | Leser serverens KEXINIT + vertsnøkler (paramiko, ingen innlogging) | `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384` (CNSA 2.0-nivå), `sntrup761x25519-sha512` |
| IKEv2 UDP/500 | IKE_SA_INIT med ADDKE1 = ML-KEM-768/1024 (RFC 9370) + klassisk fallback; COOKIE og INVALID_KE håndteres; egen probe for utdaterte DH-grupper 1/2/5 og RFC 5114-gruppene 22/23/24 (NSA PP-26-4956); `USE_PPK` (RFC 8784) | Responderen velger forslaget med ML-KEM. PPK vises som eget merke (senker «høst nå», teller ikke som hybrid) |
| DNS | DNSSEC-algoritmer, DKIM-nøkkelstørrelse (vanlige selektorer) | – |
| Observert trafikk (valgfritt) | Import av Zeek `ssl.log`/`ssh.log` – ingen pakker sendes | Andel klienter som faktisk forhandler hybrid |

Proben trenger **ikke** OpenSSL 3.5 på verten; ClientHello bygges i Python.

**Kartlegging av alle TLS-grupper** (valgfritt, «Flere mål og innstillinger»): én forbindelse per gruppe
(TLS 1.3: hybrid/ML-KEM, x25519/x448, P-256/384/521, ffdhe2048–4096; TLS 1.2: ECDHE-kurver).
TLS 1.3 sendes med tom `key_share`, så serveren svarer HelloRetryRequest for grupper den godtar.
Resultatet vises i detaljraden og i inventaret, og gir funnet «Hybrid PQ støttes, men er ikke foretrukket»
når serveren kan hybrid, men velger klassisk når klienten tilbyr begge (påvirker ikke scoren).
Gir rundt 20 ekstra forbindelser per TLS-tjeneste; `TLS_ENUM_GROUPS=auto` (standard) kjører den bare når skannet
har høyst `TLS_ENUM_MAX` (25) TLS-tjenester. `on` = alltid, `off` = aldri (kan da ikke slås på fra UI/API).
For TLS 1.2 mot servere med ECDSA-sertifikat må sertifikatets kurve også stå i listen (RFC 8422);
en gruppe regnes da bare som godtatt når ServerKeyExchange faktisk velger den, så kurver serveren
rangerer lavere enn sertifikatkurven kan mangle i TLS 1.2-listen.

### Deploy (Docker på en Linux-VM i serversonen)

```bash
# 1. Hent koden fra GitHub
ssh <bruker>@<vm>
sudo git clone https://github.com/orjanjenssen/PQC.git /opt/pqc
#   (eller med SSH-nøkkel: sudo git clone git@github.com:orjanjenssen/PQC.git /opt/pqc)
cd /opt/pqc

# 2. Konfigurer (.env committes aldri – den ligger bare på VM-en)
sudo cp .env.example .env
sudo chmod 600 .env
sudo nano .env        # SCAN_ALLOW, DNS_SERVERS, PQ_USER/PQ_PASS (valgfritt: TLS_ENUM_GROUPS, TRAFFIC_MAX_MB, TRAFFIC_CLIENTS)

# 3. Bygg og start
sudo docker compose up -d --build
sudo docker compose logs -f
# «port is already allocated»: sett PQ_PORT=<ledig port> i .env og kjør up -d på nytt

# 4. Test
curl -u pq:<passord> http://localhost:8080/healthz
```

Åpne `http://<vm>:8080` (eller porten i `PQ_PORT`). Legg den gjerne bak eksisterende reverse proxy/TLS.

**Brannmur:** VM-en må nå målene på portene i de valgte profilene (standard: TCP 22/25/443/465/587/993/995/4443/8443/9443
og UDP 500; flere med `iot`, `db`, `mgmt` osv. – se `PROFILES` i `app/scanner/engine.py`). Klientene trenger bare TCP 8080 (eller `PQ_PORT`) inn.

Hvis skanneren ikke når nett fra docker-bridgen: sett `network_mode: host` i
`docker-compose.yml` og fjern `ports`.

#### Oppdatering
```bash
cd /opt/pqc && sudo git pull --ff-only && sudo docker compose up -d --build
```

#### Uten Docker (systemd)
```bash
sudo apt install -y python3-venv
cd /opt/pqc && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
sudo mkdir -p /var/lib/pqsjekk
sudo tee /etc/systemd/system/pqsjekk.service >/dev/null <<'UNIT'
[Unit]
Description=PQ-sjekk
After=network-online.target
[Service]
WorkingDirectory=/opt/pqc
EnvironmentFile=/opt/pqc/.env
Environment=DATA_DIR=/var/lib/pqsjekk
ExecStart=/opt/pqc/.venv/bin/uvicorn app.main:app --host 0.0.0.0 --port 8080
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
sudo systemctl daemon-reload && sudo systemctl enable --now pqsjekk
```

### Bruk

Ett mål per linje: `example.com`, `10.20.30.0/27`, `sw-core01`, `host:22`,
`https://portal.intern:8443`, `ssh://host:2222`, `ike://vpn-hub:500`.
Domener med «Oppdag underdomener og MX» slås opp mot ordliste + MX via intern DNS.

Eksport: CSV, JSON, utskrift/PDF og **sak til valgt ITSM-system** (hovedsak + deloppgave per funn
med prioritet, frist og konfigurasjonseksempler), enten som tekst til utklippstavlen eller CSV for masseimport.

**Innstillinger** (lenke øverst til høyre, lagres i nettleseren): språk, saksystem og
standard skanneprofiler. Serverens standard settes med `DEFAULT_LANG` og `DEFAULT_ITSM` i `.env`.

**Språk:** én fil per språk i `app/locales/` (i dag `nb.json` og `en.json`). Et nytt språk (svensk, dansk, …)
legges til ved å kopiere en fil og oversette den. Delvis oversatte språk fungerer, fordi tekster som mangler,
hentes fra fallback-språket. Se [docs/sprak.md](docs/sprak.md).

| Saksystem (`system=`) | Tekstformat | CSV-import |
|---|---|---|
| `generic`, `footprints`, `topdesk`, `ivanti`, `freshservice`, `zendesk`, `otrs` | Ren tekst | Generisk (ref/parent/title/description/priority …) |
| `markdown`, `azure_devops`, `github`, `gitlab` | Markdown | Generisk |
| `jira` | Jira-wikimarkup | `Issue Id`/`Parent Id`, `Issue Type` Task/Sub-task, Priority Highest–Low |
| `servicenow` | Ren tekst | `short_description`, `description`, `impact`/`urgency` 1–3, `parent` |
| `bmc_helix` (Helix ITSM / Remedy) | Ren tekst | `Summary`, `Notes`, Impact «1-Extensive/Widespread»…, Urgency «1-Critical»… |

Prioritet: aktuell sårbarhet (høy) = 1, øvrige sårbarheter og høy overgangsrisiko = 2, annen
overgangsrisiko = 3, info = 4. Feltene kobles i importveiviseren til systemet; verktøyet lagrer ingen
legitimasjon og snakker ikke med ITSM-API-er. CSV-celler som starter med `= + - @` prefikses med `'`
(vern mot formel-injeksjon fra bannere/DNS-navn).

API: `/api/docs` (OpenAPI). `POST /api/scans`, `GET /api/scans/{id}?lang=nb|en`,
`/api/scans/{id}/services.csv?lang=`, `/api/scans/{id}/ticket?system=…&format=text|csv&lang=…`,
`/api/itsm`, `/export.json`. `/footprints.txt` er beholdt som alias for `ticket?system=footprints`.

### Bygg bak TLS-inspiserende proxy

Feiler `docker compose up --build` med `CERTIFICATE_VERIFY_FAILED` under `pip install`, inspiserer en proxy
TLS-trafikken. Gi bygget proxyens CA. Verifiseringen skrus aldri av, og CA-fila havner ikke i imaget
(BuildKit-secret):

```bash
cd /opt/pqc && sudo BUILD_CA_FILE=/etc/ssl/certs/<proxy-ca>.pem docker compose up -d --build
```

Uten `BUILD_CA_FILE` bygges imaget som vanlig.

### Demo (simulert nettverk)

For visning og opplæring uten å skanne ekte utstyr. Kjører i en egen container ved siden av produksjon:

```bash
cd /opt/pqc && sudo docker compose -f docker-compose.demo.yml up -d --build
```

Åpne `http://<vm>:8081` (bruker `demo`, passord `demo`; endre med `DEMO_PASS=... ` foran kommandoen).
Containeren starter 11 simulerte enheter på `127.0.10.11–21` (VPN-hub med ML-KEM i IKEv2, avdelingsruter
som godtar DH-gruppe 24, brannmur med TLS 1.0, svitsj med RSA-1024-vertsnøkkel, hybrid webportal, OpenSSH 10,
e-post med STARTTLS, PostgreSQL, MQTTS, LDAPS) og legger inn en ferdig skann. TLS-tjenestene bruker
containerens ekte OpenSSL 3.5, så hybrid-resultatene er ekte X25519MLKEM768-forhandlinger.

- Merket med et gult DEMO-banner. Egen port (8081), eget volum (`pqdemo`), eget image.
- Kan bare skanne `127.0.10.0/24` inne i egen container – ingen trafikk går ut.
- Fjern: `sudo docker compose -f docker-compose.demo.yml down -v`

### Selvtest mot ekte servere (fra VM-en)

Bekrefter at probene virker mot ekte stakker, uten pytest, inne i produksjonscontaineren:

```bash
sudo docker compose exec pqsjekk python -m app.selfcheck
sudo docker compose exec pqsjekk python -m app.selfcheck --ssh <host-med-openssh-10>:22
```

Forventet: `X25519MLKEM768` fra www.cloudflare.com og `mlkem768x25519-sha256` fra OpenSSH 10.
Skannepolicyen gjelder også selvtesten; i privat modus må `cloudflare.com` stå i `SCAN_ALLOW_DOMAINS`
(kan fjernes igjen etterpå). Se på «utstedt av»: står det en intern proxy-CA, svarte proxyen og ikke målet.

Har du ingen OpenSSH 10-server, kan du starte en midlertidig i Docker (Debian trixie har OpenSSH 10.0; ingen
brukere kan logge inn). Vertens IP må ligge i `SCAN_ALLOW`:

```bash
sudo docker run -d --name ssh10 -p 2222:22 debian:trixie sh -c "apt-get update && apt-get install -y openssh-server && mkdir -p /run/sshd && /usr/sbin/sshd -D"
sudo docker compose exec pqsjekk python -m app.selfcheck --ssh <vertens-ip>:2222
sudo docker rm -f ssh10
```

Verifisert (issue #6) fra et hjemmenett uten TLS-proxy: Cloudflare -> `X25519MLKEM768` (utsteder WE1) og
OpenSSH 10.0p2 -> `mlkem768x25519-sha256`.

### Tester

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/pytest                      # parsertester mot lokale stub-servere (ingen nett)
.venv/bin/pytest -m network -s        # mot www.cloudflare.com:443 (forvent X25519MLKEM768)
PQ_SSH_TARGET=<host>:22 .venv/bin/pytest -m network -s   # + OpenSSH 10 (mlkem768x25519-sha256)
```

Nettverkstestene skriver ut sertifikatutsteder. Står det en intern proxy-CA der,
svarte en TLS-inspiserende proxy, ikke målet.

### Systemregister og mitigeringsplan (POA&M)

Seksjon 04 har et **systemregister** per vert med det skanneren ikke kan se: produkt/modell/versjon (forslag fra
banner/Server-header), eier, kritikalitet, «data med langtidsbeskyttelse» og «internetteksponert» (automatisk fra
offentlig IP hvis ikke satt). Registeret lagres i SQLite og følger verten ved nye skann. Flaggede systemer
(høy/kritisk, langtidsbeskyttelse eller internetteksponert) sorteres først i tiltaksplanen. Scoren endres ikke.
Eksport: «Produktliste (CSV)» (`/api/scans/{id}/inventory.csv`).

En tjeneste kan merkes **«kan ikke utbedres nå»** i detaljraden (begrunnelse, vei videre: POA&M / utskifting /
isolering / akseptert risiko, kompenserende tiltak og milepæl). Listen vises i seksjon 06 og eksporteres som
`poam?format=csv` eller `poam?format=text&system=<saksystem>`. API: `GET /api/register`,
`PUT/DELETE /api/register/assets/{vert}` og `/api/register/mitigations/{vert}:{port}/{tcp|udp}`. Input valideres
(lengde, faste verdier, dato), og CSV-celler har formelvern.

### Observert trafikk (Zeek, valgfritt)

Skanningen viser hva en tjeneste *kan*. Zeek-logger viser hva klientene *faktisk* forhandler. I seksjon 03 kan du
laste opp `ssl.log` og/eller `ssh.log` (Zeek ASCII/TSV eller JSON, også `.log.gz`). Postene kobles til tjenestene
i skannet på IP og port. Det gir hybrid- og klassisk-andel, forhandlede grupper og versjoner, klientnett som forhandler
klassisk, og servere som bare finnes i trafikken (ikke i skannet). To funn kommer i tillegg, uten å endre scoren:
«klienter forhandler klassisk mot tjenester som kan hybrid» og «TLS 1.0/1.1 i faktisk bruk».

- Bare aggregater lagres (tabell `traffic`), aldri rålinjer. Klient-IP lagres som /24- eller /64-prefiks
  (`TRAFFIC_CLIENTS=prefix|full|none`). Data slettes med «Fjern trafikkdata» eller når skannet slettes.
- Grenser: `TRAFFIC_MAX_MB` (standard 100) for opplastet og utpakket størrelse, maks 5 000 servere per skann.
- Importen sender ingen pakker. Servere som bare finnes i loggene, skannes ikke.
- API: `POST /api/scans/{id}/traffic` (fila som rå kropp; flere filer legges sammen), `DELETE /api/scans/{id}/traffic`.
- Demoen importerer eksempellogger fra `demo/zeek/`.

### Kjent sårbarhet: NemesIIS (CVE-2026-142748)

Et eget **rådgivnings-funn** (påvirker ikke PQ-scoren) flagger tjenester som kjører IIS eller klassisk
ASP.NET, basert passivt på `Server`-, `X-AspNet-Version`- og `X-Powered-By`-headerne skanneren alt leser.
Det **sender ingen angrepsforespørsel** og påstår **ikke** at verten er sårbar – patchenivået er ikke synlig
fra nettet. CVE-2026-142748 «NemesIIS» er en kritisk forhåndsautentisert RCE (CVSS 9.8) i klassisk ASP.NET på
.NET Framework under IIS. Funnet peker til Microsofts .NET-oppdatering fra 8. desember 2026 (krever omstart),
midlertidige tiltak, og hva man gjør ved mistanke om kompromittering. Bare HTTPS-tjenester i skannet vurderes;
intern IIS som ikke er eksponert her, og ren HTTP (port 80), sees ikke.

### CNSA-samsvar

Hver tjeneste får et eget **CNSA-merke** (2.0 / 1.0 / ikke CNSA, `*` = delvis vurdert) med avviksliste i detaljraden,
et sammendragskort i rapporten, en kolonne i tjeneste-CSV-en og et funn på info-nivå. Merket påvirker **ikke** scoren –
det er for virksomheter som følger NSAs CNSA-krav. Regler og forbehold: [docs/nsa-nsm-mapping.md](docs/nsa-nsm-mapping.md).

### Score

0–100, 100 = høyest risiko. Lav 0–24, Middels 25–49, Forhøyet 50–69, Høy 70–100.

| Dimensjon | Vekt |
|---|---|
| Dagens kryptohygiene | 21 % |
| Høst nå, dekrypter senere (vektet: VPN > database > SSH/fjerntilgang > admin/katalog/IoT > VoIP/e-post > fil > DNS/web) | 40 % |
| Tillitsankre (PKI) | 13 % |
| Kryptosmidighet | 13 % |
| Leverandør og tredjepart | 13 % |

### Sikkerhet

- **Skannepolicy** (`.env`):
  - `SCAN_ALLOW`: nett som alltid kan skannes (standard RFC 1918 og IPv6 ULA `fc00::/7`). Loopback er ikke med som standard og må tillates eksplisitt.
  - `SCAN_ALLOW_DOMAINS`: offentlige domener (med underdomener) som kan skannes, f.eks. egne nettsider.
  - `SCAN_MODE=private` (standard) eller `public`. Offentlig modus tillater alle offentlige adresser og krever innlogging.
  - Loopback, link-local og sky-metadata (169.254.169.254), CGNAT, multicast og private nett avvises alltid hvis de ikke står i `SCAN_ALLOW`. Navn løses én gang, og probene går mot IP-en (vern mot DNS-rebinding).
- Basic auth via `PQ_USER`/`PQ_PASS`; CSP og nosniff-headere; containeren kjører som ikke-root.
- Ingen innlogging, ingen exploits. IKEv2-proben etterlater en halvåpen SA som responderen rydder bort.

### Begrensninger

- IKEv1 og leverandørspesifikke VPN-tunneler, WireGuard, RADIUS/TACACS+, MACsec og klientsiden kan ikke sees
  fra nettet – de listes i rapportens seksjon 07.
- IKEv2-ML-KEM-ID-ene (35/36/37) følger draft-ietf-ipsecme-ikev2-mlkem og er testet mot en
  simulert responder, ikke mot fysisk IOS XE 26.1. Verifiser første gang med
  `show crypto ikev2 sa detailed` på en boks med `pqc mlkem768`. Se testplanen i
  [`docs/testplan-ikev2-cisco.md`](docs/testplan-ikev2-cisco.md).
- Zeek-importen er testet mot logger skrevet etter Zeeks dokumenterte format, ikke mot en ekte Zeek-installasjon.
  Hybridgruppen kan stå som `X25519MLKEM768` eller `unknown-4588` i `curve` – begge gjenkjennes.
- Kobling mot NSA-advisory PP-26-4956, CNSA 2.0 og NSM: [`docs/nsa-nsm-mapping.md`](docs/nsa-nsm-mapping.md).
- NSMs liste over sårbare algoritmer og de fire migrasjonsstegene, koblet til det skanneren oppdager:
  [`docs/nsm-sarbare-algoritmer.md`](docs/nsm-sarbare-algoritmer.md).
