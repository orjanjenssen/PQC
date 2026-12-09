# PQC
PQC-sjekker

## PQ-sjekk – on-prem Post-Quantum Readiness-skanner

Webapp som skanner egne servere, Cisco-bokser og VPN-er og viser hvilke som
forhandler **hybrid post-kvante nøkkelutveksling** – med risikoscore over fem
dimensjoner, funn med Cisco-kommandoer, risikomatrise, kryptoinventar og
tiltaksplan for 30/90/365 dager. Kjører kun internt; ingen data forlater serveren.

### Hva sjekkes

| Kanal | Probe | PQ-kriterium |
|---|---|---|
| Web / admin / LDAPS / IMAPS (TLS) | Egenbygd ClientHello med X25519MLKEM768-key_share + versjonsprober SSLv3–TLS 1.3 + sertifikatkjede | Serveren velger `X25519MLKEM768`, `SecP256r1MLKEM768` eller `SecP384r1MLKEM1024` |
| STARTTLS: SMTP 25/587, IMAP 143, POP3 110, FTP 21, LDAP 389, XMPP 5222, PostgreSQL 5432, MySQL 3306, RDP 3389 | Protokollens egen oppgradering til TLS, deretter samme TLS-prober | Samme |
| IoT/OT, VoIP, administrasjon, databaser (TLS-porter) | Profiler: `iot` (MQTTS 8883, AMQPS 5671, OPC UA 4843 …), `voip` (SIP-TLS 5061), `mgmt` (NETCONF 830, Kubernetes 6443, gNMI 9339 …), `db`, `ldap`, `remote`, `file`, `dns` (DoT 853) | Samme |
| SSH | Leser serverens KEXINIT + vertsnøkler (paramiko, ingen innlogging) | `mlkem768x25519-sha256`, `mlkem768nistp256`, `mlkem1024nistp384`, `sntrup761x25519` |
| IKEv2 UDP/500 | IKE_SA_INIT med ADDKE1 = ML-KEM-768/1024 (RFC 9370) + klassisk fallback; COOKIE og INVALID_KE håndteres; egen probe for DH-gr. 1/2/5 | Responderen velger forslaget med ML-KEM |
| DNS | DNSSEC-algoritmer, DKIM-nøkkelstørrelse (vanlige selektorer) | – |

Proben trenger **ikke** OpenSSL 3.5 på verten; ClientHello bygges i Python.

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
sudo nano .env        # SCAN_ALLOW, DNS_SERVERS, PQ_USER/PQ_PASS

# 3. Bygg og start
sudo docker compose up -d --build
sudo docker compose logs -f

# 4. Test
curl -u pq:<passord> http://localhost:8080/healthz
```

Åpne `http://<vm>:8080`. Legg den gjerne bak eksisterende reverse proxy/TLS.

**Brannmur:** VM-en må nå målene på portene i de valgte profilene (standard: TCP 22/25/443/465/587/993/995/4443/8443/9443
og UDP 500; flere med `iot`, `db`, `mgmt` osv. – se `PROFILES` i `app/scanner/engine.py`). Klientene trenger bare TCP 8080 inn.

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

Eksport: CSV, JSON, utskrift/PDF og **Kopier som Footprints-sak** (hovedsak +
deloppgave per funn med frist og Cisco-eksempel).

API: `/api/docs` (OpenAPI). `POST /api/scans`, `GET /api/scans/{id}`,
`/api/scans/{id}/services.csv`, `/footprints.txt`, `/export.json`.

### Tester

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
.venv/bin/pytest                      # parsertester mot lokale stub-servere (ingen nett)
.venv/bin/pytest -m network -s        # mot www.cloudflare.com:443 (forvent X25519MLKEM768)
PQ_SSH_TARGET=<host>:22 .venv/bin/pytest -m network -s   # + OpenSSH 10 (mlkem768x25519-sha256)
```

Nettverkstestene skriver ut sertifikatutsteder. Står det en intern proxy-CA der,
svarte en TLS-inspiserende proxy, ikke målet.

### Score

0–100, 100 = høyest risiko. Lav 0–24, Middels 25–49, Forhøyet 50–69, Høy 70–100.

| Dimensjon | Vekt |
|---|---|
| Dagens kryptohygiene | 21 % |
| Høst nå, dekrypter senere (vektet: VPN > SSH > admin/LDAPS > e-post > web) | 40 % |
| Tillitsankre (PKI) | 13 % |
| Kryptosmidighet | 13 % |
| Leverandør og tredjepart | 13 % |

### Sikkerhet

- **Skannepolicy** (`.env`):
  - `SCAN_ALLOW`: nett som alltid kan skannes (standard RFC 1918).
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
- Kobling mot NSA-advisory PP-26-4956, CNSA 2.0 og NSM: [`docs/nsa-nsm-mapping.md`](docs/nsa-nsm-mapping.md).
