# NSA PP-26-4956 og NSM – kobling til PQ-sjekk

Kilde: NSA Cybersecurity Advisory PP-26-4956 «Immediate Actions to Push Toward Post-Quantum»
(desember 2026, ver. 1.0), og NSMs anbefaling om rask overgang til kvantesikker kryptografi.
Dokumentet viser hva PQ-sjekk dekker i dag og hvilke issues som tetter hullene.

## NSA – seks tiltak

| # | NSA-tiltak | PQ-sjekk i dag | Gap / issue |
|---|---|---|---|
| 1 | **Inventar** over hvor kryptografi brukes (TLS, IPsec, SSH, PKI, kodesignering, Wi-Fi, identitet). Registrer algoritmer, flagg kritiske/eksponerte systemer, lag produktliste med eiere | Aktiv skanning av TLS, SMTP, SSH, IKEv2, DNSSEC/DKIM. Kryptoinventar (seksjon 04), CSV/JSON. Systemregister per vert (produkt, eier, kritikalitet, langtidsbeskyttelse, internetteksponert) og produktliste `inventory.csv` (#9) | Gruppe for TLS 1.2-servere manglet: #1 (rettet). Kodesignering, Wi-Fi og identitet ses ikke fra nettet (seksjon 07) |
| 2 | **TLS 1.3** med godkjente profiler. PQC/hybrid der det finnes (RFC 10024), ellers sterkeste klassiske. Fjern svake kurver og DH-grupper (f.eks. IKE-gr. 22–24) | Hybrid-probe (X25519MLKEM768 m.fl.), versjonsprober SSLv3–TLS 1.3, funn F1/F7/F9 | Hvilke grupper serveren *godtar*: #8. IKE-gr. 22–24: #5. CNSA-profil: #7 |
| 3 | **PQC-CA-er og tillitsankre.** Røtter på RSA-3072 eller P-384 | Sertifikatkjede leses; RSA < 2048 og selvsignert flagges; ML-DSA gjenkjennes | RSA < 3072 / ikke-P-384 som CNSA-avvik: #7 |
| 4 | **Bytt sertifikater, PKI og kodesignering** | Sertifikatnøkkel, hash, levetid og utløp per tjeneste | Kodesignering er utenfor nettskanning (seksjon 07) |
| 5 | **Oppdater programvare og fastvare** for PQC; konfigurer til godkjent profil og ikke behold ikke-PQC-standarder | Funn med Cisco-CLI; leverandørgjenkjenning; tiltaksplan 30/90/365 | Krav om «required» i stedet for «optional»: står i 365-dagersplanen. CNSA-profil: #7 |
| 6 | **Ikke-oppgraderbare systemer:** mitigeringsplan (POA&M), isolering, live deteksjon av svak krypto | Tjenester merkes «kan ikke utbedres nå» med begrunnelse, vei videre, kompenserende tiltak og milepæl; POA&M som CSV og tekst i valgt saksystemformat (#10) | Observert trafikk via import av Zeek ssl.log/ssh.log (#11). Passiv sensor på SPAN-port er ikke laget |

### CNSA 2.0 og CNSA 1.0 (vedlegg i advisoryen)

| Funksjon | CNSA 2.0 | CNSA 1.0 |
|---|---|---|
| Nøkkelutveksling | ML-KEM-1024 | ECDH P-384, DH ≥ 3072, RSA ≥ 3072 |
| Signatur | ML-DSA-87 (LMS/XMSS for fastvare) | ECDSA P-384, RSA ≥ 3072 |
| Hash | SHA-384/512 | SHA-384 |
| Symmetrisk | AES-256 | AES-256 |

Merk: `X25519MLKEM768` (det Cloudflare, nettlesere og IOS XE `pqc mlkem768` bruker) er hybrid PQ,
men **ikke** CNSA 2.0, som krever ML-KEM-1024. Verktøyet brukes også utenfor amerikanske NSS-systemer, så CNSA
vises som et eget samsvarsmerke og påvirker ikke risikoscoren (#7).

**Slik vurderer verktøyet CNSA** (`app/scanner/cnsa.py`, merke per tjeneste + sammendragskort + funn på info-nivå):

- Nivå per algoritme: CNSA 2.0, kun CNSA 1.0 eller ikke CNSA. Tjenesten får laveste nivå blant algoritmene den bruker eller godtar.
- TLS: alle godtatte grupper når gruppekartlegging (#8) er på, ellers bare forhandlet gruppe (merket «delvis vurdert», `*`).
  CNSA 2.0: `MLKEM1024` eller `SecP384r1MLKEM1024` (hybrid der begge deler er godkjent – vår tolkning, sjekk mot egne krav),
  ML-DSA-87-sertifikat og bare TLS 1.3 (CNSA 2.0-profilen for TLS). CNSA 1.0 (RFC 9151): P-384/P-521, ffdhe3072/4096,
  DHE ≥ 3072, RSA-nøkkeltransport ≥ 3072, ECDSA P-384/P-521 eller RSA ≥ 3072, signatur med SHA-384/512,
  AES-256-GCM med SHA-384. P-521 er tatt med fordi advisoryens vedlegg nevner P-384/P-521.
- SSH (RFC 9212): alle *tilbudte* algoritmer må være godkjent: `mlkem1024nistp384-sha384` (2.0), `ecdh-sha2-nistp384/521`,
  DH-gruppe 15/16/18 med SHA-512, `ecdsa-sha2-nistp384/521`, `rsa-sha2-512` ≥ 3072 bit, `aes256-gcm`/`aes256-ctr`, `hmac-sha2-512`.
- IKEv2: valgt forslag (gr. 20/21/15/16, AES-256, PRF SHA-384/512; ML-KEM-1024 som ADDKE gir 2.0) og om svakt forslag godtas.
  Autentisering (IKE_AUTH) sees ikke, så IKEv2 er alltid «delvis vurdert».
- Det verktøyet ikke ser (klientsiden, firmware-signering med LMS/XMSS, andre chiffer enn de forhandlede) må vurderes separat.

## NSM

Kilde: NSM, «NSM anbefaler en rask overgang til kvantesikker kryptografi», publisert 03.12.2026,
oppdatert 04.12.2026 (tekst gjengitt fra saken brukeren limte inn). Se også den detaljerte koblingen i
[nsm-sarbare-algoritmer.md](nsm-sarbare-algoritmer.md).

- NSM anbefaler at **alle virksomheter umiddelbart begynner** å bytte ut dagens kryptoløsninger med
  kvantesikker kryptografi. Begrunnelsen er at KI-utviklingen går raskere enn ventet, så tiden til å
  migrere er «vesentlig kortere enn tidligere antatt» (NSM-direktør Arne Christian Haugstøyl).
- NSM vurderer at det **ikke er en umiddelbar trussel** mot algoritmene som er i alminnelig bruk i dag.
- NSM har hevet det **nasjonale cyberrisikonivået til HØYT**.
- **Programvaresignering** trekkes fram som særlig krevende: sårbare signaturalgoritmer gjør at man ikke
  kan stole på opprinnelsen til oppdateringer, og uten migrasjon i tide kan sårbarheten bli varig og kreve
  manuell utskifting av maskinvare.
- NSMs **fire steg**: (1) vurder risiko, (2) kartlegg egne systemer og kryptobruk (prioriter krypto som
  beskytter kritisk data/funksjon), (3) lag en strategi (prioriter kritiske systemer, vurder isolering),
  (4) gjennomfør migrasjonen. Kobling til verktøyet: se [nsm-sarbare-algoritmer.md](nsm-sarbare-algoritmer.md).
- Et **nasjonalt veikart** med anbefalte frister kommer «innen kort tid», i tråd med anbefalinger fra bl.a.
  amerikanske myndigheter og EU. Når det foreligger, oppdateres tidslinjen og prioriteringene: #12.
- NSMs liste over **sårbare algoritmer** (ECDH, MQV, ECDSA, DH, RSA, DSA) er koblet til det skanneren
  oppdager i [nsm-sarbare-algoritmer.md](nsm-sarbare-algoritmer.md).

Les originalene før dokumentet brukes i vedtak.

## Cisco-relevans

- **IKEv2/IPsec:** IOS XE 26.1+ `pqc mlkem768|mlkem1024 [optional]`. For CNSA 2.0: `mlkem1024`
  sammen med `group 20` (P-384). Verifiseres med testplanen (#2, #3).
- **PPK (RFC 8784)** på eldre IOS XE gir kvantesikker beskyttelse mot «høst nå» før ML-KEM er
  tilgjengelig. Proben sender `USE_PPK` og viser PPK som eget merke; det senker «høst nå»-dimensjonen, men teller ikke som hybrid (#4).
- **Svake grupper:** fjern `group 1 2 5 22 23 24` fra `crypto ikev2 proposal` (#5).
