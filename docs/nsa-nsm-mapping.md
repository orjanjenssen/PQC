# NSA PP-26-4956 og NSM – kobling til PQ-sjekk

Kilde: NSA Cybersecurity Advisory PP-26-4956 «Immediate Actions to Push Toward Post-Quantum»
(desember 2026, ver. 1.0), og NSMs anbefaling om rask overgang til kvantesikker kryptografi.
Dokumentet viser hva PQ-sjekk dekker i dag og hvilke issues som tetter hullene.

## NSA – seks tiltak

| # | NSA-tiltak | PQ-sjekk i dag | Gap / issue |
|---|---|---|---|
| 1 | **Inventar** over hvor kryptografi brukes (TLS, IPsec, SSH, PKI, kodesignering, Wi-Fi, identitet). Registrer algoritmer, flagg kritiske/eksponerte systemer, lag produktliste med eiere | Aktiv skanning av TLS, SMTP, SSH, IKEv2, DNSSEC/DKIM. Kryptoinventar (seksjon 04), CSV/JSON | Gruppe for TLS 1.2-servere manglet: #1 (rettet). Eier, produkt og kritikalitet: #9. Kodesignering, Wi-Fi og identitet ses ikke fra nettet (seksjon 07) |
| 2 | **TLS 1.3** med godkjente profiler. PQC/hybrid der det finnes (RFC 10024), ellers sterkeste klassiske. Fjern svake kurver og DH-grupper (f.eks. IKE-gr. 22–24) | Hybrid-probe (X25519MLKEM768 m.fl.), versjonsprober SSLv3–TLS 1.3, funn F1/F7/F9 | Hvilke grupper serveren *godtar*: #8. IKE-gr. 22–24: #5. CNSA-profil: #7 |
| 3 | **PQC-CA-er og tillitsankre.** Røtter på RSA-3072 eller P-384 | Sertifikatkjede leses; RSA < 2048 og selvsignert flagges; ML-DSA gjenkjennes | RSA < 3072 / ikke-P-384 som CNSA-avvik: #7 |
| 4 | **Bytt sertifikater, PKI og kodesignering** | Sertifikatnøkkel, hash, levetid og utløp per tjeneste | Kodesignering er utenfor nettskanning (seksjon 07) |
| 5 | **Oppdater programvare og fastvare** for PQC; konfigurer til godkjent profil og ikke behold ikke-PQC-standarder | Funn med Cisco-CLI; leverandørgjenkjenning; tiltaksplan 30/90/365 | Krav om «required» i stedet for «optional»: står i 365-dagersplanen. CNSA-profil: #7 |
| 6 | **Ikke-oppgraderbare systemer:** mitigeringsplan (POA&M), isolering, live deteksjon av svak krypto | – | POA&M: #10. Live trafikk: #11 (diskusjon) |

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

## NSM

- NSM har fremskyndet anbefalingen: alle virksomheter bør **straks** starte arbeidet med å erstatte
  dagens kryptografi med kvantesikker kryptografi. Tidligere sikte var 2030, og NSM begrunner endringen
  med KI-utviklingen.
- NSM ser ingen umiddelbar trussel mot algoritmene som brukes i dag.
- Programvaresignering trekkes fram som særlig krevende.
- Et **nasjonalt veikart** er varslet. Når det kommer, oppdateres tidslinjen og prioriteringene: #12.
- Sekundærkilder beskriver NSMs linje som hybrid modus og inventar først. Det samsvarer med NSA steg 1–2.

Kilde: <https://nsm.no/aktuelt/nsm-anbefaler-en-rask-overgang-til-kvantesikker-kryptografi>.
Sammendraget bygger på søkeresultater; siden kunne ikke leses direkte fra utviklingsmiljøet.
Les originalen før dokumentet brukes i vedtak.

## Cisco-relevans

- **IKEv2/IPsec:** IOS XE 26.1+ `pqc mlkem768|mlkem1024 [optional]`. For CNSA 2.0: `mlkem1024`
  sammen med `group 20` (P-384). Verifiseres med testplanen (#2, #3).
- **PPK (RFC 8784)** på eldre IOS XE gir kvantesikker beskyttelse mot «høst nå» før ML-KEM er
  tilgjengelig. Proben må lære å se det (#4).
- **Svake grupper:** fjern `group 1 2 5 22 23 24` fra `crypto ikev2 proposal` (#5).
