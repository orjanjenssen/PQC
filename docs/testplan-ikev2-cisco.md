# Testplan – IKEv2-proben mot Cisco IOS / IOS XE (rutere og svitsjer)

**Formål:** Bekrefte at PQ-sjekk (`app/scanner/ike.py`) klassifiserer Cisco-enheter riktig
(`hybrid` / `classical` / `unverifiable`, valgt DH-gruppe, ML-KEM-sett, svake grupper) og at proben
ikke skader enhetene. Planen dekker CLAUDE.md «Neste steg» punkt 5.

**Status:** Utkast. Linjer merket ⚠️ er hentet fra Cisco-dokumentasjon via søk og er ikke verifisert
på enhet. Kontroller dem mot release notes for imaget dere kjører før testen.

---

## 1. Omfang

| Klasse | Eksempler | Forventet IKEv2-støtte |
|---|---|---|
| R-A: IOS XE ≥ 26.1 router | Catalyst 8200/8300/8500, Cisco 8000 Secure Router | IKEv2 + ML-KEM (`pqc mlkem…`) ⚠️ |
| R-B: IOS XE IoT-router | IR1100/IR8140 | ML-KEM fra 26.2.1 ⚠️ |
| R-C: IOS XE 17.x router | ISR 1000/4000, C8000 på 17.x | IKEv2, kun klassisk (evt. PPK, RFC 8784) |
| R-D: Klassisk IOS 15.x | ISR G2 (1900/2900/3900) | IKEv2, klassisk, ofte svake grupper |
| S-A: Catalyst 9000 med IPsec | 9300X/9400/9500X/9600 på IOS XE 26.x | IPsec/IKEv2 på enkelte modeller; ML-KEM ⚠️ |
| S-B: Svitsj uten IPsec | 9200/9300 (ikke-X), 2960/3850 | Ingen IKEv2-terminering. UDP/500 skal være stengt |
| SD-WAN | cEdge i SD-WAN-modus | Utenfor omfang (IKEv2 styres av vManage/Catalyst SD-WAN Manager) |

Utenfor omfang: IKEv1, andre leverandørers VPN (egne testplaner), klient-VPN (AnyConnect/Secure Client), GETVPN/GDOI.

## 2. Forutsetninger og sikkerhet

1. **Godkjenning:** Endringssak i virksomhetens ITSM-system per enhet/testvindu. Skann bare egne enheter.
2. **Lab først:** Klasse R-A og S-A testes i lab før produksjon. I produksjon kjøres kun lesende skann
   (ingen konfig-endring), helst i servicevindu for VPN-huber.
3. **SCAN_ALLOW:** Legg kun testenhetenes IP-er/nett til i `.env` på VM-en. **Ikke** `0.0.0.0/0`.
4. **Nett:** Skanner-VM må nå enheten på **UDP/500**. Sjekk ACL, CoPP og ZBFW (`self`-sone).
   Proben bruker ikke UDP/4500.
5. **Hva proben gjør:** Sender IKE_SA_INIT (ingen autentisering). Enheten oppretter en halvåpen SA
   (IN-NEG) som slettes etter timeout. Per skann: én hovedprobe (+ cookie/INVALID_KE-runder) og én
   svak-gruppe-probe, maks ca. 8 pakker.
6. **Beskyttelse på enheten:** Behold `crypto ikev2 cookie-challenge <n>` og
   `crypto ikev2 limit max-in-negotiation-sa <n>` hvis de er satt. Proben håndterer COOKIE.
7. **Debug:** Kun med betingelse på skanner-IP, og alltid `undebug all` etterpå.
   ```
   debug crypto condition peer ipv4 <skanner-ip>
   debug crypto ikev2
   debug crypto ikev2 packet
   ```

## 3. Lab-oppsett

```
[PQ-sjekk VM] ──UDP/500──▶ [DUT: ruter/svitsj]  ◀──IKEv2-tunnel──▶ [Referanse-peer (R-A, 26.x)]
```

Referanse-peeren brukes til å se hva DUT **faktisk** forhandler i en ekte tunnel. Proben fullfører aldri
IKE_AUTH, så `show crypto ikev2 sa detailed` viser ingen ferdig SA for selve proben. Sammenlign derfor
probe-resultatet med (a) konfigurert proposal, (b) en ekte tunnel mot referanse-peeren og (c) debug av
probens IKE_SA_INIT.

Grunnkonfig på DUT (tilpass per test):
```
crypto ikev2 proposal PQ-TEST
 encryption aes-gcm-256
 prf sha512 sha384
 group 19 20
 pqc mlkem768 optional            ! ⚠️ IOS XE 26.1+; varieres per test
!
crypto ikev2 policy PQ-TEST
 match address local <DUT-ip>
 proposal PQ-TEST
```
Etter hver endring: `clear crypto ikev2 sa` (eller `clear crypto session`) slik at nye forhandlinger
bruker ny proposal.

## 4. Kjøre en test

**Fra VM-en (API):**
```bash
curl -s -u pq:<passord> -H 'content-type: application/json' \
  -d '{"targets":"ike://<DUT-ip>:500","profiles":["vpn"],"discover":false,"name":"IKE-T01"}' \
  http://localhost:8080/api/scans
```
```bash
curl -s -u pq:<passord> http://localhost:8080/api/scans/<id> | python3 -m json.tool > IKE-T01.json
```
Felter å notere fra tjenesten (`result.services[]`): `kex_state`, `kex_group`, `chosen.{encr,prf,integ,dh,addke}`,
`weak_accepted`, `notifies`, `fragmentation`, `intermediate`, `errors`.

**Pakkefangst (valgfritt):**
```bash
sudo tcpdump -ni any udp port 500 -w IKE-T01.pcap
```
Wireshark: sjekk at svarets SA har Transform Type 6 (ADDKE1) med ID 35/36/37 når ML-KEM er valgt.

**På enheten:**
```
show crypto ikev2 sa detailed          ! ekte tunnel mot referanse-peer
show crypto ikev2 proposal
show crypto ikev2 policy
show crypto ikev2 stats
show logging | include IKEV2|CRYPTO
show processes cpu sorted | exclude 0.00
```
⚠️ For ekte tunnel med ML-KEM skal `show crypto ikev2 sa detailed` vise en linje om PQC-/tilleggs-
nøkkelutveksling (Cisco omtaler den som `PQC Key Exchange: ML-KEM-768`). Noter eksakt tekst i
resultatskjemaet. Den er ikke verifisert herfra.

## 5. Testtilfeller

Probens forslag (i rekkefølge): ① AES-GCM + DH {19,20,21,31,14} + ADDKE1 {ML-KEM-768, -1024, -512},
② AES-CBC/HMAC-SHA2 + samme, ③ ④ samme uten ADDKE. Deretter egen svak-probe med DH {2,5,1}.

| ID | Klasse | DUT-konfig (proposal) | Forventet resultat i PQ-sjekk |
|---|---|---|---|
| T01 | R-A | `group 19 20` + `pqc mlkem768 optional` | `hybrid`, `kex_group` = «ECP-256 (gr.19) + ML-KEM-768» |
| T02 | R-A | `pqc mlkem768` (påkrevd, uten `optional`) | `hybrid`, ML-KEM-768 |
| T03 | R-A | `pqc mlkem1024` | `hybrid`, ML-KEM-1024 |
| T04 | R-A/R-B | `pqc mlkem1024 mlkem768 mlkem512 optional` ⚠️ | `hybrid`. Noter hvilket sett DUT velger (initiator foreslår 768 først) |
| T05 | R-A | Ingen `pqc`-linje, `group 19 20` | `classical`, «ECP-256 (gr.19)». Sjekk at «smart defaults» ikke slår på ML-KEM ⚠️ |
| T06 | R-A | Kun `group 14` | INVALID_KE → proben bytter til 14 → `classical`, «MODP-2048 (gr.14)» |
| T07 | R-A | Kun `group 21` + `pqc mlkem1024` | `hybrid`, «ECP-521 (gr.21) + ML-KEM-1024» |
| T08 | R-A | `encryption aes-cbc-256` + `integrity sha256` + pqc | `hybrid` via forslag ② (`chosen.integ` satt) |
| T09 | R-A | `crypto ikev2 cookie-challenge 1` | COOKIE håndteres. Samme resultat som T01 |
| T10 | R-A | `crypto ikev2 fragmentation` av/på | `fragmentation` true/false stemmer med konfig |
| T11 | R-C | 17.x, klassisk `group 19 20` | `classical`. **Viktig:** enheten må ignorere ukjent transform type 6 og velge forslag ③/④, ikke svare INVALID_SYNTAX/NO_PROPOSAL |
| T12 | R-C | 17.x med PPK (`ppk manual id … key … [required]` i keyring) | `classical` + `ppk: true` (USE_PPK i svaret), PPK-merke i tabellen og funnet «IKEv2 med PPK». Kjør også uten `required` og med en peer uten PPK; noter om USE_PPK kommer i IKE_SA_INIT før profilen er valgt (se §7) |
| T13 | R-D | 15.x, default policy | `classical`. Noter `weak_accepted` hvis gr. 2/5 er med |
| T14 | R-C/R-D | Proposal med `group 2 5 14` | `weak_accepted.dh` = «MODP-1024 (gr.2)» → funn i rapporten |
| T15 | S-A | 9300X/9500X 26.x, som T01 | `hybrid` (hvis plattformen støtter ML-KEM ⚠️), ellers som T11 |
| T16 | S-B | Svitsj uten IKEv2 | `unverifiable`, «ingen svar på IKE_SA_INIT …». Ingen logg-/CPU-effekt |
| T17 | alle | ACL/CoPP blokkerer UDP/500 fra skanner | `unverifiable` (samme som T16). Bekreft treff i `show access-lists` |
| T18 | R-A | Policy matcher ikke DUT-adressen (`match address local` annen IP) | `unverifiable` med NO_PROPOSAL_CHOSEN i `errors` |
| T19 | alle | Skann samme enhet 5× på rad | Ingen gjenværende IN-NEG-SA etter timeout. `max-in-negotiation-sa` ikke nådd |
| T20 | — | Mål utenfor `SCAN_ALLOW` | Avvises i engine («utenfor SCAN_ALLOW»). Ingen pakker sendes (sjekk tcpdump) |

## 6. Akseptkriterier

- T01–T18: `kex_state` og `kex_group` stemmer med forventet. Ved avvik tas pcap og debug.
- For T01–T08 og T15: valgt ML-KEM-sett i proben = det referanse-tunnelen viser i `show crypto ikev2 sa detailed`.
- T11: ingen eldre enhet avviser hele IKE_SA_INIT på grunn av ADDKE-forslagene. Gjør en enhet det,
  er det et funn som må rettes i proben (f.eks. sende klassisk probe først).
- Ingen enhet får CPU-topp over 10 prosentpoeng, ingen krasj og ingen IKE-lockout av ekte peers.
- Halvåpne SA-er forsvinner av seg selv. Ingen `%CRYPTO`-feil utover forventet «no proposal»/«auth».

## 7. Kjente begrensninger

- **PPK (RFC 8784):** Proben sender `USE_PPK` (16435) i IKE_SA_INIT og setter `ppk: true` når responderen svarer med den.
  Fravær beviser ikke at PPK mangler: IKEv2-profilen (og dermed keyringen) velges ofte først i IKE_AUTH ut fra identitet,
  som proben ikke sender. Proben kan heller ikke se om PPK er `required` eller valgfri. T12 avklarer hvordan IOS XE oppfører seg.
- **ML-KEM-transform-ID-er** 35/36/37 (ADDKE1 = transform type 6) følger draft-ietf-ipsecme-ikev2-mlkem.
  T01–T04 bekrefter om Cisco bruker samme ID-er.
- Proben ser kun **responder**-rollen. Hva enheten foreslår som initiator mot andre peers ses bare i
  `show crypto ikev2 sa detailed`/konfig.
- Svitsjer uten IPsec gir `unverifiable`. Det betyr «ingen IKEv2 her», ikke «ukjent risiko». Sjekk at
  rapporten tolkes slik.

## 8. Resultatskjema

| ID | Enhet / modell | IOS(-XE)-versjon | DUT-konfig | PQ-sjekk `kex_state` / `kex_group` | `show crypto ikev2 sa detailed` (referanse) | OK/Avvik | Merknad |
|---|---|---|---|---|---|---|---|
| T01 | | | | | | | |
| … | | | | | | | |

## 9. Tilbakerulling

```
no crypto ikev2 proposal PQ-TEST
no crypto ikev2 policy PQ-TEST
no crypto ikev2 cookie-challenge
undebug all
clear crypto ikev2 sa
```
Fjern test-IP-ene fra `SCAN_ALLOW` i `.env` på VM-en og kjør `sudo docker compose up -d`.

## Kilder

- [Cisco IOS XE 26 – Configure IPsec (Catalyst 9000)](https://www.cisco.com/c/en/us/td/docs/switches/lan/c9000/security/ipsec/ipsec-configuration-guide/configure_ipsec.html)
- [PQC on Cisco 8000 Series Secure Routers for IKEv2](https://www.cisco.com/c/en/us/td/docs/routers/ios-xe/security-vpn/security-vpn/m-pqc-ikev2.html)
- [IR8140 – IKEv2 and IPsec PFS Post Quantum Cryptography](https://www.cisco.com/c/en/us/td/docs/IIOT/routers/IR8140/software/b_ir8100-config-guide/m-post-quantum-cryptography.html)
- [Cisco Blogs – Post-Quantum Key Exchange on Cisco Routers (IPsec Series, Part 9)](https://blogs.cisco.com/developer/post-quantum-key-exchange-on-cisco-routers-ipsec-series-part-9)
- [Cisco Blogs – Automating Post-Quantum IPsec (Part 12)](https://blogs.cisco.com/developer/automating-post-quantum-ipsec-on-cisco-routers-ipsec-series-part-12)
- RFC 7296 (IKEv2), RFC 9370 (Multiple Key Exchanges), RFC 9242 (IKE_INTERMEDIATE), RFC 8784 (PPK), draft-ietf-ipsecme-ikev2-mlkem
