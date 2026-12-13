# NSM – sårbare algoritmer og kvantemigrasjon

Kobling mellom NSMs materiale og det PQ-sjekk oppdager. Alt her er sitert fra NSM; teksten
gjengis som grunnlag, ikke som egne vurderinger. Les originalene før bruk i vedtak.

## Sårbare algoritmer (NSM)

Kilde: NSM, «Sårbare algoritmer». Publisert 10.10.2023, oppdatert 10.10.2023. Listen oppdateres av NSM.
Se også NSMs [Veileder for kvantemigrasjon](https://nsm.no/fagomrader/digital-sikkerhet/kryptosikkerhet/kvantemigrasjon/kvantemigrasjon-veileder/kvantemigrasjon/kvantemigrasjon-veileder).

NSMs utvalg av algoritmer som er i bruk i dag, men som vil være sårbare overfor kryptografisk
relevante kvantedatamaskiner (KRK), og hvordan PQ-sjekk ser dem:

| Algoritme | Funksjon | Spesifikasjon (NSM) | Hva PQ-sjekk ser |
|---|---|---|---|
| Elliptisk kurve Diffie-Hellman (ECDH) | Nøkkelutveksling | NIST SP 800-56A/B/C | TLS-grupper (`secp256r1`, `x25519`, `x448` …), SSH-KEX (`ecdh-sha2-*`, `curve25519-*`), IKEv2 gr. 19–21. Klassisk → «høst nå, dekrypter senere» |
| Menezes-Qu-Vanstone (MQV) | Nøkkelutveksling | NIST SP 800-56A/B/C | Brukes ikke i TLS/SSH/IKEv2-håndtrykkene verktøyet prober; ses ikke fra nettet (vurder i eget inventar) |
| Elliptisk kurve DSA (ECDSA) | Digital signatur | FIPS PUB 186-4 | Sertifikatnøkkel (`ECDSA P-256/384/521`) og SSH-vertsnøkkel (`ecdsa-sha2-*`) |
| Diffie-Hellman (DH) | Nøkkelutveksling | IETF RFC 3526 | TLS DHE (`ffdhe*`, `dh_bits`), SSH `diffie-hellman-group*`, IKEv2 gr. 1/2/5/14–18 og svak-probe for gr. 22–24 |
| RSA (signatur / nøkkeltransport) | Digital signatur / nøkkel | FIPS SP 800-56B Rev. 1 | Sertifikatnøkkel (`RSA-1024/2048/3072 …`), RSA-nøkkeltransport-chiffer, SSH `ssh-rsa`/`rsa-sha2-*`, DKIM-nøkkelstørrelse |
| Digital Signature Algorithm (DSA) | Digital signatur | FIPS PUB 186-4 | SSH `ssh-dss` (flagges som svak vertsnøkkel); DSA-sertifikat gjenkjennes i kjeden |
| Andre ikke-post-kvante asymmetriske | Øvrige asymmetriske | N/A | Ikke klassifisert. Alt som ikke er hybrid/ML-KEM/ML-DSA vises som klassisk eller «ikke verifiserbar» |

NSMs merknad til siste rad (sitert): «Virksomheter bør gå i dialog med leverandører og NSM dersom dere
tar i bruk algoritmer utenom de øvrige. Formålet er å vurdere om disse er sårbare overfor kryptografisk
relevante kvantedatamaskiner (KRK). NSM oppfordrer virksomheter til å inkludere algoritmer dersom de ikke
er sikre på at disse er kvanteresistente.»

Merk:
- **Symmetrisk krypto og hashing** (AES, SHA-2/3) står ikke på NSMs liste over sårbare asymmetriske
  algoritmer. Verktøyet skanner nøkkelutveksling og signatur, ikke selve datakrypteringen.
- At en algoritme er «sårbar» her betyr sårbar overfor en fremtidig KRK, altså «høst nå, dekrypter
  senere» for nøkkelutveksling og tap av tillit for signatur – ikke at den er knekt i dag (se NSMs vurdering under).
- **Signatur vs. nøkkelutveksling:** for signatur (ECDSA, RSA, DSA) er risikoen først og fremst fremtidig
  forfalskning, ikke retroaktiv dekryptering. NSM framhever programvaresignering som særlig krevende (under).

## NSMs anbefaling (desember 2026)

Kilde: NSM, «NSM anbefaler en rask overgang til kvantesikker kryptografi». Publisert 03.12.2026, oppdatert 04.12.2026.
Sitater og innhold er gjengitt fra saken brukeren limte inn.

- NSM anbefaler at **alle virksomheter umiddelbart begynner** å bytte ut dagens kryptoløsninger med
  kvantesikker kryptografi. Begrunnelsen er at KI-utviklingen går raskere enn ventet, slik at tiden til
  å migrere er «vesentlig kortere enn tidligere antatt» (NSM-direktør Arne Christian Haugstøyl).
- NSM vurderer at det **ikke er en umiddelbar trussel** mot algoritmene som er i alminnelig bruk i dag.
- NSA og NCSC UK har de siste dagene sterkt anbefalt umiddelbar innsats, med utgangspunkt i funn de
  fremste KI-modellene har gjort.
- NSM hevet det **nasjonale cyberrisikonivået til HØYT** (27.10.2026).
- **Programvaresignering** (signering/autentisering av programvare, f.eks. ved oppdatering) trekkes fram
  som spesielt utfordrende: sårbare signaturalgoritmer gjør at man ikke kan stole på opprinnelsen til
  oppdateringer, og uten migrasjon i tide kan sårbarheten bli varig og kreve manuell utskifting av maskinvare.
- Et **nasjonalt veikart** med anbefalte frister offentliggjøres «innen kort tid», i tråd med anbefalinger
  fra blant andre amerikanske myndigheter og EU. Når det kommer, oppdateres tidslinjen og prioriteringene (#12).

### NSMs fire steg for kvantemigrasjon – kobling til PQ-sjekk

| # | NSM-steg | Hva PQ-sjekk bidrar med |
|---|---|---|
| 1 | **Vurder risikoen for virksomheten** | Risikoscore over fem dimensjoner og risikomatrise (seksjon 01/03). Verktøyet kjenner ikke forretningsverdien – bruk systemregisteret (eier/kritikalitet/langtidsbeskyttelse) til å sette den |
| 2 | **Kartlegg egne systemer og bruk av kryptografi** – prioriter krypto som beskytter kritisk data og funksjon | Aktiv skanning (TLS/STARTTLS/SSH/IKEv2/DNSSEC/DKIM), kryptoinventar (seksjon 04), produktliste `inventory.csv`, systemregister per vert (#9). «Høst nå»-dimensjonen vekter kritiske kanaler (VPN/database/SSH) høyest |
| 3 | **Lag en strategi** – prioriter kritiske systemer, vurder å isolere systemer som er vanskelige å oppdatere | Tiltaksplan 30/90/365 (seksjon 06), «kan ikke utbedres nå» / POA&M med isolering som vei videre (#10) |
| 4 | **Gjennomfør migrasjonen** | Funn med konfigurasjonseksempler for flere plattformer; ny skanning bekrefter at hybrid/PQC er på plass; observert trafikk (Zeek) viser om klientene faktisk bruker PQ (#11) |

Stegene er NSMs; koblingen til høyre er hvordan dette verktøyet støtter dem, ikke en NSM-vurdering.

### NSMs oversiktsrapport over kryptografiske ressurser – kobling til inventaret

NSM anbefaler (steg 2) at virksomheten lager en oversiktsrapport over kryptografiske ressurser og
systemer. Innholdet NSM peker på, og hvor det hører hjemme i PQ-sjekk:

| NSM-punkt (per system) | Hvor i PQ-sjekk |
|---|---|
| Hvilke algoritmer og kryptografiske funksjoner som brukes, og nøkkellengder | Kryptoinventar (seksjon 04): grupper/chiffer/signatur/nøkkelstørrelse per tjeneste, fra aktiv skanning |
| Om kryptografien ligger lokalt, i sky eller hybrid | Systemregister per vert (#9): felt for plassering/eierskap settes manuelt – skanningen ser tjenesten, ikke driftsmodellen |
| Hvilke leverandører som er involvert | Leverandørnøytral gjenkjenning (banner/Server-header/sertifikat) + `inventory.csv`; bekreft og suppler i systemregisteret |
| Informasjonsverdi og hvor lenge informasjonen må beskyttes | Settes manuelt i systemregisteret (#9); «høst nå»-dimensjonen vekter kritiske kanaler, men kjenner ikke forretningsverdien |
| Avtaler og planlagt avviklingsdato for systemer/algoritmer | Systemregister (#9) og POA&M (#10): avviklingsdato/eier/tiltak per vert |

Punktene er NSMs; kartleggingen fra verktøyet dekker det som er synlig fra nettet, mens plassering,
informasjonsverdi, levetid og avtaler må fylles inn manuelt i systemregisteret.
