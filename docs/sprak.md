# Språk og oversettelse

PQ-sjekk har én språkfil per språk i `app/locales/`:

```
app/locales/
  nb.json   Norsk (bokmål) – referansespråk, alltid komplett
  en.json   English
  sv.json   (fremtidig) Svenska
  da.json   (fremtidig) Dansk
  …
```

Filene som ligger der, vises automatisk i språkvalget under **Innstillinger**. Ingen kodeendring trengs.

## Legge til et nytt språk

1. Kopier `en.json` (eller `nb.json`) til `<kode>.json`. Koden er en språkkode (BCP 47), f.eks. `sv`, `da`, `fi`, `de`, `se` (nordsamisk), `nn` (nynorsk).
2. Fyll inn `_meta`:
   ```json
   "_meta": { "name": "Svenska", "english_name": "Swedish", "locale": "sv-SE", "html_lang": "sv", "fallback": "en" }
   ```
   - `name`: navnet slik det vises i språkvalget, på eget språk.
   - `locale`: styrer dato- og tallformat i nettleseren.
   - `fallback`: språket som brukes for tekster som ikke er oversatt ennå. Til slutt faller alt tilbake på `nb`.
3. Oversett verdiene. **Ikke** endre nøklene eller `{plassholdere}` som `{n}` og `{name}`.
4. Slett gjerne tekster du ikke har oversatt ennå. De hentes da fra fallback-språket, så et delvis oversatt språk kan tas i bruk med en gang. Språkvalget viser hvor komplett det er (f.eks. «Svenska (40 %)»).
5. Kontroller filen:
   ```bash
   python -m app.i18n           # status for alle språk
   python -m app.i18n sv        # nøkler som mangler i sv
   pytest tests/test_i18n.py    # gyldig JSON, ingen ukjente nøkler, like plassholdere
   ```

## Seksjoner i språkfilen

| Seksjon | Innhold |
|---|---|
| `ui` | Alle tekster i nettleseren. Noen inneholder statisk HTML (`<b>`, `<br>`, `<span class="mono">`); behold taggene. |
| `report` | Dimensjoner, risikobånd, offisielle frister, grunnplan for 30/90/365 dager og «ikke verifiserbart». |
| `findings` | Tittel, beskrivelse og tiltak per funn. Konfigurasjonseksemplene er kode og oversettes ikke (de ligger i `app/scanner/findings.py`). |
| `itsm` | Tekster i saker som eksporteres til ITSM-systemet. |
| `csv` | Kolonnenavn i CSV-eksporten. |

## Drift

- `DEFAULT_LANG` i `.env` velger standardspråket for alle brukere. Hver bruker kan overstyre det i Innstillinger.
- `LANGS` i `.env` (valgfri) begrenser hvilke språk som tilbys, f.eks. `LANGS=nb,en,sv`. `nb` er alltid med.
- Språkfilene leses ved oppstart. Etter at en fil er lagt til eller endret, start containeren på nytt:
  `sudo docker compose up -d --build`.
- Analysen lagres på `DEFAULT_LANG` og regnes om fra rådata når en rapport åpnes på et annet språk, så gamle skann kan også vises på nye språk.

## Sikkerhet

- Språkkoden valideres mot mønsteret `^[a-z]{2,3}(-[A-Za-z0-9]{2,8})?$` og mot filene som finnes. Det hindrer stiinjeksjon via `?lang=`.
- UI-tekster settes inn som HTML og må derfor komme fra en betrodd kilde (repoet). Data fra skann escapes alltid med `esc()` i `app.js`.
