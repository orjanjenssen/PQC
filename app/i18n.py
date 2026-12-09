"""Språkfiler: én JSON-fil per språk i app/locales/ (nb.json, en.json, sv.json, da.json …).

Nytt språk: kopier en eksisterende fil, oversett verdiene og sett `_meta`. Filer som finnes, blir
tilgjengelige automatisk (kan begrenses med LANGS i .env). Mangler en nøkkel, brukes språket i
`_meta.fallback`, og til slutt referansespråket (nb), slik at et delvis oversatt språk fungerer
fra dag 1. `python -m app.i18n` viser hvor komplett hvert språk er.

Seksjoner:
  _meta     name, english_name, locale (BCP 47, for dato/tall i UI), html_lang, fallback
  ui        tekster i nettleseren (kan inneholde statisk HTML; verdier i {plassholdere} escapes i app.js)
  report    dimensjoner, bånd, frister, grunnplan og «ikke verifiserbart» i rapporten
  findings  tittel/detalj/tiltak per funn-nøkkel
  itsm      tekster i sakseksport
  csv       kolonnenavn i CSV-eksport
"""
from __future__ import annotations

import json
import os
import re
from functools import lru_cache
from pathlib import Path

DIR = Path(os.environ.get("LOCALES_DIR", Path(__file__).parent / "locales"))
REFERENCE = "nb"
CODE_RE = re.compile(r"^[a-z]{2,3}(-[A-Za-z0-9]{2,8})?$")  # nb, en, sv, da, fi, se (nordsamisk), en-US …


def _code_ok(code: str) -> bool:
    return bool(code) and bool(CODE_RE.match(code))


@lru_cache(maxsize=None)
def _raw(code: str) -> dict:
    if not _code_ok(code):  # hindrer stiinjeksjon via ?lang=
        raise KeyError(code)
    p = DIR / f"{code}.json"
    if not p.is_file():
        raise KeyError(code)
    with p.open(encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"{p}: forventet et JSON-objekt")
    return data


def available() -> list[str]:
    """Språk som finnes som fil (referansespråket først), eventuelt begrenset av LANGS."""
    found = sorted(p.stem for p in DIR.glob("*.json") if _code_ok(p.stem))
    allow = [x.strip() for x in os.environ.get("LANGS", "").split(",") if x.strip()]
    if allow:
        found = [c for c in found if c in allow or c == REFERENCE]
    return sorted(found, key=lambda c: (c != REFERENCE, c))


def supported(code: str | None) -> bool:
    return bool(code) and code in available()


def chain(code: str) -> list[str]:
    """Oppslagsrekkefølge: språket, dets fallback-kjede, så referansespråket."""
    out: list[str] = []
    c: str | None = code
    while c and c not in out:
        try:
            meta = _raw(c).get("_meta", {})
        except KeyError:
            break
        out.append(c)
        c = meta.get("fallback")
    if REFERENCE not in out:
        out.append(REFERENCE)
    return out


def _merge(base, over):
    if isinstance(base, dict) and isinstance(over, dict):
        out = dict(base)
        for k, v in over.items():
            out[k] = _merge(base.get(k), v) if k in base else v
        return out
    return over if over not in (None, "", [], {}) else base


@lru_cache(maxsize=None)
def bundle(code: str) -> dict:
    """Hele språket med manglende nøkler fylt fra fallback-kjeden."""
    out: dict = {}
    for c in reversed(chain(code if supported(code) else REFERENCE)):
        out = _merge(out, _raw(c))
    return out


def section(code: str, name: str) -> dict:
    return bundle(code).get(name, {})


def meta(code: str) -> dict:
    m = dict(_raw(code).get("_meta", {})) if supported(code) else {}
    m.setdefault("name", code)
    return {"code": code, "name": m.get("name"), "english_name": m.get("english_name", m.get("name")),
            "locale": m.get("locale", code), "html_lang": m.get("html_lang", code.split("-")[0]),
            "completeness": completeness(code)}


def _keys(d, prefix=""):
    if isinstance(d, dict):
        for k, v in d.items():
            if k == "_meta":
                continue
            yield from _keys(v, f"{prefix}{k}.")
    else:
        yield prefix.rstrip(".")


def completeness(code: str) -> int:
    """Andel av referansespråkets nøkler som er oversatt direkte i filen (0–100)."""
    ref = set(_keys(_raw(REFERENCE)))
    if code == REFERENCE or not ref:
        return 100
    have = set(_keys(_raw(code))) & ref
    return round(100 * len(have) / len(ref))


def missing(code: str) -> list[str]:
    return sorted(set(_keys(_raw(REFERENCE))) - set(_keys(_raw(code))))


def reload() -> None:
    _raw.cache_clear()
    bundle.cache_clear()


if __name__ == "__main__":  # python -m app.i18n [kode]
    import sys
    codes = sys.argv[1:] or available()
    for c in codes:
        miss = missing(c)
        print(f"{c:6} {meta(c)['name']:24} {completeness(c):3d} %  mangler {len(miss)}")
        for k in miss[:40] if len(codes) == 1 else []:
            print("   ", k)
