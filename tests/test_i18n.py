"""Språkfiler i app/locales/: struktur, nøkkelparitet, fallback og nye språk (issue #19)."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from app import i18n

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "app" / "static"
LOCALES = ROOT / "app" / "locales"
FULL = ["nb", "en"]  # språk som skal være 100 % oversatt


def _load(code):
    return json.loads((LOCALES / f"{code}.json").read_text(encoding="utf-8"))


def _flat(d, prefix=""):
    if isinstance(d, dict):
        for k, v in d.items():
            if k != "_meta":
                yield from _flat(v, f"{prefix}{k}.")
    elif isinstance(d, list):
        for i, v in enumerate(d):
            yield from _flat(v, f"{prefix}{i}.")
    else:
        yield prefix.rstrip("."), d


def _files():
    return sorted(p.stem for p in LOCALES.glob("*.json"))


@pytest.mark.parametrize("code", _files())
def test_locale_file_valid(code):
    assert i18n.CODE_RE.match(code), code
    d = _load(code)
    m = d["_meta"]
    assert m["name"] and m["locale"] and m["html_lang"]
    assert m.get("fallback") in (None, *_files()), m.get("fallback")
    ref = dict(_flat(_load(i18n.REFERENCE)))
    for k, v in _flat(d):
        assert k in ref, f"{code}: ukjent nøkkel {k} (skrivefeil?)"
        assert isinstance(v, str) and (v.strip() or not ref[k].strip()), f"{code}: {k} er tom"
        assert set(re.findall(r"\{(\w+)\}", v)) == set(re.findall(r"\{(\w+)\}", ref[k])), f"{code}: plassholdere i {k}"


@pytest.mark.parametrize("code", FULL)
def test_full_languages_complete(code):
    assert i18n.completeness(code) == 100, i18n.missing(code)[:20]


def test_reference_covers_code():
    from app.scanner import engine, findings
    ref = _load(i18n.REFERENCE)
    ui = ref["ui"]
    app = (STATIC / "app.js").read_text(encoding="utf-8")
    used = {k for k in re.findall(r'\bt\("([a-z0-9.]+)"', app) if not k.endswith(".")}
    used |= set(re.findall(r'data-i18n="([a-z0-9.]+)"', (STATIC / "index.html").read_text(encoding="utf-8")))
    assert used and not (used - set(ui)), used - set(ui)
    for pre, vals in {"band.": ["low", "medium", "elevated", "high"], "state.": ["hybrid", "pq", "classical", "draft", "unverifiable"],
                      "kind.": ["vuln", "transition", "info", "good"], "dim.": ["hygiene", "hndl", "trust", "agility", "vendor"],
                      "dimd.": ["hygiene", "hndl", "trust", "agility", "vendor"], "ph.": ["discover", "ports", "probe", "dns"],
                      "m.": ["tls", "ssh", "ike", "score"],
                      "col.": ["id", "host", "port", "channel", "state", "kex", "tls", "key", "vendor"]}.items():
        assert all(pre + v in ui for v in vals), pre
    assert all(f"prof.{p}" in ui for p in engine.PROFILES)
    chans = {c for ports in engine.PROFILES.values() for (_, c) in ports.values()} | set(engine.CHANNEL_LABEL)
    assert all(f"chan.{c}" in ui for c in chans)
    assert set(findings.META) == set(ref["findings"])
    assert set(ref["report"]["baseline"]) == {"30", "90", "365"}


def test_no_org_specific_text():
    for code in _files():
        d = _load(code)
        blob = json.dumps([d["findings"], d["report"]], ensure_ascii=False).lower()
        for word in ("kystverket", "footprints", "check point"):
            assert word not in blob, (code, word)


@pytest.mark.parametrize("bad", ["../etc/passwd", "..", "NB", "", "nb.json", "x" * 20, "nb/../en"])
def test_invalid_codes_rejected(bad):
    assert not i18n.supported(bad)


# ---------------------------------------------------------------- nytt språk = ny fil
@pytest.fixture
def with_swedish(tmp_path, monkeypatch):
    d = tmp_path / "locales"
    shutil.copytree(LOCALES, d)
    (d / "sv.json").write_text(json.dumps({
        "_meta": {"name": "Svenska", "english_name": "Swedish", "locale": "sv-SE", "html_lang": "sv", "fallback": "en"},
        "ui": {"nav.new": "Ny skanning", "set.title": "Inställningar"},
        "report": {"band": {"high": "Hög risk"}},
    }, ensure_ascii=False), encoding="utf-8")
    monkeypatch.setattr(i18n, "DIR", d)
    i18n.reload()
    yield d
    i18n.reload()


def test_partial_language_falls_back(with_swedish):
    assert "sv" in i18n.available() and i18n.available()[0] == "nb"
    assert i18n.chain("sv") == ["sv", "en", "nb"]
    ui = i18n.section("sv", "ui")
    assert ui["nav.new"] == "Ny skanning"           # oversatt
    assert ui["nav.history"] == "History"           # fra fallback (en)
    band = i18n.section("sv", "report")["band"]
    assert band["high"] == "Hög risk" and band["low"] == "Low risk"
    assert 0 < i18n.completeness("sv") < 10
    assert "ui.nav.faq" in i18n.missing("sv")


def test_langs_env_restricts(with_swedish, monkeypatch):
    monkeypatch.setenv("LANGS", "en")
    assert i18n.available() == ["nb", "en"]          # referansespråket er alltid med


def test_api_new_language(with_swedish, monkeypatch, tmp_path):
    from app.scanner import scoring
    from .test_policy import _client
    from .test_vendors_scoring import _scan
    c = _client(monkeypatch, tmp_path, PQ_USER="", PQ_PASS="", DEFAULT_LANG="sv")
    cfg = c.get("/api/config").json()
    assert cfg["default_lang"] == "sv" and "sv" in cfg["langs"]
    assert {x["code"]: x["name"] for x in cfg["languages"]}["sv"] == "Svenska"
    r = c.get("/api/i18n/sv").json()
    assert r["meta"]["locale"] == "sv-SE" and r["ui"]["nav.new"] == "Ny skanning" and r["ui"]["nav.faq"] == "FAQ"
    assert c.get("/api/i18n/xx").status_code == 404
    assert c.get("/api/i18n/..%2Fmain").status_code == 404
    a = scoring.analyze(_scan(), None, "sv")
    assert a["lang"] == "sv" and a["findings"][0]["title"]


# ---------------------------------------------------------------- frontend
def test_no_inline_script_in_index():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html)
    assert not re.search(r"\son[a-z]+\s*=", html, re.I)  # ingen inline-hendelser (CSP)


@pytest.mark.skipif(not shutil.which("node"), reason="node mangler")
def test_js_syntax():
    r = subprocess.run(["node", "--check", str(STATIC / "app.js")], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
