"""UI-tekster: nb og en har samme nøkler, og alle nøkler som brukes i app.js finnes (issue #19)."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

STATIC = Path(__file__).resolve().parent.parent / "app" / "static"


def _dicts():
    src = (STATIC / "i18n.js").read_text(encoding="utf-8")
    out = {}
    for lang in ("nb", "en"):
        m = re.search(rf"^  {lang}: \{{\n(.*?)^  \}},", src, re.S | re.M)
        assert m, lang
        out[lang] = dict(re.findall(r'"([a-z0-9.]+)": "((?:[^"\\]|\\.)*)"', m.group(1)))
    return out


def test_same_keys_both_languages():
    d = _dicts()
    assert len(d["nb"]) > 150
    assert set(d["nb"]) == set(d["en"]), set(d["nb"]) ^ set(d["en"])
    assert all(v.strip() for lang in d.values() for v in lang.values())


def test_placeholders_match():
    d = _dicts()
    for k in d["nb"]:
        assert set(re.findall(r"\{(\w+)\}", d["nb"][k])) == set(re.findall(r"\{(\w+)\}", d["en"][k])), k


def test_literal_keys_used_in_app_exist():
    d = _dicts()["nb"]
    app = (STATIC / "app.js").read_text(encoding="utf-8")
    used = {k for k in re.findall(r'\bt\("([a-z0-9.]+)"', app) if not k.endswith(".")}
    used |= {e for e in re.findall(r'data-i18n="([a-z0-9.]+)"', (STATIC / "index.html").read_text(encoding="utf-8"))}
    assert used and not (used - set(d)), used - set(d)
    # dynamiske nøkler: prefiks + kjente verdier
    for pre, vals in {"band.": ["low", "medium", "elevated", "high"], "state.": ["hybrid", "pq", "classical", "draft", "unverifiable"],
                      "kind.": ["vuln", "transition", "info", "good"], "dim.": ["hygiene", "hndl", "trust", "agility", "vendor"],
                      "ph.": ["discover", "ports", "probe", "dns"], "m.": ["tls", "ssh", "ike", "score"]}.items():
        for v in vals:
            assert pre + v in d, pre + v


def test_channels_and_profiles_have_labels():
    from app.scanner import engine
    d = _dicts()["nb"]
    assert all(f"prof.{p}" in d for p in engine.PROFILES)
    chans = {c for ports in engine.PROFILES.values() for (_, c) in ports.values()} | set(engine.CHANNEL_LABEL)
    assert all(f"chan.{c}" in d for c in chans), [c for c in chans if f"chan.{c}" not in d]


def test_no_inline_script_in_index():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html)
    assert not re.search(r"\son[a-z]+\s*=", html, re.I)  # ingen inline-hendelser (CSP)


@pytest.mark.skipif(not shutil.which("node"), reason="node mangler")
def test_js_syntax():
    for f in ("i18n.js", "app.js"):
        r = subprocess.run(["node", "--check", str(STATIC / f)], capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
