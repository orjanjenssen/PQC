"use strict";
/* PQ-sjekk frontend – ingen eksterne avhengigheter */
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const app = $("#app");
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const api = async (url, opt) => { const r = await fetch(url, opt); if (!r.ok) throw new Error(r.status + " " + r.statusText); return r.json(); };

/* ------------------------------------------------------------ språk og innstillinger */
const SETTINGS_KEY = "pqsjekk.settings";
let CFG = null; // /api/config
const loadSettings = () => { try { return JSON.parse(localStorage.getItem(SETTINGS_KEY) || "{}") || {}; } catch { return {}; } };
let SET = loadSettings();
/* Tekstene hentes fra serverens språkfil (app/locales/<kode>.json) via /api/i18n/<kode>. */
let STR = {}, META = { code: "nb", locale: "nb-NO", html_lang: "nb" };
const LANGS = () => CFG?.langs || ["nb"];
const LANG = () => LANGS().includes(SET.lang) ? SET.lang : (CFG?.default_lang || "nb");
const LOCALE = () => META.locale || LANG();
async function loadStrings() {
  try { const r = await api(`/api/i18n/${encodeURIComponent(LANG())}`); STR = r.ui || {}; META = r.meta || META; }
  catch { /* beholder forrige tekster; t() viser nøkkelen hvis ingenting er lastet */ }
}
const ITSM = () => SET.itsm || CFG?.default_itsm || "generic";
const defaultProfiles = () => Array.isArray(SET.profiles) && SET.profiles.length ? SET.profiles : (CFG?.default_profiles || ["web", "ssh", "vpn", "mail"]);
/* t(key, vars): tekst fra i18n.js. Verdiene i vars settes inn uendret – escape med esc() før de sendes inn. */
function t(key, vars) {
  let v = STR[key] ?? key;
  if (vars) for (const [k, x] of Object.entries(vars)) v = v.split(`{${k}}`).join(String(x));
  return v;
}
const qs = extra => `lang=${encodeURIComponent(LANG())}${extra ? "&" + extra : ""}`;

const BAND_COLOR = { low: "var(--low)", medium: "var(--medium)", elevated: "var(--elevated)", high: "var(--high)" };
const bandOf = s => s < 25 ? "low" : s < 50 ? "medium" : s < 70 ? "elevated" : "high";
const BAND_LABEL = b => t("band." + b);
const STATE_COLOR = { hybrid: "var(--hybrid)", pq: "var(--hybrid)", classical: "var(--classical)", draft: "var(--draft)", unverifiable: "var(--unver)" };
const stateLabel = k => t("state." + k);
const PROFILE_KEYS = ["web", "mail", "ssh", "vpn", "ldap", "db", "iot", "voip", "mgmt", "remote", "dns", "file"];
const chanLabel = c => STR["chan." + c] ?? c;
const profLabel = p => STR["prof." + p] ?? p;
const DIMS = [["hygiene", "◎"], ["hndl", "⏱"], ["trust", "⚿"], ["agility", "↻"], ["vendor", "▦"]];

/* ------------------------------------------------------------ prikk-gauge */
function dotGauge(score, size = 200, opts = {}) {
  const b = bandOf(score), col = opts.color || BAND_COLOR[b];
  const cx = size / 2, cy = size / 2 + size * 0.04, R = size * 0.46;
  const start = 215, sweep = 250; // grader, med klokka fra nede venstre over toppen
  const rings = opts.small ? [0.62, 0.82, 1.0] : [0.56, 0.71, 0.86, 1.0];
  let dots = "";
  const frac = Math.max(0, Math.min(1, score / 100));
  rings.forEach((rf, ri) => {
    const r = R * rf;
    const n = Math.round((opts.small ? 9 : 12) + rf * (opts.small ? 10 : 22));
    const dr = size * (opts.small ? 0.03 : 0.022) * (0.75 + rf * 0.55);
    for (let i = 0; i < n; i++) {
      const t = i / (n - 1);
      const a = (start - t * sweep) * Math.PI / 180;
      const x = cx + r * Math.cos(a), y = cy - r * Math.sin(a);
      const on = t <= frac + 1e-9 && frac > 0;
      dots += `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${(on ? dr : dr * 0.45).toFixed(2)}" fill="${on ? col : "#ffffff"}" opacity="${on ? 1 - ri * 0.08 : 0.16}"/>`;
    }
  });
  const fs = opts.small ? size * 0.3 : size * 0.24;
  return `<svg viewBox="0 0 ${size} ${size}" width="${size}" height="${size}" role="img" aria-label="${esc(t("gauge.aria", { s: score }))}">${dots}
    <text x="${cx}" y="${cy + fs * 0.32}" text-anchor="middle" font-size="${fs}" font-weight="800" fill="var(--tx)" font-family="var(--sans)">${score}</text>
    ${opts.small ? "" : `<text x="${cx}" y="${cy + fs * 0.32 + 18}" text-anchor="middle" font-size="12" fill="var(--tx2)">${esc(t("gauge.of"))}</text>`}</svg>`;
}
const pill = (band, txt) => `<span class="pill ${band}">${esc(txt || BAND_LABEL(band))}</span>`;
const legend = () => `<div class="legend"><b>${t("legend.title")}</b>
  ${["low", "medium", "elevated", "high"].map(b => `<span><i class="dot" style="background:var(--${b})"></i>${t("legend." + b)}</span>`).join("")}</div>`;
function hbars(pairs, color = "var(--medium)") {
  if (!pairs || !pairs.length) return `<div class="hint">${t("nodata")}</div>`;
  const max = Math.max(...pairs.map(p => p[1]));
  return pairs.map(([k, v]) => `<div class="hb"><div class="l"><span title="${esc(k)}">${esc(k)}</span><span>${v}</span></div>
    <div class="t"><i style="width:${(v / max * 100).toFixed(1)}%;background:${typeof color === "function" ? color(k) : color}"></i></div></div>`).join("");
}

/* ------------------------------------------------------------ ruting */
function go(path) { history.pushState({}, "", path); route(); }
document.addEventListener("click", e => {
  if (e.target.closest("#nav-settings")) { e.preventDefault(); openSettings(); return; }
  const a = e.target.closest("a[data-link]");
  if (!a) return;
  e.preventDefault();
  const hash = a.dataset.hash;
  if (location.pathname === "/" && hash) { document.getElementById(hash)?.scrollIntoView({ behavior: "smooth" }); return; }
  go(a.getAttribute("href"));
});
window.addEventListener("popstate", route);
let pollTimer = null;
function route() {
  clearTimeout(pollTimer);
  applyChrome();
  const m = location.pathname.match(/^\/scan\/([a-f0-9]+)/);
  if (m) return showScan(m[1]);
  renderHome();
  if (location.hash) setTimeout(() => document.getElementById(location.hash.slice(1))?.scrollIntoView(), 50);
}

/* ------------------------------------------------------------ forside */
async function renderHome() {
  window.scrollTo(0, 0);
  app.innerHTML = `
  <div class="hero">
    <h1>Post-Quantum Readiness</h1>
    <div class="sub">${t("hero.sub")}</div>
    <form id="f" class="searchbox" autocomplete="off">
      <span style="color:var(--accent2)">⌕</span>
      <input id="q" placeholder="example.com, 10.10.0.0/24, vpn.example.com:500 …" aria-label="${t("hero.target")}">
      <button class="btn" type="submit">${t("hero.scan")} <span>→</span></button>
    </form>
    <div class="trust"><span>${t("trust.1")}</span><span>${t("trust.2")}</span><span>${t("trust.3")}</span></div>
    <details class="adv"><summary>${t("adv.summary")}</summary>
      <label>${t("adv.targets")}</label>
      <textarea id="ta" placeholder="example.com&#10;10.20.30.0/27&#10;https://portal.example.com:8443&#10;vpn.example.com:500"></textarea>
      <div class="row" id="profiles">${profileChips(null)}</div>
      <div class="row"><label>${t("adv.ports")} <input class="inp" id="xp" placeholder="8080, 2222/ssh, 10443"></label>
        <label class="chip on"><input type="checkbox" id="disc" checked>${t("adv.discover")}</label>
        <label>${t("adv.name")} <input class="inp" id="nm" placeholder="${t("adv.optional")}"></label></div>
      <div class="row"><label>${t("adv.enum")} <select class="inp" id="enum">${enumOptions()}</select></label>
        <span class="hint" id="enumhint">${t("adv.enum.hint")}</span></div>
      <div class="hint" id="cfg"></div>
    </details>
    <p class="lead">${t("hero.lead")}</p>
  </div>

  <h2 class="sec">${t("how.title")}</h2><p class="secsub">${t("how.sub")}</p>
  <div class="steps">${[1, 2, 3].map(i => `<div class="step"><div class="n">${i}</div><h3>${t(`how.${i}t`)}</h3><p>${t(`how.${i}`)}</p></div>`).join("")}</div>

  <h2 class="sec">${t("q.title")}</h2><p class="secsub" id="qsub">${t("q.sub")}</p>
  <div class="grid6" id="qcards">${qcards(null)}</div>
  <div style="display:flex;justify-content:center;margin-top:12px">${legend()}</div>

  <h2 class="sec" id="historikk">${t("hist.title")}</h2><p class="secsub">${t("hist.sub")}</p>
  <div class="hist" id="hist"><div class="hint" style="text-align:center">${t("loading")}</div></div>

  <h2 class="sec" id="faq">${t("nav.faq")}</h2><p class="secsub">${t("faq.sub")}</p>
  ${faq()}`;

  $(".adv").addEventListener("change", e => { const c = e.target.closest(".chip"); if (c) c.classList.toggle("on", $("input", c).checked); });
  $("#f").addEventListener("submit", startScan);
  if (CFG) {
    $("#profiles").innerHTML = profileChips(CFG.profiles);
    $("#enum").innerHTML = enumOptions();
    if (CFG.enum_groups === "off") { $("#enum").disabled = true; $("#enumhint").textContent = t("adv.enum.locked"); }
    const mode = CFG.mode === "public" ? t("cfg.public") : t("cfg.private");
    $("#cfg").textContent = `${mode}SCAN_ALLOW ${CFG.allow.join(", ")}${CFG.allow_domains?.length ? ` · ${t("cfg.domains")} ${CFG.allow_domains.join(", ")}` : ""} · ${t("cfg.max", { n: CFG.max_hosts })}`;
  }
  loadHistory();
}

function profileChips(profiles, selected = defaultProfiles()) {
  const keys = profiles ? Object.keys(profiles) : PROFILE_KEYS;
  return keys.map(k => {
    const on = selected.includes(k);
    const ports = profiles ? ` <span class="hint">${esc(profiles[k].join("/"))}</span>` : "";
    return `<label class="chip ${on ? "on" : ""}"><input type="checkbox" value="${esc(k)}" ${on ? "checked" : ""}>${esc(profLabel(k))}${ports}</label>`;
  }).join("");
}

function qcards(a) {
  const dims = a ? Object.fromEntries(a.dimensions.map(d => [d.key, d.score])) : { hygiene: 45, hndl: 100, trust: 55, agility: 50, vendor: 70 };
  const pre = a ? t("q.this") : t("q.example");
  return DIMS.map(([k, ic]) => `<div class="qcard q-${k}"><div class="ic">${ic}</div><h3>${t("dim." + k)}</h3><p>${t("dimd." + k)}</p>
      <div class="bottom">${dotGauge(dims[k], 74, { small: true })}<div><div class="hint">${pre}: <b style="color:var(--tx)">${dims[k]}</b> ${t("gauge.of")}</div>${pill(bandOf(dims[k]))}</div></div></div>`).join("")
    + `<div class="qcard q-unver"><div class="ic">◌</div><h3>${t("unv.title")}</h3><p>${t("unv.desc")}</p>
      <div class="bottom" style="display:block"><div class="hint" style="display:flex;justify-content:space-between">${pre}: <b style="color:var(--tx)">${t("unv.areas", { n: a ? a.unverifiable.length : 8 })}</b>${pill("unver", t("unv.pill"))}</div>
      <div style="display:flex;gap:6px;margin-top:10px">${Array.from({ length: a ? Math.min(a.unverifiable.length, 10) : 8 }, (_, i) => `<i style="flex:1;height:5px;border-radius:9px;background:${i % 2 ? "var(--unver)" : "var(--medium)"}"></i>`).join("")}</div></div></div>`;
}

function faq() {
  return `<div class="faq">${[1, 2, 3, 4, 5, 6, 7, 8].map(i => `<details ${i === 1 ? "open" : ""}><summary>${t(`faq.${i}q`)}</summary><p>${t(`faq.${i}a`)}</p></details>`).join("")}</div>`;
}

async function loadHistory() {
  try {
    const rows = await api("/api/scans");
    $("#hist").innerHTML = rows.length ? rows.map(r => {
      const b = r.score != null ? bandOf(r.score) : null;
      return `<a class="hrow" href="/scan/${esc(r.id)}" data-link>
        <div>${r.score != null ? dotGauge(r.score, 48, { small: true }) : `<span class="hint">${esc(r.status)}</span>`}</div>
        <div><div class="nm">${esc(r.name)}</div><div class="dt">${new Date(r.created).toLocaleString(LOCALE())}</div></div>
        <div>${b ? pill(b) : r.status === "failed" ? `<span class="err">${t("hist.failed")}</span>` : `<span class="hint">${esc(r.status)} …</span>`}</div>
        <div class="dt">${r.services ?? "–"} ${t("services")}</div><div class="dt mono">${esc(r.id)}</div></a>`;
    }).join("") : `<div class="hint" style="text-align:center">${t("hist.none")}</div>`;
    const last = rows.find(r => r.status === "done");
    if (last) {
      const d = await api(`/api/scans/${encodeURIComponent(last.id)}?${qs()}`);
      $("#qcards").innerHTML = qcards(d.result.analysis);
      $("#qsub").innerHTML = t("q.last", { name: esc(last.name) });
    }
  } catch (e) { $("#hist").innerHTML = `<div class="err">${esc(e.message)}</div>`; }
}

async function startScan(e) {
  e.preventDefault();
  const targets = [$("#q").value, $("#ta").value].join("\n").trim();
  if (!targets) { $("#q").focus(); return; }
  const profiles = $$("#profiles input:checked").map(i => i.value);
  const body = { targets, profiles, extra_ports: $("#xp").value, discover: $("#disc").checked, name: $("#nm").value, enum_groups: $("#enum").value };
  try {
    const r = await api("/api/scans", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    go(`/scan/${r.id}`);
  } catch (err) { alertBox(err.message); }
}
function alertBox(m) { const d = document.createElement("div"); d.className = "err"; d.style.textAlign = "center"; d.textContent = m; $(".hero").appendChild(d); }

/* ------------------------------------------------------------ skann */
async function showScan(id) {
  let d;
  try { d = await api(`/api/scans/${encodeURIComponent(id)}?${qs()}`); } catch (e) { app.innerHTML = `<div class="progress"><h2>${t("scan.notfound")}</h2><a class="btn" href="/" data-link>${t("back")}</a></div>`; return; }
  if (d.status === "done") return renderReport(d);
  if (d.status === "failed") { app.innerHTML = `<div class="progress"><h2>${t("scan.failed")}</h2><p class="err">${esc(d.error)}</p><a class="btn" href="/" data-link>${t("nav.new")}</a></div>`; return; }
  const p = d.progress || {};
  const phases = ["discover", "ports", "probe", "dns"], labels = phases.map(x => t("ph." + x));
  const pi = Math.max(0, phases.indexOf(p.phase));
  const pct = p.total ? (pi * 25 + 25 * (p.done / p.total)) : pi * 25 + 3;
  const first = !$(".progress");
  if (first) app.innerHTML = `<div class="progress"><h1 style="letter-spacing:-.02em">${t("scanning")} <span class="mono" style="color:var(--accent2)">${esc(d.name)}</span></h1>
     <div class="phases" id="ph"></div><div class="bar"><i id="pb" style="width:0"></i></div><div class="muted" id="pm"></div><div class="ticker" id="tk"></div></div>`;
  $("#ph").innerHTML = labels.map((l, i) => `<span class="${i < pi ? "ok" : i === pi ? "on" : ""}">${i < pi ? "✓ " : ""}${l}</span>`).join("");
  $("#pb").style.width = Math.min(99, pct) + "%";
  $("#pm").textContent = d.status === "queued" ? t("queued") : (p.msg || t("starting"));
  $("#tk").innerHTML = (p.log || []).slice(-12).reverse().map(l => `<div>${esc(l)}</div>`).join("");
  pollTimer = setTimeout(() => showScan(id), 1200);
}

/* ------------------------------------------------------------ rapport */
function renderReport(d) {
  window.scrollTo(0, 0);
  const R = d.result, A = R.analysis, S = R.services;
  const b = A.band.key, kc = A.kex_counts, tot = S.length || 1;
  const sections = [1, 2, 3, 4, 5, 6, 7].map(i => t("sec." + i));
  const sid = encodeURIComponent(d.id);
  const systems = CFG?.itsm || [{ id: "generic", label: "Generic" }];
  app.innerHTML = `
  <div class="rhead"><div><div class="meta">${t("r.kicker")}</div><h1>${esc(d.name)}</h1>
     <div class="meta">${new Date(d.created).toLocaleString(LOCALE())} · ${esc(t("r.meta", { n: S.length, c: R.candidates, s: R.duration_s }))}</div></div>
    <div class="noprint" style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
      <a class="btn ghost" href="/api/scans/${sid}/services.csv?${qs()}">CSV</a><a class="btn ghost" href="/api/scans/${sid}/export.json?${qs()}">JSON</a>
      <select class="inp" id="itsm" aria-label="${t("set.itsm")}">${systems.map(x => `<option value="${esc(x.id)}" ${x.id === ITSM() ? "selected" : ""}>${esc(x.label)}</option>`).join("")}</select>
      <button class="btn ghost" id="fp">${t("r.ticket")}</button><a class="btn ghost" id="fpcsv" href="#">${t("r.ticketcsv")}</a>
      <button class="btn ghost" id="prt">${t("r.print")}</button>
      <button class="btn ghost" id="rescan">${t("r.rescan")}</button></div></div>
  <div class="rlayout">
    <nav class="toc">${sections.map((s, i) => `<a href="#s${i + 1}"><b>0${i + 1}</b>${s}</a>`).join("")}</nav>
    <div>
    <section class="rs" id="s1"><h2><small>01</small>${sections[0]}</h2>
      <div class="summary">
        <div class="gaugebox">${dotGauge(A.score, 220)}<div style="margin:6px 0">${pill(b, A.band.label)}</div>
          <div class="hint" style="margin-bottom:10px">${t("r.weighted")}</div>${legend()}</div>
        <div class="dims">${A.dimensions.map(x => `<div class="d"><div class="top"><span>${esc(x.label)}</span><span>${x.score}</span></div>
          <div class="track"><i style="width:${Math.max(2, x.score)}%;background:${BAND_COLOR[x.band.key]}"></i></div>
          <div class="sm">${esc(x.band.label)}, ${t("r.weight")} ${x.weight} %</div></div>`).join("")}</div>
      </div>
      <div class="card" style="margin-top:14px"><div style="display:flex;justify-content:space-between"><b>${t("r.kexall", { n: S.length })}</b><span class="hint">${t("r.chosen")}</span></div>
        <div class="kexbar">${["hybrid", "draft", "classical", "unverifiable"].map(k => `<i title="${stateLabel(k)}: ${kc[k]}" style="width:${kc[k] / tot * 100}%;background:${STATE_COLOR[k]}"></i>`).join("")}</div>
        <div class="legend">${["hybrid", "classical", "draft", "unverifiable"].filter(k => kc[k] || k !== "draft").map(k => `<span><i class="dot" style="background:${STATE_COLOR[k]}"></i>${stateLabel(k)} <b>${kc[k]}</b></span>`).join("")}</div></div>
      <div class="kpis">
        <div class="kpi"><div class="v" style="color:var(--hybrid)">${Math.round(kc.hybrid / tot * 100)} %</div><div class="l">${t("kpi.hybrid")}</div></div>
        <div class="kpi"><div class="v">${A.findings.filter(f => f.kind === "vuln").length}</div><div class="l">${t("kpi.vuln")}</div></div>
        <div class="kpi"><div class="v">${A.findings.filter(f => f.kind === "transition").length}</div><div class="l">${t("kpi.trans")}</div></div>
        <div class="kpi"><div class="v">${new Set(S.filter(s => s.vendor_detected).map(s => s.ip || s.host)).size}</div><div class="l">${t("kpi.vendor")}</div></div></div>
      ${cnsaCard(A.cnsa)}
    </section>

    <section class="rs" id="s2"><h2><small>02</small>${sections[1]}</h2>
      ${A.findings.length ? A.findings.map((f, i) => `<details class="finding" ${i < 2 ? "open" : ""}><summary><span class="fid">${f.id}</span>${pill(f.kind, t("kind." + f.kind))}
        <span class="ttl">${esc(f.title)}</span><span class="cnt">${f.count} ${t(f.count === 1 ? "hit" : "hits")}</span></summary>
        <div class="body">${f.detail ? `<p>${esc(f.detail)}</p>` : ""}<div class="tags">${f.targets.map(t => `<span class="tag">${esc(svcLabel(S, t))}</span>`).join("")}</div>
        <p><b>${t("fix")}:</b> ${esc(f.fix)} <span class="hint">· ${t("due", { n: f.bucket })}</span></p>
        ${(f.examples || (f.cisco ? [{ platform: "Cisco", config: f.cisco }] : [])).map(x => `<div class="hint" style="margin-top:8px">${esc(x.platform)}</div><pre class="cli"><button class="cp">${t("copy")}</button><code>${esc(x.config)}</code></pre>`).join("")}</div></details>`).join("") : `<div class="card muted">${t("nofindings")}</div>`}
    </section>

    <section class="rs" id="s3"><h2><small>03</small>${sections[2]}</h2>
      <div class="card">${matrixHtml(A.matrix)}</div>
      ${trafficHtml(R.traffic)}
      <div class="card" style="margin-top:14px">
        <div class="filters" id="flt">${["alle", "hybrid", "classical", "unverifiable"].map((k, i) => `<span class="chip ${i ? "" : "on"}" data-f="${k}">${k === "alle" ? t("flt.all") : stateLabel(k)}</span>`).join("")}
          <input class="inp" id="srch" placeholder="${t("flt.search")}" style="margin-left:auto"></div>
        <div style="overflow-x:auto"><table class="svc" id="tbl"></table></div></div>
    </section>

    <section class="rs" id="s4"><h2><small>04</small>${sections[3]}</h2>${registerHtml(A.register, sid)}${inventoryHtml(A.inventory)}</section>

    <section class="rs" id="s5"><h2><small>05</small>${sections[4]}</h2><div class="grid6" style="grid-template-columns:repeat(2,1fr)">${qcards(A)}</div></section>

    <section class="rs" id="s6"><h2><small>06</small>${sections[5]}</h2>
      <div class="plan">${A.plan.map(p => `<div class="card col"><h3><span>${t("days", { n: p.days })}</span><span class="hint">${new Date(p.due).toLocaleDateString(LOCALE())}</span></h3>
        <ul style="padding-left:16px;margin:0">${p.items.map(i => `<li><b>${esc(i.id)}</b>${esc(i.title)}${i.flagged ? ` <span class="tag err">${t(i.flagged === 1 ? "plan.flagged1" : "plan.flagged", { n: i.flagged })}</span>` : ""}${i.deferred ? ` <span class="tag">${t("plan.deferred", { n: i.deferred })}</span>` : ""}</li>`).join("")}${p.baseline.map(x => `<li>${esc(x)}</li>`).join("")}</ul></div>`).join("")}</div>
      ${poamHtml(A.register, sid)}
      <div class="card" style="margin-top:14px"><h3>${t("deadlines")}</h3><div class="timeline">${A.deadlines.map(x => `<div class="t"><b>${esc(x.when)}</b>${esc(x.who)}<br><span class="hint">${esc(x.what)}</span></div>`).join("")}</div></div>
    </section>

    <section class="rs" id="s7"><h2><small>07</small>${sections[6]}</h2>
      <div class="card"><ul class="unv">${A.unverifiable.map(u => `<li>${pill("unver", t("unv.short"))}<b>${esc(u.area)}</b><span class="how">${esc(u.how)}</span></li>`).join("")}</ul></div>
      ${R.domain_info.skipped?.length ? `<div class="card" style="margin-top:14px"><h3>${t("skipped")}</h3><div class="tags">${R.domain_info.skipped.map(s => `<span class="tag">${esc(s)}</span>`).join("")}</div></div>` : ""}
      <div class="card muted" style="margin-top:14px;font-size:14px"><h3>${t("method")}</h3>
        ${["tls", "ssh", "ike", "score"].map(k => `<p>${t("m." + k)}</p>`).join("")}</div>
    </section>
    </div></div>`;

  // tabell
  let filter = "alle", sortKey = "id", sortDir = 1;
  const cols = [["id", "id"], ["host", "host"], ["port", "port"], ["channel", "channel"], ["kex_state", "state"], ["kex_group", "kex"], ["tls", "tls"], ["key", "key"], ["cnsa", "cnsa"], ["vendor_detected", "vendor"]].map(([k, l]) => [k, t("col." + l)]);
  const val = (s, k) => k === "tls" ? tlsSummary(s) : k === "key" ? keySummary(s) : k === "cnsa" ? cnsaLevel(s.cnsa) : s[k] ?? "";
  function drawTable() {
    const q = ($("#srch").value || "").toLowerCase();
    const rows = S.filter(s => (filter === "alle" || (filter === "hybrid" ? ["hybrid", "pq"].includes(s.kex_state) : s.kex_state === filter))
      && (!q || `${s.host} ${s.ip}`.toLowerCase().includes(q)))
      .sort((a, b) => String(val(a, sortKey)).localeCompare(String(val(b, sortKey)), LANG(), { numeric: true }) * sortDir);
    $("#tbl").innerHTML = `<tr>${cols.map(([k, l]) => `<th data-k="${k}">${l}${sortKey === k ? (sortDir > 0 ? " ▲" : " ▼") : ""}</th>`).join("")}</tr>` +
      rows.map(s => `<tr class="r" data-id="${esc(s.id)}"><td class="mono">${esc(s.id)}</td><td>${esc(s.host)}${s.host !== s.ip ? `<div class="hint mono">${esc(s.ip)}</div>` : ""}</td>
        <td class="mono">${s.port}${s.transport === "udp" ? "/udp" : ""}</td><td>${esc(chanLabel(s.channel))}</td>
        <td><span class="st"><i class="dot" style="background:${STATE_COLOR[s.kex_state] || "var(--unver)"}"></i>${esc(stateLabel(s.kex_state))}</span>${s.ppk ? ` <span class="tag" style="border-color:var(--hybrid)">${t("tag.ppk")}</span>` : ""}${s.no_tls ? ` <span class="tag" style="white-space:nowrap;border-color:var(--high)">${t("tag.notls")}</span>` : ""}${s.nemesiis ? ` <span class="tag" style="white-space:nowrap;border-color:var(--high)">${t("tag.nemesiis")}</span>` : ""}${s.mitigation ? ` <span class="tag">${t("mit.tag")}</span>` : ""}${s.traffic && (s.traffic.hybrid + s.traffic.classical) ? ` <span class="tag" style="white-space:nowrap;border-color:${s.traffic.classical ? "var(--classical)" : "var(--hybrid)"}">${t("tag.traffic", { p: Math.round(100 * s.traffic.hybrid / (s.traffic.hybrid + s.traffic.classical)) })}</span>` : ""}</td>
        <td class="mono" style="font-size:12px">${esc(s.kex_group || "–")}</td><td>${esc(tlsSummary(s))}</td><td>${esc(keySummary(s))}</td><td>${cnsaBadge(s.cnsa)}</td><td>${esc(s.vendor_detected || "")}</td></tr>`).join("");
  }
  drawTable();
  $("#tbl").addEventListener("click", e => {
    const th = e.target.closest("th");
    if (th) { sortDir = sortKey === th.dataset.k ? -sortDir : 1; sortKey = th.dataset.k; return drawTable(); }
    const tr = e.target.closest("tr.r"); if (!tr) return;
    if (tr.nextElementSibling?.classList.contains("det")) return tr.nextElementSibling.remove();
    const s = S.find(x => x.id === tr.dataset.id);
    tr.insertAdjacentHTML("afterend", `<tr class="det"><td colspan="${cols.length}">${detailHtml(s)}</td></tr>`);
  });
  $("#flt").addEventListener("click", e => { const c = e.target.closest(".chip"); if (!c) return; $$("#flt .chip").forEach(x => x.classList.remove("on")); c.classList.add("on"); filter = c.dataset.f; drawTable(); });
  $("#srch").addEventListener("input", drawTable);
  app.addEventListener("click", e => { const b = e.target.closest("button.cp"); if (!b) return; const c = $("code", b.parentElement); navigator.clipboard?.writeText(c ? c.textContent : ""); b.textContent = t("copied"); });
  const ticketUrl = fmt => `/api/scans/${sid}/ticket?${qs(`system=${encodeURIComponent($("#itsm").value)}&format=${fmt}`)}`;
  const syncCsv = () => { $("#fpcsv").href = ticketUrl("csv"); $("#fp").textContent = t("r.ticket"); };
  syncCsv();
  $("#itsm").addEventListener("change", syncCsv);
  $("#fp").addEventListener("click", async () => {
    const r = await fetch(ticketUrl("text"));
    if (!r.ok) return;
    await navigator.clipboard?.writeText(await r.text());
    $("#fp").textContent = t("r.copied");
  });
  $("#prt").addEventListener("click", () => window.print());
  wireRegister(d);
  wireTraffic(d);
  $("#rescan").addEventListener("click", async () => { const r = await api("/api/scans", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ...d.request, name: d.name }) }); go(`/scan/${r.id}`); });

  // aktiv seksjon i innholdsfortegnelsen
  const links = $$(".toc a");
  const obs = new IntersectionObserver(es => es.forEach(en => { if (en.isIntersecting) links.forEach(a => a.classList.toggle("on", a.getAttribute("href") === "#" + en.target.id)); }), { rootMargin: "-30% 0px -60% 0px" });
  $$("section.rs").forEach(s => obs.observe(s));
}

/* ------------------------------------------------------------ systemregister (#9) og POA&M (#10) */
let REG_LABELS = null;
const svcKey = s => `${String(s.host).toLowerCase().replace(/\.$/, "")}:${s.port}/${s.transport || "tcp"}`;
const opts = (vals, cur, lab) => vals.map(v => `<option value="${esc(v)}"${v === cur ? " selected" : ""}>${esc(lab(v))}</option>`).join("");
function registerHtml(R, sid) {
  if (!R) return "";
  REG_LABELS = R.labels;
  const crit = ["", "low", "medium", "high", "critical"];
  const net = h => h.internet_auto ? "auto" : h.internet ? "yes" : "no";
  const rows = R.hosts.map(h => `<tr data-host="${esc(h.key)}"${h.flagged ? ' class="flag"' : ""}>
    <td><b>${esc(h.host)}</b><div class="hint mono">${esc(h.ips.join(" "))} · ${esc(h.services.join(" "))}</div></td>
    <td><input class="inp" name="product" maxlength="200" value="${esc(h.product)}" placeholder="${esc(h.product_auto || "")}"></td>
    <td><input class="inp" name="owner" maxlength="200" value="${esc(h.owner)}"></td>
    <td><select class="inp" name="criticality">${opts(crit, h.criticality, v => R.labels.crit[v] || "–")}</select></td>
    <td style="text-align:center"><input type="checkbox" name="long_term"${h.long_term ? " checked" : ""}></td>
    <td><select class="inp" name="internet">${opts(["auto", "yes", "no"], net(h), v => v === "auto" ? `${t("reg.net.auto")}${h.internet_auto && h.internet != null ? ` (${h.internet ? t("reg.net.yes") : t("reg.net.no")})` : ""}` : t("reg.net." + v))}</select></td>
    <td><input class="inp" name="notes" maxlength="1000" value="${esc(h.notes)}"></td>
    <td><button class="btn ghost regsave" type="button">${t("reg.save")}</button><span class="hint regmsg"></span></td></tr>`).join("");
  return `<div class="card reg" style="margin-bottom:14px"><div style="display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap">
      <h3 style="margin:0">${t("reg.title")}</h3><a class="btn ghost noprint" href="/api/scans/${sid}/inventory.csv?${qs()}">${t("reg.csv")}</a></div>
    <p class="hint">${t("reg.sub")}</p>
    <details${R.hosts.length <= 20 ? " open" : ""}><summary class="hint">${t("reg.count", { n: R.hosts.length, f: R.hosts.filter(h => h.flagged).length })}</summary>
    <div style="overflow-x:auto"><table class="svc regtbl"><tr><th>${t("reg.host")}</th><th>${t("reg.product")}</th><th>${t("reg.owner")}</th><th>${t("reg.crit")}</th>
      <th>${t("reg.lt")}</th><th>${t("reg.net")}</th><th>${t("reg.notes")}</th><th></th></tr>${rows}</table></div></details></div>`;
}
function mitigationForm(s) {
  const L = REG_LABELS, m = s.mitigation || {};
  return `<form class="mitform card" data-svc="${esc(svcKey(s))}" style="margin-top:10px">
    <h3 style="margin:0 0 6px">${t("mit.title")}</h3>
    <label>${t("mit.reason")} <input class="inp" name="reason" maxlength="1000" required value="${esc(m.reason || "")}"></label>
    <label>${t("mit.path")} <select class="inp" name="path">${opts(Object.keys(L.path), m.path || "poam", v => L.path[v])}</select></label>
    <label>${t("mit.milestone")} <input class="inp" type="date" name="milestone" value="${esc(m.milestone || "")}"></label>
    <div><b>${t("mit.measures")}:</b> ${Object.keys(L.measure).map(k => `<label class="chip${(m.measures || []).includes(k) ? " on" : ""}"><input type="checkbox" name="measures" value="${esc(k)}"${(m.measures || []).includes(k) ? " checked" : ""}>${esc(L.measure[k])}</label>`).join(" ")}</div>
    <label>${t("mit.note")} <input class="inp" name="measures_note" maxlength="1000" value="${esc(m.measures_note || "")}"></label>
    <div><button class="btn" type="submit">${t("mit.save")}</button>${s.mitigation ? ` <button class="btn ghost mitdel" type="button">${t("mit.remove")}</button>` : ""} <span class="hint regmsg"></span></div></form>`;
}
function poamHtml(R, sid) {
  if (!R) return "";
  const P = R.poam;
  return `<div class="card" style="margin-top:14px"><div style="display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap">
      <h3 style="margin:0">${t("mit.list")}</h3><span class="noprint"><a class="btn ghost" href="/api/scans/${sid}/poam?${qs("format=csv")}">${t("mit.csv")}</a>
      <button class="btn ghost" id="poamtxt" type="button">${t("mit.text")}</button></span></div>
    ${P.length ? `<div style="overflow-x:auto"><table class="svc"><tr><th>${t("col.host")}</th><th>${t("reg.product")}</th><th>${t("reg.crit")}</th><th>${t("mit.reason")}</th><th>${t("mit.path")}</th><th>${t("mit.measures")}</th><th>${t("mit.milestone")}</th></tr>
      ${P.map(e => `<tr><td class="mono">${esc(e.host)}:${esc(e.port)}/${esc(e.transport)}<div class="hint">${esc(e.algorithms)}</div></td><td>${esc(e.product)}</td><td>${esc(e.criticality)}</td>
        <td>${esc(e.reason)}</td><td>${esc(e.path)}</td><td>${esc([...e.measures, e.measures_note].filter(Boolean).join("; "))}</td><td>${esc(e.milestone)}</td></tr>`).join("")}</table></div>`
      : `<p class="hint">${t("mit.empty")}</p>`}</div>`;
}
async function regSend(url, method, body) {
  const r = await fetch(url, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  if (!r.ok) throw new Error(r.status);
}
async function regRefresh(id) { const y = window.scrollY; await showScan(id); window.scrollTo(0, y); }
function wireRegister(d) {
  const root = $(".rlayout");
  root.addEventListener("click", async e => {
    const b = e.target.closest("button.regsave, button.mitdel"); if (!b) return;
    const msg = $(".regmsg", b.parentElement);
    try {
      if (b.classList.contains("regsave")) {
        const tr = b.closest("tr"), v = n => $(`[name=${n}]`, tr);
        const net = v("internet").value;
        await regSend(`/api/register/assets/${encodeURIComponent(tr.dataset.host)}`, "PUT", {
          product: v("product").value, owner: v("owner").value, criticality: v("criticality").value,
          long_term: v("long_term").checked, internet: net === "auto" ? null : net === "yes", notes: v("notes").value });
      } else {
        await regSend(`/api/register/mitigations/${encodeURIComponent(b.closest("form").dataset.svc)}`, "DELETE");
      }
      await regRefresh(d.id);
    } catch { msg.textContent = " " + t("reg.err"); }
  });
  root.addEventListener("submit", async e => {
    const f = e.target.closest("form.mitform"); if (!f) return;
    e.preventDefault();
    const fd = new FormData(f);
    try {
      await regSend(`/api/register/mitigations/${encodeURIComponent(f.dataset.svc)}`, "PUT", {
        reason: fd.get("reason"), path: fd.get("path"), measures: fd.getAll("measures"),
        measures_note: fd.get("measures_note"), milestone: fd.get("milestone") || null });
      await regRefresh(d.id);
    } catch { $(".regmsg", f).textContent = " " + t("reg.err"); }
  });
  root.addEventListener("change", e => { const c = e.target.closest(".mitform .chip"); if (c) c.classList.toggle("on", $("input", c).checked); });
  $("#poamtxt")?.addEventListener("click", async () => {
    const r = await fetch(`/api/scans/${encodeURIComponent(d.id)}/poam?${qs(`format=text&system=${encodeURIComponent($("#itsm").value)}`)}`);
    if (!r.ok) return;
    await navigator.clipboard?.writeText(await r.text());
    $("#poamtxt").textContent = t("r.copied");
  });
}
/* ------------------------------------------------------------ observert trafikk (Zeek, #11) */
function trafficHtml(T) {
  const head = `<div style="display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap;align-items:center">
      <h3 style="margin:0">${t("tr.title")}</h3><span class="noprint" style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
      <input type="file" id="trfile" multiple accept=".log,.gz,.json,.txt" aria-label="${t("tr.title")}">
      <button class="btn ghost" id="trup" type="button">${t("tr.upload")}</button>${T ? `<button class="btn ghost" id="trdel" type="button">${t("tr.delete")}</button>` : ""}
      <span class="hint" id="trmsg"></span></span></div><p class="hint">${t("tr.sub")}</p>`;
  if (!T) return `<div class="card" style="margin-top:14px">${head}<div class="hint">${t("tr.none")}</div></div>`;
  const tot = Math.max(1, T.hybrid + T.classical + T.unknown);
  const parts = [["hybrid", "var(--hybrid)"], ["classical", "var(--classical)"], ["unknown", "var(--unver)"]];
  const per = T.first_ts && T.last_ts ? ` · ${t("tr.period")}: ${new Date(T.first_ts * 1000).toLocaleString(LOCALE())} – ${new Date(T.last_ts * 1000).toLocaleString(LOCALE())}` : "";
  return `<div class="card" style="margin-top:14px">${head}
    <div class="kexbar">${parts.map(([k, c]) => `<i title="${t("tr." + k)}: ${T[k]}" style="width:${T[k] / tot * 100}%;background:${c}"></i>`).join("")}</div>
    <div class="legend">${parts.map(([k, c]) => `<span><i class="dot" style="background:${c}"></i>${t("tr." + k)} <b>${T[k]}</b></span>`).join("")}</div>
    <div class="hint" style="margin-top:6px">${esc(t("tr.stats", { r: T.records, f: T.files, m: T.matched, u: T.unmatched_count }))}${esc(per)}
      ${T.skipped ? ` · ${t("tr.skipped", { n: T.skipped })}` : ""}${T.overflow ? ` · ${t("tr.overflow", { n: T.overflow })}` : ""} · ${t("tr.clients", { m: t("tr.mode." + (T.client_mode || "prefix")) })}</div>
    ${T.unmatched.length ? `<details style="margin-top:8px"><summary>${t("tr.unmatched")} (${T.unmatched_count})</summary><table class="svc"><tr><th>${t("tr.server")}</th><th>SNI</th><th>${t("tr.conns")}</th><th>${t("tr.hybrid")}</th><th>${t("tr.classical")}</th></tr>
      ${T.unmatched.map(u => `<tr><td class="mono">${esc(u.server)} ${esc(u.proto)}</td><td>${esc(u.sni || "")}</td><td>${u.n}</td><td>${u.hybrid}</td><td>${u.classical}</td></tr>`).join("")}</table></details>` : ""}</div>`;
}
function wireTraffic(d) {
  const msg = m => { $("#trmsg").textContent = m; };
  $("#trup")?.addEventListener("click", async () => {
    const files = [...($("#trfile").files || [])]; if (!files.length) return;
    msg(t("tr.busy"));
    try {
      let added = 0;
      for (const f of files) {
        const r = await fetch(`/api/scans/${encodeURIComponent(d.id)}/traffic?${qs()}`, { method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: f });
        const j = await r.json().catch(() => ({}));
        if (!r.ok) throw new Error(j.detail || r.status);
        added += j.added;
      }
      msg(t("tr.ok", { r: added }));
      await regRefresh(d.id);
    } catch (e) { msg(`${t("tr.err")}: ${e.message}`); }
  });
  $("#trdel")?.addEventListener("click", async () => {
    try { await regSend(`/api/scans/${encodeURIComponent(d.id)}/traffic`, "DELETE"); await regRefresh(d.id); } catch { msg(t("tr.err")); }
  });
}
/* CNSA-samsvar (issue #7): 2 = CNSA 2.0, 1 = kun CNSA 1.0, 0 = ikke CNSA, "" = ikke vurdert */
function cnsaLevel(c) { return c ? (c["2.0"] ? 2 : c["1.0"] ? 1 : 0) : ""; }
function cnsaBadge(c) {
  if (!c) return `<span class="hint">–</span>`;
  const lv = cnsaLevel(c), col = ["var(--high)", "var(--medium)", "var(--low)"][lv];
  const lab = [t("cnsa.none"), "1.0", "2.0"][lv] + (c.complete ? "" : "*");
  const tip = (c.complete ? "" : t("cnsa.partial") + ": ") + c.deviations.map(d => d.text).join(" · ");
  return `<span class="tag" style="border-color:${col};white-space:nowrap" title="${esc(tip)}">${esc(lab)}</span>`;
}
function cnsaCard(C) {
  if (!C || !C.evaluated) return "";
  const parts = [["cnsa2", "cnsa.2", "var(--low)"], ["cnsa1", "cnsa.1", "var(--medium)"], ["none", "cnsa.none", "var(--high)"]];
  return `<div class="card" style="margin-top:14px"><b>${t("cnsa.title")}</b>
    <div class="kexbar">${parts.map(([k, l, c]) => `<i title="${t(l)}: ${C[k]}" style="width:${C[k] / C.evaluated * 100}%;background:${c}"></i>`).join("")}</div>
    <div class="legend">${parts.map(([k, l, c]) => `<span><i class="dot" style="background:${c}"></i>${t(l)} <b>${C[k]}</b></span>`).join("")}</div>
    <div class="hint" style="margin-top:6px">${t("cnsa.hint", { e: C.evaluated, p: C.partial })}</div></div>`;
}
function enumOptions() {
  const n = CFG?.enum_max ?? 25, def = CFG?.enum_groups ?? "auto";
  const lab = { auto: t("adv.enum.auto", { n }), on: t("adv.enum.on"), off: t("adv.enum.off") };
  return ["auto", "on", "off"].map(m => `<option value="${m}"${m === "auto" ? " selected" : ""}>${esc(lab[m])}${m === def && m !== "auto" ? " ★" : ""}</option>`).join("");
}
function svcLabel(S, t) { const s = S.find(x => x.id === t); return s ? `${s.host}:${s.port}` : t; }
function tlsSummary(s) {
  if (!s.versions) return s.probe === "ssh" ? "SSH" : s.probe === "ike" ? "IKEv2" : "";
  return Object.entries(s.versions).filter(([, v]) => v).map(([k]) => k.replace("TLS ", "")).join(" · ");
}
function keySummary(s) {
  if (s.chain?.length) return s.chain[0].key.label;
  if (s.hostkeys?.length) return s.hostkeys.map(k => `${k.type.replace("ssh-", "").replace("ecdsa-sha2-", "")} ${k.bits}`).join(", ");
  return "";
}
function detailHtml(s) {
  const kv = (k, v) => v ? `<div><b style="color:var(--tx)">${k}:</b> ${v}</div>` : "";
  let h = `<div style="display:grid;grid-template-columns:1fr 1fr;gap:6px 20px">`;
  if (s.hybrid_probe) h += kv(t("d.hybrid"), esc(`${s.hybrid_probe.version}, ${t("d.group")} ${s.hybrid_probe.group}${s.hybrid_probe.hrr ? " (HelloRetryRequest)" : ""}, ${s.hybrid_probe.cipher}`));
  if (s.accepted_groups) h += Object.entries(s.accepted_groups).map(([v, gs]) =>
    kv(t("d.accepted", { v: esc(v) }), gs.length ? gs.map(g => `<span class="tag" style="border-color:${/MLKEM|Kyber/.test(g) ? "var(--hybrid)" : "var(--classical)"}">${esc(g)}</span>`).join(" ") : t("d.none"))).join("");
  if (s.hybrid_not_preferred) h += kv(t("d.notpref"), `<span class="err">${t("d.notpref.v")}</span>`);
  if (s.negotiated_cipher) h += kv(t("d.negotiated"), esc(`${s.negotiated_version} ${s.negotiated_cipher}`));
  if (s.hello_rejected) h += kv(t("d.hellorej"), `<span class="hint">${t("d.hellorej.v")}</span>`);
  if (s.server_header) h += kv(t("d.server"), esc(s.server_header));
  if (s.x_powered_by || s.x_aspnet_version) h += kv("ASP.NET", `<span class="mono">${esc([s.x_powered_by, s.x_aspnet_version && ("X-AspNet-Version: " + s.x_aspnet_version)].filter(Boolean).join(" · "))}</span>`);
  if (s.nemesiis) h += kv(t("d.nemesiis"), `<span class="err">${t(s.nemesiis === "aspnet" ? "d.nemesiis.aspnet" : "d.nemesiis.iis")}</span>`);
  if (s.weak_ciphers) h += kv(t("d.weak"), esc(s.weak_ciphers.join(", ")));
  if (s.banner) h += kv(t("d.banner"), `<span class="mono">${esc(s.banner)}</span>`);
  if (s.kex) h += kv("SSH KEX", `<span class="mono">${esc(s.kex.join(", "))}</span>`);
  if (s.hostkey) h += kv(t("d.hostkey"), `<span class="mono">${esc(s.hostkey.join(", "))}</span>`);
  if (s.enc_s2c) h += kv(t("d.cipher"), `<span class="mono">${esc(s.enc_s2c.join(", "))}</span>`);
  if (s.mac_s2c) h += kv("MAC", `<span class="mono">${esc(s.mac_s2c.join(", "))}</span>`);
  if (s.chosen) h += kv(t("d.ike"), esc(Object.entries(s.chosen).filter(([k, v]) => v && k !== "dh_id").map(([k, v]) => `${k.toUpperCase()} ${v}`).join(" · ")));
  if (s.chosen) h += kv(t("d.frag"), `${s.intermediate ? t("yes") : t("no")} / ${s.fragmentation ? t("yes") : t("no")}`);
  if (s.ppk) h += kv(t("d.ppk"), t("d.ppk.v"));
  if (s.traffic) {
    const T = s.traffic;
    h += kv(t("d.traffic"), esc(t("d.traffic.v", { n: T.n, h: T.hybrid, c: T.classical })) + (T.versions.length ? ` · ${esc(T.versions.map(([k, v]) => `${k} ${v}`).join(", "))}` : ""));
    if (T.groups.length) h += kv(t("d.tgroups"), `<span class="mono">${esc(T.groups.map(([k, v]) => `${k} ${v}`).join(", "))}</span>`);
    if (T.clients_classical.length) h += kv(t("d.tclients"), `<span class="mono">${esc(T.clients_classical.map(([k, v]) => `${k} (${v})`).join(", "))}</span>`);
  }
  if (s.weak_accepted) h += kv(t("d.weakacc"), esc(`${s.weak_accepted.encr} / ${s.weak_accepted.dh}`));
  if (s.cnsa) h += kv(t("d.cnsa"), (s.cnsa.complete ? "" : `<span class="hint">${t("cnsa.partial")}</span>`) +
    (s.cnsa.deviations.length ? s.cnsa.deviations.map(d => `<div${d.level === 0 ? ' class="err"' : ""}>${esc(d.text)}</div>`).join("") : t("d.cnsa.ok")));
  if (s.scores) h += kv(t("d.sub"), esc(Object.entries(s.scores).filter(([, v]) => v != null).map(([k, v]) => `${k} ${v}`).join(" · ")));
  h += `</div>`;
  if (s.chain?.length) h += `<div style="margin-top:8px"><b style="color:var(--tx)">${t("d.chain")}</b>${s.chain.map((c, i) =>
    `<div class="mono" style="font-size:12px">${i}: ${esc(c.subject)} ← ${esc(c.issuer)} · ${esc(c.key.label)} · ${esc(c.sig_hash)} · ${c.lifetime_days} ${t("d.lifetime")} · ${c.expired ? `<span class="err">${t("d.expired")}</span>` : t("d.left", { n: c.days_left })}${c.self_signed ? ` · ${t("d.self")}` : ""}</div>`).join("")}</div>`;
  if (s.errors?.length) h += `<div class="hint" style="margin-top:6px">${s.errors.map(esc).join(" · ")}</div>`;
  if (REG_LABELS) h += mitigationForm(s);
  return h;
}
function matrixHtml(M) {
  if (!M.channels.length) return `<div class="hint">${t("mx.none")}</div>`;
  const max = Math.max(1, ...M.channels.flatMap(c => M.states.map(s => M.grid[c][s])));
  const cell = (st, n) => {
    const a = n ? 0.18 + 0.82 * n / max : 0;
    const base = { hybrid: "16,185,129", classical: "245,158,11", draft: "234,179,8", unverifiable: "139,92,246" }[st];
    return `<div class="c" style="background:rgba(${base},${a.toFixed(2)});color:${n ? "#fff" : "var(--tx3)"}">${n || "·"}</div>`;
  };
  return `<div class="matrix" style="grid-template-columns:140px repeat(${M.states.length},1fr)">
    <div></div>${M.states.map(s => `<div class="h">${esc(stateLabel(s))}</div>`).join("")}
    ${M.channels.map(c => `<div class="rl">${esc(chanLabel(c))}</div>${M.states.map(s => cell(s, M.grid[c][s])).join("")}`).join("")}</div>
    <div class="hint" style="margin-top:10px">${t("mx.hint")}</div>`;
}
function inventoryHtml(I) {
  const kexColor = k => /MLKEM|mlkem|sntrup|ML-KEM/.test(k) ? "var(--hybrid)" : "var(--classical)";
  const verColor = k => /1\.3/.test(k) ? "var(--hybrid)" : /1\.2/.test(k) ? "var(--medium)" : "var(--high)";
  const keyColor = k => /ML-DSA/.test(k) ? "var(--hybrid)" : /RSA-(512|768|1024)\b/.test(k) ? "var(--high)" : "var(--medium)";
  const sshColor = k => /mlkem|sntrup/.test(k) ? "var(--hybrid)" : /sha1$|group1-/.test(k) ? "var(--high)" : "var(--medium)";
  let dom = "";
  for (const [d, info] of Object.entries(I.domains || {})) {
    const ds = info.dnssec || {};
    dom += `<div class="hb"><b>${esc(d)}</b> · DNSSEC: ${ds.signed ? esc(ds.algorithms.join(", ")) : t("inv.unsigned")}<br>
      DKIM: ${(info.dkim || []).length ? info.dkim.map(k => `<span class="tag ${k.bits && k.bits < 2048 ? "err" : ""}">${esc(k.selector)} ${k.revoked ? t("inv.revoked") : esc(k.bits || "?") + " bit"}</span>`).join(" ") : t("inv.nodkim")}</div>`;
  }
  return `<div class="inv">
    <div class="card"><h3>${t("inv.kex")}</h3>${hbars(I.kex_groups, kexColor)}</div>
    ${I.tls_groups?.length ? `<div class="card"><h3>${t("inv.accepted")}</h3>${hbars(I.tls_groups, kexColor)}</div>` : ""}
    <div class="card"><h3>${t("inv.tls")}</h3>${hbars(I.tls_versions, verColor)}</div>
    <div class="card"><h3>${t("inv.cert")}</h3>${hbars(I.cert_keys, keyColor)}</div>
    <div class="card"><h3>${t("inv.life")}</h3>${hbars(I.lifetimes, k => k.startsWith("≤ 100") ? "var(--low)" : k.startsWith("≤ 398") ? "var(--medium)" : "var(--elevated)")}</div>
    <div class="card"><h3>${t("inv.sshkex")}</h3>${hbars(I.ssh_kex, sshColor)}</div>
    <div class="card"><h3>${t("inv.sshhost")}</h3>${hbars(I.ssh_hostkeys, k => /rsa (512|768|1024)$/.test(k) ? "var(--high)" : "var(--medium)")}</div>
    <div class="card"><h3>${t("inv.ike")}</h3>${hbars(I.ike, kexColor)}</div>
    <div class="card"><h3>${t("inv.vendors")}</h3>${hbars(I.vendors, "var(--unver)")}</div>
    ${dom ? `<div class="card" style="grid-column:1/-1"><h3>${t("inv.dns")}</h3>${dom}</div>` : ""}</div>`;
}

/* ------------------------------------------------------------ innstillinger */
function applyChrome() {
  document.documentElement.lang = META.html_lang || LANG();
  document.title = t("title");
  $$("[data-i18n]").forEach(el => { el.textContent = t(el.dataset.i18n); });
  const demo = !!CFG?.demo;
  let bar = $("#demobar");
  if (demo && !bar) { bar = document.createElement("div"); bar.id = "demobar"; bar.className = "demobar"; document.body.prepend(bar); }
  if (bar) { bar.hidden = !demo; bar.textContent = t("demo.banner"); }
  const beta = $(".brand .beta"); if (beta) beta.textContent = demo ? t("demo.tag") : "ON-PREM";
}
function openSettings() {
  const dlg = $("#settings");
  const langs = CFG?.languages || LANGS().map(c => ({ code: c, name: c }));
  const systems = CFG?.itsm || [{ id: "generic", label: "Generic" }];
  dlg.innerHTML = `<form method="dialog" class="setform">
    <h2>${t("set.title")}</h2>
    <label>${t("set.lang")} <select class="inp" id="s-lang">${langs.map(l => `<option value="${esc(l.code)}" ${l.code === LANG() ? "selected" : ""}>${esc(l.name)}${l.completeness != null && l.completeness < 100 ? ` (${l.completeness} %)` : ""}</option>`).join("")}</select></label>
    <label>${t("set.itsm")} <select class="inp" id="s-itsm">${systems.map(x => `<option value="${esc(x.id)}" ${x.id === ITSM() ? "selected" : ""}>${esc(x.label)}</option>`).join("")}</select></label>
    <div class="hint">${t("set.itsmhint")}</div>
    <label>${t("set.profiles")}</label><div class="row" id="s-prof">${profileChips(CFG?.profiles || null)}</div>
    <div class="hint">${t("set.local")}</div>
    <div class="row" style="justify-content:flex-end">
      <button class="btn ghost" value="reset" type="submit">${t("set.reset")}</button>
      <button class="btn ghost" value="cancel" type="submit">${t("set.cancel")}</button>
      <button class="btn" value="save" type="submit">${t("set.save")}</button></div></form>`;
  $("#s-prof").addEventListener("change", e => { const c = e.target.closest(".chip"); if (c) c.classList.toggle("on", $("input", c).checked); });
  dlg.onclose = () => {
    if (dlg.returnValue === "save") {
      const profiles = $$("#s-prof input:checked").map(i => i.value);
      SET = { lang: $("#s-lang").value, itsm: $("#s-itsm").value, profiles };
    } else if (dlg.returnValue === "reset") SET = {};
    else return;
    try { localStorage.setItem(SETTINGS_KEY, JSON.stringify(SET)); } catch { /* privat modus */ }
    loadStrings().then(route);
  };
  dlg.showModal();
}

api("/api/config").then(c => { CFG = c; }).catch(() => { }).then(loadStrings).finally(route);
