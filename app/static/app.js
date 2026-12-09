"use strict";
/* PQ-sjekk frontend – ingen eksterne avhengigheter */
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const app = $("#app");
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const api = async (url, opt) => { const r = await fetch(url, opt); if (!r.ok) throw new Error(r.status + " " + r.statusText); return r.json(); };

const BAND_COLOR = { low: "var(--low)", medium: "var(--medium)", elevated: "var(--elevated)", high: "var(--high)" };
const bandOf = s => s < 25 ? "low" : s < 50 ? "medium" : s < 70 ? "elevated" : "high";
const BAND_LABEL = { low: "Lav risiko", medium: "Middels risiko", elevated: "Forhøyet risiko", high: "Høy risiko" };
const STATE = {
  hybrid: { label: "Hybrid PQ", color: "var(--hybrid)" },
  pq: { label: "Ren PQ", color: "var(--hybrid)" },
  classical: { label: "Klassisk", color: "var(--classical)" },
  draft: { label: "Utkast-Kyber", color: "var(--draft)" },
  unverifiable: { label: "Ikke verifiserbar", color: "var(--unver)" },
};
const CHAN = { web: "Web", mgmt: "Administrasjon", mail: "E-post", ssh: "SSH", vpn: "VPN", ldaps: "Katalog/AAA", db: "Database", iot: "IoT/OT", voip: "VoIP/samhandling", remote: "Fjerntilgang", dns: "DNS", file: "Filoverføring" };
const PROFILE = { web: "Web", mail: "E-post", ssh: "SSH", vpn: "VPN", ldap: "Katalog/AAA", db: "Database", iot: "IoT/OT", voip: "VoIP", mgmt: "Nettverksstyring", remote: "Fjerntilgang", dns: "DNS-over-TLS", file: "FTP/FTPS" };
const DEFAULT_PROFILES = ["web", "ssh", "vpn", "mail"];
const KIND = { vuln: "Aktuell sårbarhet", transition: "Overgangsrisiko", info: "Info", good: "På plass" };
const DIMS = [
  ["hygiene", "Dagens kryptohygiene", "Utdatert TLS, svake nøkler og DKIM-problemer du kan fikse i dag.", "◎"],
  ["hndl", "Høst nå, dekrypter senere", "Hvilke langlivede kanaler som fortsatt bare bruker klassisk nøkkelutveksling.", "⏱"],
  ["trust", "Tillitsankre (PKI)", "Hvordan CA-er og sertifikatnøkler tåler et algoritmebytte.", "⚿"],
  ["agility", "Kryptosmidighet", "Om fornyelse er automatisert, så et nøkkelbytte tar dager – ikke måneder.", "↻"],
  ["vendor", "Leverandør og tredjepart", "Hvor PQ-støtten avhenger av leverandørens fastvare og veikart.", "▦"],
];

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
  return `<svg viewBox="0 0 ${size} ${size}" width="${size}" height="${size}" role="img" aria-label="Score ${score} av 100">${dots}
    <text x="${cx}" y="${cy + fs * 0.32}" text-anchor="middle" font-size="${fs}" font-weight="800" fill="var(--tx)" font-family="var(--sans)">${score}</text>
    ${opts.small ? "" : `<text x="${cx}" y="${cy + fs * 0.32 + 18}" text-anchor="middle" font-size="12" fill="var(--tx2)">av 100</text>`}</svg>`;
}
const pill = (band, txt) => `<span class="pill ${band}">${esc(txt || BAND_LABEL[band])}</span>`;
const legend = () => `<div class="legend"><b>100 = høyest risiko</b>
  <span><i class="dot" style="background:var(--low)"></i>Lav 0–24</span><span><i class="dot" style="background:var(--medium)"></i>Middels 25–49</span>
  <span><i class="dot" style="background:var(--elevated)"></i>Forhøyet 50–69</span><span><i class="dot" style="background:var(--high)"></i>Høy 70–100</span></div>`;
function hbars(pairs, color = "var(--medium)") {
  if (!pairs || !pairs.length) return `<div class="hint">Ingen data</div>`;
  const max = Math.max(...pairs.map(p => p[1]));
  return pairs.map(([k, v]) => `<div class="hb"><div class="l"><span title="${esc(k)}">${esc(k)}</span><span>${v}</span></div>
    <div class="t"><i style="width:${(v / max * 100).toFixed(1)}%;background:${typeof color === "function" ? color(k) : color}"></i></div></div>`).join("");
}

/* ------------------------------------------------------------ ruting */
function go(path) { history.pushState({}, "", path); route(); }
document.addEventListener("click", e => {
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
    <div class="sub">Se hvilke nettsider, servere, nettverksbokser, IoT-enheter og VPN-er<br>som forhandler hybrid post-kvante nøkkelutveksling</div>
    <form id="f" class="searchbox" autocomplete="off">
      <span style="color:var(--accent2)">⌕</span>
      <input id="q" placeholder="example.com, 10.10.0.0/24, vpn.example.com:500 …" aria-label="Mål">
      <button class="btn" type="submit">Skann <span>→</span></button>
    </form>
    <div class="trust"><span>Selvhostet</span><span>Web, e-post, VPN, SSH, databaser, IoT, VoIP m.m.</span><span>Ingen innlogging, ingen exploits</span></div>
    <details class="adv"><summary>Flere mål og innstillinger</summary>
      <label>Mål (ett per linje: domene, vertsnavn, IP, CIDR, host:port eller URL)</label>
      <textarea id="ta" placeholder="example.com&#10;10.20.30.0/27&#10;https://portal.example.com:8443&#10;vpn.example.com:500"></textarea>
      <div class="row" id="profiles">${profileChips(null)}</div>
      <div class="row"><label>Ekstra porter <input class="inp" id="xp" placeholder="8080, 2222/ssh, 10443"></label>
        <label class="chip on"><input type="checkbox" id="disc" checked>Oppdag underdomener og MX</label>
        <label>Navn <input class="inp" id="nm" placeholder="valgfritt"></label></div>
      <div class="hint" id="cfg"></div>
    </details>
    <p class="lead">Vi finner web-, e-post-, VPN- og SSH-tjenestene på målene dine, sender hver av dem et lite sett standard klienthåndtrykk og registrerer hvilken nøkkelutveksling serveren velger.</p>
  </div>

  <h2 class="sec">Slik fungerer det</h2><p class="secsub">Tre steg. Alt skjer fra denne serveren, inne i ditt eget nett.</p>
  <div class="steps">
    <div class="step"><div class="n">1</div><h3>Legg inn mål</h3><p>Et internt domene, en IP-blokk eller enkeltverter. DNS-oppslag går mot dine egne navnetjenere, og målene begrenses av en allowlist.</p></div>
    <div class="step"><div class="n">2</div><h3>Vi håndtrykker med hver tjeneste</h3><p>TLS får tilbud om <span class="mono">X25519MLKEM768</span>, SSH-serverens KEXINIT leses (<span class="mono">mlkem768x25519-sha256</span>, <span class="mono">sntrup761x25519</span>), og IKEv2 får forslag med ML-KEM som ekstra nøkkelutveksling (RFC 9370).</p></div>
    <div class="step"><div class="n">3</div><h3>Få beredskapsbildet</h3><p>Risikoscore over fem dimensjoner, funn med konfigurasjonseksempler for flere plattformer og en plan for 30, 90 og 365 dager. Eksporter til CSV, JSON eller som Footprints-sak.</p></div>
  </div>

  <h2 class="sec">Hva vurderingen svarer på</h2><p class="secsub" id="qsub">Seks spørsmål, besvart for nettet ditt i én skann.</p>
  <div class="grid6" id="qcards">${qcards(null)}</div>
  <div style="display:flex;justify-content:center;margin-top:12px">${legend()}</div>

  <h2 class="sec" id="historikk">Tidligere skann</h2><p class="secsub">Lagret lokalt i SQLite på denne serveren.</p>
  <div class="hist" id="hist"><div class="hint" style="text-align:center">Laster …</div></div>

  <h2 class="sec" id="faq">FAQ</h2><p class="secsub">Svar på vanlige spørsmål om post-kvante-beredskap</p>
  ${faq()}`;

  $(".adv").addEventListener("change", e => { const c = e.target.closest(".chip"); if (c) c.classList.toggle("on", $("input", c).checked); });
  $("#f").addEventListener("submit", startScan);
  api("/api/config").then(c => {
    $("#profiles").innerHTML = profileChips(c.profiles);
    const mode = c.mode === "public" ? "Offentlig modus: alle offentlige adresser + " : "Privat modus: ";
    $("#cfg").textContent = `${mode}SCAN_ALLOW ${c.allow.join(", ")}${c.allow_domains?.length ? ` · domener ${c.allow_domains.join(", ")}` : ""} · maks ${c.max_hosts} verter per skann`;
  }).catch(() => { });
  loadHistory();
}

function profileChips(profiles) {
  const keys = profiles ? Object.keys(profiles) : Object.keys(PROFILE);
  return keys.map(k => {
    const on = DEFAULT_PROFILES.includes(k);
    const ports = profiles ? ` <span class="hint">${profiles[k].join("/")}</span>` : "";
    return `<label class="chip ${on ? "on" : ""}"><input type="checkbox" value="${esc(k)}" ${on ? "checked" : ""}>${esc(PROFILE[k] || k)}${ports}</label>`;
  }).join("");
}

function qcards(a) {
  const dims = a ? Object.fromEntries(a.dimensions.map(d => [d.key, d.score])) : { hygiene: 45, hndl: 100, trust: 55, agility: 50, vendor: 70 };
  const pre = a ? "Denne skannen" : "Eksempel";
  return DIMS.map(([k, t, d, ic]) => `<div class="qcard q-${k}"><div class="ic">${ic}</div><h3>${t}</h3><p>${d}</p>
      <div class="bottom">${dotGauge(dims[k], 74, { small: true })}<div><div class="hint">${pre}: <b style="color:var(--tx)">${dims[k]}</b> av 100</div>${pill(bandOf(dims[k]))}</div></div></div>`).join("")
    + `<div class="qcard q-unver"><div class="ic">◌</div><h3>Hva som ikke kan verifiseres</h3><p>Områdene en nettverksskann ikke ser, listet så du kan lukke dem internt.</p>
      <div class="bottom" style="display:block"><div class="hint" style="display:flex;justify-content:space-between">${pre}: <b style="color:var(--tx)">${a ? a.unverifiable.length : 8} områder</b>${pill("unver", "Ikke verifiserbart utenfra")}</div>
      <div style="display:flex;gap:6px;margin-top:10px">${Array.from({ length: a ? Math.min(a.unverifiable.length, 10) : 8 }, (_, i) => `<i style="flex:1;height:5px;border-radius:9px;background:${i % 2 ? "var(--unver)" : "var(--medium)"}"></i>`).join("")}</div></div></div>`;
}

function faq() {
  const q = [
    ["Hva sjekker PQ-sjekk?", "Den finner web-, e-post-, VPN- og SSH-tjenester på målene du oppgir og sender hver av dem et lite sett standard klienthåndtrykk: ett per TLS-versjon og ett med post-kvante-grupper. For hver tjeneste registreres hvilken nøkkelutvekslingsgruppe serveren valgte, hvilke TLS-versjoner den godtar, og sertifikatet eller vertsnøkkelen den viser. For domener leses også DNSSEC og DKIM."],
    ["Når regnes en server som post-kvante-klar?", "Bare når den faktisk velger en hybrid nøkkelutveksling som kombinerer en klassisk algoritme med ML-KEM – for eksempel X25519MLKEM768 i TLS 1.3, mlkem768x25519-sha256 eller sntrup761x25519 i SSH, eller ML-KEM som ekstra nøkkelutveksling (ADDKE) i IKEv2. At serveren «kjenner» algoritmen holder ikke; den må velge den."],
    ["Er RSA eller ECC en sårbarhet?", "Ikke i dag. RSA- og ECC-nøkler regnes som overgangsrisiko, ikke som sårbarhet. Unntaket er svake varianter som RSA under 2048 bit, SHA-1-signaturer og utdaterte protokoller, som vises som aktuelle sårbarheter."],
    ["Hva med nettverksutstyr og IoT?", "Flere leverandører har innført ML-KEM i IKEv2 (RFC 9370), f.eks. Cisco IOS XE 26.1+ og strongSwan 6+, og RFC 8784 PPK finnes på mange eldre plattformer som mellomløsning. SSH-vertsnøkler med RSA 1024 og TLS 1.0 på administrasjonsgrensesnitt er typiske funn på eldre bokser og innebygde enheter. Funnene har konfigurasjonseksempler for flere plattformer som du kan tilpasse."],
    ["Belaster skannen systemene?", "Nei. Hver tjeneste får en håndfull håndtrykk, ingen innlogging, ingen exploits og ingen lasttesting. IKEv2-proben lager en halvåpen SA som responderen rydder bort etter vanlig timeout. Parallelliteten styres med SCAN_WORKERS."],
    ["Hva kan ikke en nettverksskann se?", "Intern øst-vest-trafikk, IKEv1 og leverandørspesifikke VPN-tunneler, WireGuard, RADIUS/TACACS+, MACsec, klientsiden, lagrede data, intern PKI og HSM. Disse listes i rapportens siste seksjon slik at de kan verifiseres fra innsiden."],
    ["Hvorfor bygger dere ClientHello selv?", "Da trenger ikke skanneserveren OpenSSL 3.5 for å teste ML-KEM, og vi kan tilby nøyaktig de gruppene vi vil teste. Proben stopper etter ServerHello, som avslører valgt gruppe uten at håndtrykket fullføres."],
  ];
  return `<div class="faq">${q.map((x, i) => `<details ${i === 0 ? "open" : ""}><summary>${x[0]}</summary><p>${x[1]}</p></details>`).join("")}</div>`;
}

async function loadHistory() {
  try {
    const rows = await api("/api/scans");
    $("#hist").innerHTML = rows.length ? rows.map(r => {
      const b = r.score != null ? bandOf(r.score) : null;
      return `<a class="hrow" href="/scan/${r.id}" data-link>
        <div>${r.score != null ? dotGauge(r.score, 48, { small: true }) : `<span class="hint">${esc(r.status)}</span>`}</div>
        <div><div class="nm">${esc(r.name)}</div><div class="dt">${new Date(r.created).toLocaleString("nb-NO")}</div></div>
        <div>${b ? pill(b) : r.status === "failed" ? `<span class="err">Feilet</span>` : `<span class="hint">${esc(r.status)} …</span>`}</div>
        <div class="dt">${r.services ?? "–"} tjenester</div><div class="dt mono">${r.id}</div></a>`;
    }).join("") : `<div class="hint" style="text-align:center">Ingen skann ennå.</div>`;
    const last = rows.find(r => r.status === "done");
    if (last) {
      const d = await api(`/api/scans/${last.id}`);
      $("#qcards").innerHTML = qcards(d.result.analysis);
      $("#qsub").innerHTML = `Siste skann: <b>${esc(last.name)}</b>`;
    }
  } catch (e) { $("#hist").innerHTML = `<div class="err">${esc(e.message)}</div>`; }
}

async function startScan(e) {
  e.preventDefault();
  const targets = [$("#q").value, $("#ta").value].join("\n").trim();
  if (!targets) { $("#q").focus(); return; }
  const profiles = $$("#profiles input:checked").map(i => i.value);
  const body = { targets, profiles, extra_ports: $("#xp").value, discover: $("#disc").checked, name: $("#nm").value };
  try {
    const r = await api("/api/scans", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    go(`/scan/${r.id}`);
  } catch (err) { alertBox(err.message); }
}
function alertBox(m) { const d = document.createElement("div"); d.className = "err"; d.style.textAlign = "center"; d.textContent = m; $(".hero").appendChild(d); }

/* ------------------------------------------------------------ skann */
async function showScan(id) {
  let d;
  try { d = await api(`/api/scans/${id}`); } catch (e) { app.innerHTML = `<div class="progress"><h2>Fant ikke skannet</h2><a class="btn" href="/" data-link>Tilbake</a></div>`; return; }
  if (d.status === "done") return renderReport(d);
  if (d.status === "failed") { app.innerHTML = `<div class="progress"><h2>Skannet feilet</h2><p class="err">${esc(d.error)}</p><a class="btn" href="/" data-link>Ny skann</a></div>`; return; }
  const p = d.progress || {};
  const phases = ["discover", "ports", "probe", "dns"], labels = ["Oppdager", "Portsjekk", "Håndtrykk", "DNSSEC/DKIM"];
  const pi = Math.max(0, phases.indexOf(p.phase));
  const pct = p.total ? (pi * 25 + 25 * (p.done / p.total)) : pi * 25 + 3;
  const first = !$(".progress");
  if (first) app.innerHTML = `<div class="progress"><h1 style="letter-spacing:-.02em">Skanner <span class="mono" style="color:var(--accent2)">${esc(d.name)}</span></h1>
     <div class="phases" id="ph"></div><div class="bar"><i id="pb" style="width:0"></i></div><div class="muted" id="pm"></div><div class="ticker" id="tk"></div></div>`;
  $("#ph").innerHTML = labels.map((l, i) => `<span class="${i < pi ? "ok" : i === pi ? "on" : ""}">${i < pi ? "✓ " : ""}${l}</span>`).join("");
  $("#pb").style.width = Math.min(99, pct) + "%";
  $("#pm").textContent = d.status === "queued" ? "I kø …" : (p.msg || "Starter …");
  $("#tk").innerHTML = (p.log || []).slice(-12).reverse().map(l => `<div>${esc(l)}</div>`).join("");
  pollTimer = setTimeout(() => showScan(id), 1200);
}

/* ------------------------------------------------------------ rapport */
function renderReport(d) {
  window.scrollTo(0, 0);
  const R = d.result, A = R.analysis, S = R.services;
  const b = A.band.key, kc = A.kex_counts, tot = S.length || 1;
  const sections = ["Sammendrag og score per dimensjon", "Funn: sårbarheter og overgangsrisiko", "Hvor risikoen sitter",
    "Kryptografisk inventar", "Eksponeringssignaler", "Tiltaksplan mot offisielle frister", "Hva vi ikke kan verifisere, og metode"];
  app.innerHTML = `
  <div class="rhead"><div><div class="meta">Post-Quantum Readiness-rapport</div><h1>${esc(d.name)}</h1>
     <div class="meta">${new Date(d.created).toLocaleString("nb-NO")} · ${S.length} tjenester av ${R.candidates} kandidater · ${R.duration_s} s</div></div>
    <div class="noprint" style="display:flex;gap:8px;flex-wrap:wrap">
      <a class="btn ghost" href="/api/scans/${d.id}/services.csv">CSV</a><a class="btn ghost" href="/api/scans/${d.id}/export.json">JSON</a>
      <button class="btn ghost" id="fp">Kopier som Footprints-sak</button><button class="btn ghost" id="prt">Skriv ut / PDF</button>
      <button class="btn ghost" id="rescan">Skann på nytt</button></div></div>
  <div class="rlayout">
    <nav class="toc">${sections.map((s, i) => `<a href="#s${i + 1}"><b>0${i + 1}</b>${s}</a>`).join("")}</nav>
    <div>
    <section class="rs" id="s1"><h2><small>01</small>${sections[0]}</h2>
      <div class="summary">
        <div class="gaugebox">${dotGauge(A.score, 220)}<div style="margin:6px 0">${pill(b, A.band.label)}</div>
          <div class="hint" style="margin-bottom:10px">Vektet over fem dimensjoner</div>${legend()}</div>
        <div class="dims">${A.dimensions.map(x => `<div class="d"><div class="top"><span>${esc(x.label)}</span><span>${x.score}</span></div>
          <div class="track"><i style="width:${Math.max(2, x.score)}%;background:${BAND_COLOR[x.band.key]}"></i></div>
          <div class="sm">${x.band.label}, vekt ${x.weight} %</div></div>`).join("")}</div>
      </div>
      <div class="card" style="margin-top:14px"><div style="display:flex;justify-content:space-between"><b>Nøkkelutveksling på alle ${S.length} tjenester</b><span class="hint">valgt av serveren</span></div>
        <div class="kexbar">${["hybrid", "draft", "classical", "unverifiable"].map(k => `<i title="${STATE[k].label}: ${kc[k]}" style="width:${kc[k] / tot * 100}%;background:${STATE[k].color}"></i>`).join("")}</div>
        <div class="legend">${["hybrid", "classical", "draft", "unverifiable"].filter(k => kc[k] || k !== "draft").map(k => `<span><i class="dot" style="background:${STATE[k].color}"></i>${STATE[k].label} <b>${kc[k]}</b></span>`).join("")}</div></div>
      <div class="kpis">
        <div class="kpi"><div class="v" style="color:var(--hybrid)">${Math.round(kc.hybrid / tot * 100)} %</div><div class="l">med hybrid PQ</div></div>
        <div class="kpi"><div class="v">${A.findings.filter(f => f.kind === "vuln").length}</div><div class="l">aktuelle sårbarheter</div></div>
        <div class="kpi"><div class="v">${A.findings.filter(f => f.kind === "transition").length}</div><div class="l">overgangsrisikoer</div></div>
        <div class="kpi"><div class="v">${S.filter(s => s.vendor_detected).length}</div><div class="l">leverandørbokser identifisert</div></div></div>
    </section>

    <section class="rs" id="s2"><h2><small>02</small>${sections[1]}</h2>
      ${A.findings.length ? A.findings.map((f, i) => `<details class="finding" ${i < 2 ? "open" : ""}><summary><span class="fid">${f.id}</span>${pill(f.kind, KIND[f.kind])}
        <span class="ttl">${esc(f.title)}</span><span class="cnt">${f.count} ${f.count === 1 ? "treff" : "treff"}</span></summary>
        <div class="body">${f.detail ? `<p>${esc(f.detail)}</p>` : ""}<div class="tags">${f.targets.map(t => `<span class="tag">${esc(svcLabel(S, t))}</span>`).join("")}</div>
        <p><b>Tiltak:</b> ${esc(f.fix)} <span class="hint">· frist ${f.bucket} dager</span></p>
        ${(f.examples || (f.cisco ? [{ platform: "Cisco", config: f.cisco }] : [])).map(x => `<div class="hint" style="margin-top:8px">${esc(x.platform)}</div><pre class="cli"><button class="cp">Kopier</button>${esc(x.config)}</pre>`).join("")}</div></details>`).join("") : `<div class="card muted">Ingen funn.</div>`}
    </section>

    <section class="rs" id="s3"><h2><small>03</small>${sections[2]}</h2>
      <div class="card">${matrixHtml(A.matrix)}</div>
      <div class="card" style="margin-top:14px">
        <div class="filters" id="flt">${["alle", "hybrid", "classical", "unverifiable"].map((k, i) => `<span class="chip ${i ? "" : "on"}" data-f="${k}">${k === "alle" ? "Alle" : STATE[k].label}</span>`).join("")}
          <input class="inp" id="srch" placeholder="Filtrer host/IP …" style="margin-left:auto"></div>
        <div style="overflow-x:auto"><table class="svc" id="tbl"></table></div></div>
    </section>

    <section class="rs" id="s4"><h2><small>04</small>${sections[3]}</h2>${inventoryHtml(A.inventory)}</section>

    <section class="rs" id="s5"><h2><small>05</small>${sections[4]}</h2><div class="grid6" style="grid-template-columns:repeat(2,1fr)">${qcards(A)}</div></section>

    <section class="rs" id="s6"><h2><small>06</small>${sections[5]}</h2>
      <div class="plan">${A.plan.map(p => `<div class="card col"><h3><span>${p.days} dager</span><span class="hint">${new Date(p.due).toLocaleDateString("nb-NO")}</span></h3>
        <ul style="padding-left:16px;margin:0">${p.items.map(i => `<li><b>${i.id}</b>${esc(i.title)}</li>`).join("")}${p.baseline.map(x => `<li>${esc(x)}</li>`).join("")}</ul></div>`).join("")}</div>
      <div class="card" style="margin-top:14px"><h3>Offisielle frister</h3><div class="timeline">${A.deadlines.map(x => `<div class="t"><b>${x.when}</b>${esc(x.who)}<br><span class="hint">${esc(x.what)}</span></div>`).join("")}</div></div>
    </section>

    <section class="rs" id="s7"><h2><small>07</small>${sections[6]}</h2>
      <div class="card"><ul class="unv">${A.unverifiable.map(u => `<li>${pill("unver", "Ikke verifisert")}<b>${esc(u.area)}</b><span class="how">${esc(u.how)}</span></li>`).join("")}</ul></div>
      ${R.domain_info.skipped?.length ? `<div class="card" style="margin-top:14px"><h3>Hoppet over</h3><div class="tags">${R.domain_info.skipped.map(s => `<span class="tag">${esc(s)}</span>`).join("")}</div></div>` : ""}
      <div class="card muted" style="margin-top:14px;font-size:14px"><h3>Metode</h3>
        <p><b>TLS:</b> egenbygd ClientHello som tilbyr X25519MLKEM768, SecP384r1MLKEM1024, SecP256r1MLKEM768, ML-KEM og klassiske grupper, med gyldig ML-KEM-768-nøkkel i key_share. Gruppen i ServerHello/HelloRetryRequest avgjør. Separate prober for SSLv3 til TLS 1.3. Sertifikatkjeden hentes med et vanlig håndtrykk.</p>
        <p><b>SSH:</b> serverens KEXINIT leses ukryptert etter banner. Vertsnøkler hentes ved å fullføre nøkkelutvekslingen – uten innlogging.</p>
        <p><b>IKEv2:</b> IKE_SA_INIT med forslag som inneholder ADDKE1 = ML-KEM-768/1024 (RFC 9370, draft-ietf-ipsecme-ikev2-mlkem) og klassisk fallback. COOKIE og INVALID_KE_PAYLOAD håndteres. En egen probe sjekker om DH-gruppe 1/2/5 godtas.</p>
        <p><b>Score:</b> 0–100 der 100 er høyest risiko. Vekter: hygiene 21 %, høst-nå-dekrypter-senere 40 % (vektet etter kanalverdi: VPN > SSH > admin/LDAPS > e-post > web), PKI 13 %, smidighet 13 %, leverandør 13 %.</p></div>
    </section>
    </div></div>`;

  // tabell
  let filter = "alle", sortKey = "id", sortDir = 1;
  const cols = [["id", "ID"], ["host", "Host"], ["port", "Port"], ["channel", "Kanal"], ["kex_state", "Tilstand"], ["kex_group", "Nøkkelutveksling"], ["tls", "TLS"], ["key", "Nøkkel"], ["vendor_detected", "Leverandør"]];
  const val = (s, k) => k === "tls" ? tlsSummary(s) : k === "key" ? keySummary(s) : s[k] ?? "";
  function drawTable() {
    const q = ($("#srch").value || "").toLowerCase();
    const rows = S.filter(s => (filter === "alle" || (filter === "hybrid" ? ["hybrid", "pq"].includes(s.kex_state) : s.kex_state === filter))
      && (!q || `${s.host} ${s.ip}`.toLowerCase().includes(q)))
      .sort((a, b) => String(val(a, sortKey)).localeCompare(String(val(b, sortKey)), "nb", { numeric: true }) * sortDir);
    $("#tbl").innerHTML = `<tr>${cols.map(([k, l]) => `<th data-k="${k}">${l}${sortKey === k ? (sortDir > 0 ? " ▲" : " ▼") : ""}</th>`).join("")}</tr>` +
      rows.map(s => `<tr class="r" data-id="${s.id}"><td class="mono">${s.id}</td><td>${esc(s.host)}${s.host !== s.ip ? `<div class="hint mono">${esc(s.ip)}</div>` : ""}</td>
        <td class="mono">${s.port}${s.transport === "udp" ? "/udp" : ""}</td><td>${CHAN[s.channel] || s.channel}</td>
        <td><span class="st"><i class="dot" style="background:${STATE[s.kex_state]?.color}"></i>${STATE[s.kex_state]?.label}</span></td>
        <td class="mono" style="font-size:12px">${esc(s.kex_group || "–")}</td><td>${esc(tlsSummary(s))}</td><td>${esc(keySummary(s))}</td><td>${esc(s.vendor_detected || "")}</td></tr>`).join("");
  }
  drawTable();
  $("#tbl").addEventListener("click", e => {
    const th = e.target.closest("th");
    if (th) { sortDir = sortKey === th.dataset.k ? -sortDir : 1; sortKey = th.dataset.k; return drawTable(); }
    const tr = e.target.closest("tr.r"); if (!tr) return;
    if (tr.nextElementSibling?.classList.contains("det")) return tr.nextElementSibling.remove();
    const s = S.find(x => x.id === tr.dataset.id);
    tr.insertAdjacentHTML("afterend", `<tr class="det"><td colspan="9">${detailHtml(s)}</td></tr>`);
  });
  $("#flt").addEventListener("click", e => { const c = e.target.closest(".chip"); if (!c) return; $$("#flt .chip").forEach(x => x.classList.remove("on")); c.classList.add("on"); filter = c.dataset.f; drawTable(); });
  $("#srch").addEventListener("input", drawTable);
  app.addEventListener("click", e => { const b = e.target.closest("button.cp"); if (!b) return; navigator.clipboard?.writeText(b.parentElement.textContent.replace(/^Kopier/, "")); b.textContent = "Kopiert"; });
  $("#fp").addEventListener("click", async () => { const t = await (await fetch(`/api/scans/${d.id}/footprints.txt`)).text(); await navigator.clipboard?.writeText(t); $("#fp").textContent = "Kopiert ✓"; });
  $("#prt").addEventListener("click", () => window.print());
  $("#rescan").addEventListener("click", async () => { const r = await api("/api/scans", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ...d.request, name: d.name }) }); go(`/scan/${r.id}`); });

  // aktiv seksjon i innholdsfortegnelsen
  const links = $$(".toc a");
  const obs = new IntersectionObserver(es => es.forEach(en => { if (en.isIntersecting) links.forEach(a => a.classList.toggle("on", a.getAttribute("href") === "#" + en.target.id)); }), { rootMargin: "-30% 0px -60% 0px" });
  $$("section.rs").forEach(s => obs.observe(s));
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
  if (s.hybrid_probe) h += kv("Hybrid-probe", esc(`${s.hybrid_probe.version}, gruppe ${s.hybrid_probe.group}${s.hybrid_probe.hrr ? " (HelloRetryRequest)" : ""}, ${s.hybrid_probe.cipher}`));
  if (s.negotiated_cipher) h += kv("Forhandlet", esc(`${s.negotiated_version} ${s.negotiated_cipher}`));
  if (s.server_header) h += kv("Server", esc(s.server_header));
  if (s.weak_ciphers) h += kv("Svake chiffer", esc(s.weak_ciphers.join(", ")));
  if (s.banner) h += kv("Banner", `<span class="mono">${esc(s.banner)}</span>`);
  if (s.kex) h += kv("SSH KEX", `<span class="mono">${esc(s.kex.join(", "))}</span>`);
  if (s.hostkey) h += kv("Vertsnøkkelalg.", `<span class="mono">${esc(s.hostkey.join(", "))}</span>`);
  if (s.enc_s2c) h += kv("Chiffer", `<span class="mono">${esc(s.enc_s2c.join(", "))}</span>`);
  if (s.mac_s2c) h += kv("MAC", `<span class="mono">${esc(s.mac_s2c.join(", "))}</span>`);
  if (s.chosen) h += kv("IKE valgt", esc(Object.entries(s.chosen).filter(([k, v]) => v && k !== "dh_id").map(([k, v]) => `${k.toUpperCase()} ${v}`).join(" · ")));
  if (s.chosen) h += kv("RFC 9242 / fragmentering", `${s.intermediate ? "ja" : "nei"} / ${s.fragmentation ? "ja" : "nei"}`);
  if (s.weak_accepted) h += kv("Godtok svakt forslag", esc(`${s.weak_accepted.encr} / ${s.weak_accepted.dh}`));
  if (s.scores) h += kv("Delscore", esc(Object.entries(s.scores).filter(([, v]) => v != null).map(([k, v]) => `${k} ${v}`).join(" · ")));
  h += `</div>`;
  if (s.chain?.length) h += `<div style="margin-top:8px"><b style="color:var(--tx)">Sertifikatkjede</b>${s.chain.map((c, i) =>
    `<div class="mono" style="font-size:12px">${i}: ${esc(c.subject)} ← ${esc(c.issuer)} · ${esc(c.key.label)} · ${esc(c.sig_hash)} · ${c.lifetime_days} d levetid · ${c.expired ? '<span class="err">UTLØPT</span>' : `${c.days_left} d igjen`}${c.self_signed ? " · selvsignert" : ""}</div>`).join("")}</div>`;
  if (s.errors?.length) h += `<div class="hint" style="margin-top:6px">${s.errors.map(esc).join(" · ")}</div>`;
  return h;
}
function matrixHtml(M) {
  if (!M.channels.length) return `<div class="hint">Ingen tjenester.</div>`;
  const max = Math.max(1, ...M.channels.flatMap(c => M.states.map(s => M.grid[c][s])));
  const cell = (st, n) => {
    const a = n ? 0.18 + 0.82 * n / max : 0;
    const base = { hybrid: "16,185,129", classical: "245,158,11", draft: "234,179,8", unverifiable: "139,92,246" }[st];
    return `<div class="c" style="background:rgba(${base},${a.toFixed(2)});color:${n ? "#fff" : "var(--tx3)"}">${n || "·"}</div>`;
  };
  return `<div class="matrix" style="grid-template-columns:140px repeat(${M.states.length},1fr)">
    <div></div>${M.states.map(s => `<div class="h">${STATE[s].label}</div>`).join("")}
    ${M.channels.map(c => `<div class="rl">${CHAN[c] || c}</div>${M.states.map(s => cell(s, M.grid[c][s])).join("")}`).join("")}</div>
    <div class="hint" style="margin-top:10px">Rader er sortert etter kanalverdi: øverste rader veier tyngst i «høst nå, dekrypter senere».</div>`;
}
function inventoryHtml(I) {
  const kexColor = k => /MLKEM|mlkem|sntrup|ML-KEM/.test(k) ? "var(--hybrid)" : "var(--classical)";
  const verColor = k => /1\.3/.test(k) ? "var(--hybrid)" : /1\.2/.test(k) ? "var(--medium)" : "var(--high)";
  const keyColor = k => /ML-DSA/.test(k) ? "var(--hybrid)" : /RSA-(512|768|1024)\b/.test(k) ? "var(--high)" : "var(--medium)";
  const sshColor = k => /mlkem|sntrup/.test(k) ? "var(--hybrid)" : /sha1$|group1-/.test(k) ? "var(--high)" : "var(--medium)";
  let dom = "";
  for (const [d, info] of Object.entries(I.domains || {})) {
    const ds = info.dnssec || {};
    dom += `<div class="hb"><b>${esc(d)}</b> · DNSSEC: ${ds.signed ? esc(ds.algorithms.join(", ")) : "ikke signert"}<br>
      DKIM: ${(info.dkim || []).length ? info.dkim.map(k => `<span class="tag ${k.bits && k.bits < 2048 ? "err" : ""}">${esc(k.selector)} ${k.revoked ? "tilbakekalt" : (k.bits || "?") + " bit"}</span>`).join(" ") : "ingen kjente selektorer funnet"}</div>`;
  }
  return `<div class="inv">
    <div class="card"><h3>Nøkkelutvekslingsgrupper</h3>${hbars(I.kex_groups, kexColor)}</div>
    <div class="card"><h3>TLS-versjoner som godtas</h3>${hbars(I.tls_versions, verColor)}</div>
    <div class="card"><h3>Sertifikatnøkler (blad)</h3>${hbars(I.cert_keys, keyColor)}</div>
    <div class="card"><h3>Sertifikatlevetid</h3>${hbars(I.lifetimes, k => k.startsWith("≤ 100") ? "var(--low)" : k.startsWith("≤ 398") ? "var(--medium)" : "var(--elevated)")}</div>
    <div class="card"><h3>SSH-nøkkelutveksling (tilbudt)</h3>${hbars(I.ssh_kex, sshColor)}</div>
    <div class="card"><h3>SSH-vertsnøkler</h3>${hbars(I.ssh_hostkeys, k => /rsa (512|768|1024)$/.test(k) ? "var(--high)" : "var(--medium)")}</div>
    <div class="card"><h3>IKEv2 (valgt forslag)</h3>${hbars(I.ike, kexColor)}</div>
    <div class="card"><h3>Leverandører / plattform</h3>${hbars(I.vendors, "var(--unver)")}</div>
    ${dom ? `<div class="card" style="grid-column:1/-1"><h3>DNS: DNSSEC og DKIM</h3>${dom}</div>` : ""}</div>`;
}

route();
