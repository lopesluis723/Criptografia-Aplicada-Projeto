"use strict";
/* SIREN console - vanilla JS, no external dependencies. */

if (/[?&]theme=light/.test(location.search)) document.documentElement.dataset.theme = "light";
const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];
function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") e.className = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? "" : v);
  }
  for (const k of kids.flat()) {
    if (k === null || k === undefined || k === false) continue;
    e.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return e;
}
const SVGNS = "http://www.w3.org/2000/svg";
function s(tag, attrs, ...kids) {
  const e = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v);
  for (const k of kids) e.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return e;
}
const api = {
  get: (p) => fetch(p, { cache: "no-store" }).then((r) => r.json()),
  post: (p, b) => fetch(p, { method: "POST", headers: { "Content-Type": "application/json" },
                             body: JSON.stringify(b || {}) })
    .then(async (r) => { const j = await r.json(); if (!r.ok) throw new Error(j.error || r.statusText); return j; }),
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function toast(msg, ms = 3200) {
  const t = $("#toast"); t.textContent = msg; t.classList.remove("hidden");
  clearTimeout(toast._t); toast._t = setTimeout(() => t.classList.add("hidden"), ms);
}
const fmtTime = (ts) => { const d = new Date(ts * 1000);
  return d.toLocaleTimeString("pt-PT", { hour12: false }) + "." + String(d.getMilliseconds()).padStart(3, "0"); };
const isoShort = (iso) => (iso || "").replace("T", " ").replace(/\.\d+Z$/, "Z");
/* observation periods must end before the TSA time-stamp: use the recent past */
const isoAgo = (min) => new Date(Date.now() - min * 60000).toISOString().replace(/\.\d+Z$/, "Z");
const period = (fromMin, toMin) => ({ start: isoAgo(fromMin), end: isoAgo(toMin) });

const S = { state: null, events: [], evTotal: 0, sel: null, selEv: null, scenario: false, tab: "flows" };

const PRETTY = { mix1: "Mix 1", mix2: "Mix 2", broker: "Broker", tsa: "TSA", fc: "Coordenador", arbiter: "Árbitro" };
const pretty = (a) => (a || "").startsWith("member:") ? a.slice(7) : (PRETTY[a] || a);
const EVPT = { send: "envia", recv: "recebe", store: "guarda", reject: "rejeita", open: "abre escrow" };

/* ------------------------------------------------------------------ tabs */
function showTab(t) {
  S.tab = t;
  $$("nav.tabs button").forEach((b) => b.classList.toggle("on", b.dataset.tab === t));
  $$(".tab").forEach((x) => x.classList.toggle("on", x.id === "tab-" + t));
  try { localStorage.setItem("siren-tab", t); } catch (e) { /* ignore */ }
  if (t === "log") loadLog();
  if (t === "who") renderWhoSelect();
  if (t === "audit") pollAudit();
}
$$("nav.tabs button").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.tab)));

/* ------------------------------------------------------------------ topology */
const NODES = {
  mix1: { x: 370, y: 105, t: "Mix 1", s: "vê o IP de quem envia" },
  mix2: { x: 555, y: 105, t: "Mix 2", s: "vê só o próximo salto" },
  broker: { x: 745, y: 205, t: "Broker", s: "cifra + token cego" },
  tsa: { x: 915, y: 75, t: "TSA", s: "apenas hashes" },
  fc: { x: 470, y: 330, t: "Coordenador", s: "inscrição · roster · tokens" },
  arbiter: { x: 915, y: 335, t: "Árbitro", s: "só reports disputados" },
};
const COLORS = { msg: "var(--c-msg)", fetch: "var(--c-fetch)", tsa: "var(--c-tsa)", fc: "var(--c-fc)",
                 arb: "var(--c-arb)", bad: "var(--c-bad)" };
const paths = {};
let topoMembers = "";

function drawTopo(members) {
  const key = members.map((m) => m.id + m.status).join("|");
  if (key === topoMembers) return;
  topoMembers = key;
  const svg = $("#topo");
  svg.innerHTML = "";
  for (const k of Object.keys(paths)) delete paths[k];
  const n = Math.max(members.length, 1);
  members.forEach((m, i) => {
    NODES["m:" + m.id] = { x: 95, y: 40 + (n === 1 ? 160 : (i * 320) / (n - 1)), t: m.id, s: m.status === "revoked" ? "revogado" : (m.online ? "AS" + m.asn : "offline"), member: true, status: m.status, online: m.online };
  });
  const edges = [["mix1", "mix2"], ["mix2", "broker"], ["mix2", "arbiter"], ["fc", "broker"], ["arbiter", "broker"],
    ["broker", "tsa"], ["arbiter", "tsa"]];
  members.forEach((m) => { edges.push(["m:" + m.id, "mix1"], ["broker", "m:" + m.id], ["m:" + m.id, "fc"]); });
  const g = s("g");
  svg.append(s("text", { x: 95, y: 18, "text-anchor": "middle", class: "group-label" }, "Membros"));
  svg.append(s("text", { x: 462, y: 50, "text-anchor": "middle", class: "group-label" }, "Rede de mistura (anonimato de rede)"));
  svg.append(g);
  for (const [a, b] of edges) g.append(edgePath(a, b));
  for (const [id, nd] of Object.entries(NODES)) {
    if (nd.member && !members.find((m) => "m:" + m.id === id)) { delete NODES[id]; continue; }
    const w = nd.member ? 150 : 140, hh = nd.member ? 34 : 44;
    const grp = s("g", { transform: `translate(${nd.x - w / 2},${nd.y - hh / 2})` });
    const r = s("rect", { width: w, height: hh, rx: 9, class: "n-box", id: "node-" + id.replace(":", "_") });
    if (nd.member && nd.status === "revoked") r.setAttribute("stroke-dasharray", "4 3");
    grp.append(r);
    grp.append(s("text", { x: w / 2, y: nd.member ? 15 : 19, "text-anchor": "middle", class: "n-title" }, nd.t));
    grp.append(s("text", { x: w / 2, y: nd.member ? 28 : 34, "text-anchor": "middle", class: "n-sub" }, nd.s));
    svg.append(grp);
  }
}
function edgePath(a, b) {
  const A = NODES[a], B = NODES[b];
  const k = a + "|" + b;
  const bend = a.startsWith("broker") && b.startsWith("m:") ? 40 : (b === "fc" ? -30 : 0);
  const mx = (A.x + B.x) / 2, my = (A.y + B.y) / 2 + bend;
  let cls = "edge";
  if (b === "fc" && a.startsWith("m:")) cls += " ghost";          // drawn only while a message travels
  if (a.startsWith("broker") && b.startsWith("m:")) cls += " faint";
  const p = s("path", { d: `M${A.x},${A.y} Q${mx},${my} ${B.x},${B.y}`, class: cls });
  if (a.startsWith("broker") && b.startsWith("m:")) p.setAttribute("stroke-dasharray", "3 5");
  paths[k] = p;
  return p;
}
const STATIC = /[?&]static=1/.test(location.search);   // screenshots: no animations
function animate(a, b, color) {
  const p = paths[a + "|" + b];
  if (!p || document.hidden || STATIC) return;
  const svg = $("#topo");
  const dot = s("circle", { r: 6, fill: color });
  svg.append(dot);
  const L = p.getTotalLength(), t0 = performance.now(), dur = 950;
  function step(t) {
    const f = Math.min(1, (t - t0) / dur);
    const pt = p.getPointAtLength(L * f);
    dot.setAttribute("cx", pt.x); dot.setAttribute("cy", pt.y);
    if (f < 1) requestAnimationFrame(step); else { dot.remove(); pulse(b, color); }
  }
  requestAnimationFrame(step);
}
function pulse(node, color) {
  const nd = NODES[node];
  if (!nd || document.hidden || STATIC) return;
  const c = s("circle", { cx: nd.x, cy: nd.y, r: 10, stroke: color, class: "pulse", opacity: 0.9 });
  $("#topo").append(c);
  const t0 = performance.now();
  function step(t) {
    const f = Math.min(1, (t - t0) / 700);
    c.setAttribute("r", 10 + f * 40); c.setAttribute("opacity", 0.9 * (1 - f));
    if (f < 1) requestAnimationFrame(step); else c.remove();
  }
  requestAnimationFrame(step);
}
function edgeFor(e) {
  const a = e.actor || "", p = e.peer || "";
  const colorOf = (k) => (k === "dispute" ? COLORS.arb : COLORS.msg);
  if (!e.ok) return { pulse: a.startsWith("member:") ? "m:" + a.slice(7) : a, color: COLORS.bad };
  if (a.startsWith("member:")) {
    const m = "m:" + a.slice(7);
    if (e.event === "send" && p === "mix1") return { from: m, to: "mix1", color: colorOf(e.kind) };
    if (e.event === "send" && p === "fc") return { from: m, to: "fc", color: COLORS.fc };
    if (e.event === "recv" && p === "broker") return { from: "broker", to: m, color: COLORS.fetch };
  }
  if (a === "mix1" && e.event === "send") return { from: "mix1", to: "mix2", color: COLORS.msg };
  if (a === "mix2" && e.event === "send") return { from: "mix2", to: p.startsWith("arbiter") ? "arbiter" : "broker",
                                                    color: p.startsWith("arbiter") ? COLORS.arb : COLORS.msg };
  if (a === "tsa" && e.event === "recv") return { from: p.split(" ")[0], to: "tsa", color: COLORS.tsa };
  if (a === "fc" && e.event === "send") return { from: "fc", to: "broker", color: COLORS.fc };
  if (a === "arbiter" && e.event === "send") return { from: "arbiter", to: "broker", color: COLORS.arb };
  if (a === "arbiter" && e.event === "open") return { pulse: "arbiter", color: COLORS.arb };
  if (a === "mix2" && e.kind === "cover-traffic") return { pulse: "mix2", color: "var(--mute)" };
  return null;
}

/* ------------------------------------------------------------------ events */
async function pollEvents() {
  try {
    const r = await api.get("/api/events?since=" + S.evTotal);
    if (r.total < S.evTotal) { S.events = []; S.evTotal = 0; return; }
    const fresh = r.events;
    S.evTotal += fresh.length;
    S.events.push(...fresh);
    if (S.events.length > 6000) S.events.splice(0, S.events.length - 6000);
    if (S.tab === "flows") {
      fresh.slice(-40).forEach((e, i) => setTimeout(() => {
        const x = edgeFor(e);
        if (!x) return;
        if (x.pulse) pulse(x.pulse, x.color); else animate(x.from, x.to, x.color);
      }, i * 60));
    }
    if (fresh.length) renderEvents();
    if (fresh.length && /[?&]pick=store/.test(location.search) && S.selEv === null) {
      const e = S.events.filter((x) => x.actor === "broker" && x.event === "store" && x.kind === "submission").pop();
      if (e) selectEvent(e);
    }
  } catch (e) { /* console restarting */ }
}
function evVisible(e) {
  if (!$("#f-fetch").checked && e.kind === "fetch") return false;
  if (!$("#f-ts").checked && e.kind === "timestamp-request") return false;
  const f = $("#f-actor").value;
  if (f && !(e.actor === f || (f === "members" && (e.actor || "").startsWith("member:")))) return false;
  return true;
}
function renderEvents() {
  const tb = $("#evtable tbody");
  const rows = [];
  for (let i = S.events.length - 1; i >= 0 && rows.length < 350; i--) {
    const e = S.events[i];
    if (!evVisible(e)) continue;
    rows.push(h("tr", { class: (e.ok ? "" : "bad-row ") + (S.selEv === e.i ? "sel" : ""), onclick: () => selectEvent(e) },
      h("td", { class: "mono nowrap" }, fmtTime(e.ts)),
      h("td", {}, h("b", {}, pretty(e.actor))),
      h("td", {}, EVPT[e.event] || e.event),
      h("td", {}, e.peer),
      h("td", {}, h("span", { class: "badge" + (e.ok ? "" : " bad") }, e.kind)),
      h("td", { class: "small" }, e.channel),
      h("td", { class: "mono" }, e.size ?? ""),
      h("td", { class: "small" }, e.identity),
      h("td", { class: "small" }, e.content + (e.note ? " — " + e.note : ""))));
  }
  tb.replaceChildren(...rows);
}
["#f-fetch", "#f-ts", "#f-actor"].forEach((x) => $(x).addEventListener("change", renderEvents));

function selectEvent(e) {
  S.selEv = e.i;
  renderEvents();
  const chain = traceChain(e);
  const box = $("#evdetail");
  box.replaceChildren(
    h("div", {}, h("b", {}, pretty(e.actor)), " ", EVPT[e.event] || e.event, " ", h("span", { class: "badge" }, e.kind)),
    h("table", { class: "who small" },
      ...[["origem vista", e.peer], ["canal", e.channel], ["bytes", e.size], ["identidade conhecida", e.identity],
          ["conteúdo visível", e.content], ["campos em claro", (e.fields || []).join(", ") || "—"],
          ["nota", e.note || "—"], ["digest entrada", e.din || "—"], ["digest saída", e.dout || "—"]]
        .map(([k, v]) => h("tr", {}, h("th", {}, k), h("td", { class: k.startsWith("digest") ? "mono" : "" }, v ?? "—")))),
    h("h3", {}, chain.length > 1 ? `Caminho completo desta mensagem (${chain.length} observações)` : "Sem saltos correlacionados"),
    ...chain.map((c) => h("div", { class: "rep" },
      h("div", { class: "rep-h" }, h("span", {}, h("b", {}, pretty(c.actor)), " ", EVPT[c.event] || c.event),
        h("span", { class: "meta mono" }, fmtTime(c.ts))),
      h("div", { class: "small" }, h("span", { class: "muted" }, "identidade: "), c.identity),
      h("div", { class: "small" }, h("span", { class: "muted" }, "conteúdo: "), c.content)))
  );
}
function traceChain(e) {
  const D = new Set([e.din, e.dout].filter(Boolean));
  if (!D.size) return [e];
  const out = new Set([e]);
  let grew = true, rounds = 0;
  while (grew && rounds++ < 8) {
    grew = false;
    for (const x of S.events) {
      if (out.has(x)) continue;
      if ((x.din && D.has(x.din)) || (x.dout && D.has(x.dout))) {
        out.add(x); grew = true;
        if (x.din) D.add(x.din);
        if (x.dout) D.add(x.dout);
      }
    }
  }
  return [...out].sort((a, b) => a.ts - b.ts);
}

/* ------------------------------------------------------------------ state */
async function pollState() {
  let st;
  try { st = await api.get("/api/state"); } catch (e) { return; }
  S.state = st;
  const boot = $("#boot");
  if (!st.status.ready) {
    boot.classList.remove("hidden");
    $("#bootmsg").textContent = st.status.message || st.status.phase;
    return;
  }
  boot.classList.add("hidden");
  renderHeader(st);
  drawTopo(st.members);
  renderMembers(st);
  if (S.tab === "who" && !$("#who-report").options.length) renderWhoSelect();
  const opts = ["", "members", "mix1", "mix2", "broker", "tsa", "fc", "arbiter"];
  const sel = $("#f-actor");
  if (sel.options.length !== opts.length) {
    sel.replaceChildren(...opts.map((o) => h("option", { value: o }, o ? (o === "members" ? "membros" : pretty(o)) : "todos os componentes")));
  }
}
function renderHeader(st) {
  const b = (st.services.broker || {}).stats || {};
  $("#chips").replaceChildren(
    h("span", { class: "chip" }, "época ", h("b", {}, b.epoch ?? "?")),
    h("span", { class: "chip" }, h("b", {}, b.active_members ?? "?"), " membros ativos"),
    h("span", { class: "chip" }, h("b", {}, b.entries ?? "?"), " entradas no broker"),
    h("span", { class: "chip" }, h("b", {}, b.spent_tokens ?? "?"), " tokens gastos"),
    h("span", { class: "chip" }, h("b", {}, S.evTotal), " observações"));
  $("#svc").replaceChildren(...Object.entries(st.services).map(([k, v]) =>
    h("span", { title: v.url }, h("i", { class: "dot" + (v.up ? " up" : "") }), PRETTY[k] || k)));
}

/* ------------------------------------------------------------------ members */
function curMember() {
  const ms = (S.state && S.state.members) || [];
  return ms.find((m) => m.id === S.sel) || ms[0];
}
function renderMembers(st) {
  if (!S.sel && st.members.length) S.sel = st.members[0].id;
  $("#mlist").replaceChildren(...st.members.map((m) => h("div", { class: "mitem" + (m.id === S.sel ? " sel" : ""),
      onclick: () => { S.sel = m.id; renderMembers(S.state); } },
    h("div", {}, h("div", { class: "nm" }, m.id), h("div", { class: "sub" }, `${m.name} · AS${m.asn}`)),
    h("div", { class: "row gap" },
      m.status === "revoked" ? h("span", { class: "badge bad" }, "revogado")
        : h("span", { class: "badge " + (m.online ? "ok" : "warn") }, m.online ? "online" : "offline"),
      h("span", { class: "badge", title: "tokens de admissão por usar" }, m.tokens + " tk")))));
  $("#activity").replaceChildren(...(st.activity || []).slice().reverse().map((a) =>
    h("div", { class: a.ok ? "" : "alarm" }, h("span", { class: "t" }, fmtTime(a.ts)), a.text)));
  const m = curMember();
  if (!m) return;
  $("#mview-title").textContent = "Perspetiva de " + m.id;
  $("#btn-online").textContent = m.online ? "Pôr offline" : "Voltar a ficar online";
  $("#btn-online").disabled = m.status === "revoked";
  $("#btn-revoke").disabled = m.status === "revoked";
  $("#btn-cover").disabled = m.status === "revoked";
  $("#mstatus").textContent = `época ${m.epoch} · processou o registo até #${m.last_seq} · ${m.tokens} tokens cegos por usar` +
    (m.status === "revoked" ? " · REVOGADO: já não consegue descarregar nem decifrar mensagens novas" : "");
  const reps = (m.reports || []).slice().reverse();
  $("#feed").replaceChildren(...(reps.length ? reps.map((r) => reportCard(m, r)) : [h("p", { class: "muted small" }, "Sem relatórios ainda.")]));
  $("#rejected").replaceChildren(...(m.rejected.length ? m.rejected.slice().reverse().map((r) =>
    h("div", { class: "rep" }, h("div", { class: "rep-h" }, h("span", {}, h("span", { class: "badge bad" }, r.type || r.kind), " #" + r.seq),
      h("span", { class: "meta" }, isoShort(r.time))), h("div", { class: "small" }, r.reason)))
    : [h("p", { class: "muted" }, "Nada rejeitado.")]));
}
function reportCard(m, r) {
  const c = r.content;
  const badges = [h("span", { class: "badge acc" }, c.incident_type), h("span", { class: "badge" }, c.severity),
    h("span", { class: "badge" }, c.recommended_mitigation)];
  if (r.mine) badges.push(h("span", { class: "badge warn", title: "só este membro sabe (a etiqueta coincide com a sua chave)" }, "meu"));
  if (r.i_corroborated) badges.push(h("span", { class: "badge ok" }, "corroborei"));
  if (r.dispute && !r.resolution) badges.push(h("span", { class: "badge warn" }, `disputado ${r.dispute.disputes}/${r.dispute.threshold}`));
  if (r.resolution) badges.push(h("span", { class: "badge bad" }, `ABERTO pelo Árbitro → ${r.resolution.member_id} (prova verificada)`));
  const active = m.status === "active";
  const pre = h("pre", { class: "json hidden" }, JSON.stringify(c, null, 2));
  return h("div", { class: "rep" },
    h("div", { class: "rep-h" },
      h("div", { class: "row gap" }, ...badges),
      h("div", { class: "meta" }, `#${r.seq} · TSA ${isoShort(r.time)} (série ${r.tst_serial}) · época ${r.epoch}`)),
    h("div", { class: "row gap", style: "margin-top:6px" },
      h("span", { class: "rep-t" }, `${r.corroborations} corroboração(ões) independente(s)`),
      h("span", { class: "meta mono" }, c.indicators.source_prefixes.join(", "))),
    h("div", { class: "row gap", style: "margin-top:8px" },
      h("button", { class: "btn sm", disabled: !active || r.mine || r.i_corroborated,
        title: r.mine ? "um membro não pode corroborar o próprio relatório" : "",
        onclick: () => doAction({ action: "corroborate", member: m.id, report_id: c.report_id }, "corroboração enviada") }, "Corroborar"),
      h("button", { class: "btn sm", disabled: !active || r.resolution,
        onclick: () => askDispute(m, c.report_id) }, "Disputar"),
      h("button", { class: "btn sm", onclick: () => pre.classList.toggle("hidden") }, "JSON"),
      h("button", { class: "btn sm", onclick: () => { S.whoReport = c.report_id; showTab("who"); } }, "Quem vê o quê"),
      (r.mine || r.i_corroborated) ? h("button", { class: "btn sm danger", disabled: !active,
        title: "ataque: o cliente honesto recusaria; aqui forçamos o envio para ver os outros membros rejeitarem",
        onclick: () => doAction({ action: "corroborate", member: m.id, report_id: c.report_id, force: true },
          "corroboração forçada enviada - veja se os membros a rejeitam") },
        r.mine ? "Ataque: auto-corroborar" : "Ataque: corroborar 2.ª vez") : null),
    pre);
}
async function doAction(body, okMsg) {
  try { await api.post("/api/action", body); toast(okMsg || "feito"); }
  catch (e) { toast("Erro: " + e.message, 5000); }
  setTimeout(pollState, 400);
}
function modal(html, onOk) {
  $("#modal-body").replaceChildren(...html);
  $("#modal").classList.remove("hidden");
  $("#modal-ok").onclick = () => { $("#modal").classList.add("hidden"); onOk(); };
  $("#modal-cancel").onclick = () => $("#modal").classList.add("hidden");
}
function askDispute(m, rid) {
  const ta = h("textarea", {}, "Relatório falso: o prefixo pertence à nossa rede.");
  modal([h("h2", {}, "Disputar relatório"), h("p", { class: "small muted" },
    "A disputa é anónima (assinatura em anel, sem escrow) e cifrada para o Árbitro. Inclui a chave de conteúdo do relatório, " +
    "única forma de o Árbitro o ler e abrir a identidade do autor."), ta],
    () => doAction({ action: "dispute", member: m.id, report_id: rid, reason: ta.value }, "disputa enviada ao Árbitro (via mixes)"));
}
$("#btn-online").addEventListener("click", () => { const m = curMember();
  doAction({ action: m.online ? "offline" : "online", member: m.id }, m.online ? m.id + " está offline" : m.id + " voltou e sincronizou"); });
$("#btn-cover").addEventListener("click", () => doAction({ action: "cover", member: curMember().id }, "pacote dummy enviado"));
$("#btn-revoke").addEventListener("click", () => { const m = curMember();
  modal([h("h2", {}, "Revogar " + m.id + "?"), h("p", { class: "small" },
    "O Coordenador inicia uma nova época: a chave sai do anel e da lista de destinatários, o token RSA da época muda e o certificado mTLS deixa de ser aceite.")],
    () => doAction({ action: "revoke", member: m.id }, m.id + " revogado")); });
$("#repform").addEventListener("submit", (ev) => {
  ev.preventDefault();
  const f = new FormData(ev.target);
  const list = (k, num) => String(f.get(k) || "").split(",").map((x) => x.trim()).filter(Boolean).map((x) => (num ? Number(x) : x));
  doAction({ action: "report", member: curMember().id, content: {
    incident_type: f.get("incident_type"), severity: f.get("severity"), recommended_mitigation: f.get("recommended_mitigation"),
    indicators: { source_prefixes: list("source_prefixes"), source_asns: list("source_asns", true),
                  destination_ports: list("destination_ports", true), protocols: list("protocols") },
    start: f.get("start"), end: f.get("end") } }, "relatório publicado anonimamente (a atravessar os mixes)");
});

/* ------------------------------------------------------------------ guided scenario */
$("#btn-scenario").addEventListener("click", runScenario);
async function runScenario() {
  if (S.scenario) return;
  const ids = (S.state.members || []).map((m) => m.id);
  const need = ["isp-atlantico", "campus-braga", "enterprise-norte", "isp-litoral", "isp-mallory"];
  if (!need.every((x) => ids.includes(x))) { toast("O cenário precisa dos membros de demonstração (use --fresh)."); return; }
  if ((S.state.members.find((m) => m.id === "isp-mallory") || {}).status === "revoked") {
    toast("isp-mallory já está revogado: reinicie com 'python -m siren console --fresh'."); return; }
  S.scenario = true;
  $("#btn-scenario").disabled = true;
  showTab("flows");
  const A = (b) => api.post("/api/action", b);
  const step = async (msg, fn, wait = 3500) => { toast(msg, wait); await fn(); await sleep(wait); };
  try {
    let r1, r3;
    await step("1/9 isp-atlantico publica um relatório DDoS (anónimo, via mixes)", async () => {
      r1 = (await A({ action: "report", member: "isp-atlantico", content: { incident_type: "ddos", severity: "high",
        recommended_mitigation: "rate_limiting", indicators: { source_prefixes: ["203.0.113.0/24", "2001:db8:abcd::/48"],
        source_asns: [64510, 64512], destination_ports: [53, 123], protocols: ["udp"] },
        ...period(50, 8) } })).result.report_id; });
    await step("2/9 campus-braga e enterprise-norte corroboram", async () => {
      await A({ action: "corroborate", member: "campus-braga", report_id: r1, comment: "Same reflection traffic at our border" });
      await A({ action: "corroborate", member: "enterprise-norte", report_id: r1 }); });
    await step("3/9 isp-litoral fica offline", () => A({ action: "offline", member: "isp-litoral" }), 1500);
    await step("4/9 isp-mallory publica um relatório FALSO (prefix hijacking de um prefixo legítimo)", async () => {
      r3 = (await A({ action: "report", member: "isp-mallory", content: { incident_type: "prefix_hijacking", severity: "critical",
        recommended_mitigation: "blackholing", indicators: { source_prefixes: ["192.0.2.0/24"], source_asns: [64502],
        destination_ports: [], protocols: ["bgp"] }, ...period(20, 17) } })).result.report_id; });
    await step("5/9 isp-mallory tenta corroborar o mesmo relatório duas vezes (a 2.ª é rejeitada por todos)", async () => {
      await A({ action: "corroborate", member: "isp-mallory", report_id: r1 });
      await A({ action: "corroborate", member: "isp-mallory", report_id: r1, force: true }); });
    await step("6/9 isp-atlantico tenta corroborar o próprio relatório (rejeitado)",
      () => A({ action: "corroborate", member: "isp-atlantico", report_id: r1, force: true }));
    await step("7/9 isp-litoral volta e recupera tudo o que perdeu", () => A({ action: "online", member: "isp-litoral" }), 2000);
    await step("8/9 enterprise-norte disputa o relatório falso → o Árbitro abre a identidade com prova", () =>
      A({ action: "dispute", member: "enterprise-norte", report_id: r3,
          reason: "AS64502 is our own ASN; 192.0.2.0/24 is legitimately announced by us." }), 6000);
    await step("9/9 o Coordenador revoga isp-mallory e isp-atlantico publica um novo relatório", async () => {
      await A({ action: "revoke", member: "isp-mallory", reason: "author of a false report" });
      await sleep(1500);
      await A({ action: "report", member: "isp-atlantico", content: { incident_type: "botnet_c2", severity: "high",
        recommended_mitigation: "filtering", indicators: { source_prefixes: ["198.51.100.0/24"], source_asns: [64511],
        destination_ports: [443], protocols: ["tcp"] }, ...period(12, 4) } }); }, 4000);
    toast("Cenário concluído. Veja 'Membros' (rejeições, resolução) e 'Quem vê o quê'.", 7000);
  } catch (e) { toast("Cenário interrompido: " + e.message, 6000); }
  S.scenario = false;
  $("#btn-scenario").disabled = false;
}

/* ------------------------------------------------------------------ who sees what */
function allReports() {
  const seen = new Map();
  for (const m of (S.state && S.state.members) || []) for (const r of m.reports || []) seen.set(r.report_id, r);
  return [...seen.values()].sort((a, b) => a.seq - b.seq);
}
function renderWhoSelect() {
  const sel = $("#who-report");
  const reps = allReports();
  sel.replaceChildren(...reps.map((r) => h("option", { value: r.report_id },
    `#${r.seq} ${r.content.incident_type} · ${r.content.severity} · ${r.report_id.slice(0, 8)}`)));
  if (S.whoReport && reps.find((r) => r.report_id === S.whoReport)) sel.value = S.whoReport;
  if (sel.value) loadWho(sel.value); else $("#who").replaceChildren(h("p", { class: "muted" }, "Ainda não há relatórios."));
}
$("#who-report").addEventListener("change", (e) => { S.whoReport = e.target.value; loadWho(e.target.value); });
async function loadWho(rid) {
  const v = await api.get("/api/view?report_id=" + encodeURIComponent(rid));
  if (v.error) return;
  const yes = (b, t) => h("span", { class: b ? "yes" : "no" }, b ? (t || "sim") : "não");
  const rows = [];
  for (const [mid, mv] of Object.entries(v.members)) {
    rows.push(h("tr", {}, h("td", {}, h("b", {}, mid), mv.is_author ? h("span", { class: "badge warn", style: "margin-left:6px" }, "autor (verdade de teste)") : null,
      mv.status === "revoked" ? h("span", { class: "badge bad", style: "margin-left:6px" }, "revogado") : null),
      h("td", {}, yes(mv.can_read)),
      h("td", {}, mv.knows_author ? h("span", { class: "yes" }, mv.is_author ? "sim (é o autor)" : "sim (após abertura pelo Árbitro)") : h("span", { class: "no" }, "não")),
      h("td", { class: "small" }, mv.can_read ? "Decifrou com a sua própria wrap; verificou anel, escrow, carimbo, frescura." :
        "Não é destinatário (revogado/entrou depois) ou não pôde descarregar.")));
  }
  const infra = [
    ["Mix 1", false, false, "Viu uma ligação TLS sem certificado vinda de um endereço de rede, com um pacote de tamanho fixo. Não sabe o que é nem o destino final (só 'mix2')."],
    ["Mix 2", false, false, "Viu um pacote vindo do Mix 1; sabe o destino (broker) mas não o remetente; o envelope continua cifrado ponta-a-ponta."],
    ["Broker", false, false, null],
    ["TSA", false, false, null],
    ["Coordenador", false, false, "Emitiu tokens cegos a todos os membros no início da época; não consegue ligá-los a esta submissão; não é destinatário."],
    ["Árbitro", v.arbiter.disputed && v.arbiter.status === "opened", v.arbiter.disputed && v.arbiter.status === "opened",
      v.arbiter.disputed ? `Recebeu ${v.arbiter.disputes} disputa(s) com a chave de conteúdo; estado: ${v.arbiter.status}` +
        (v.arbiter.opened_member ? ` → abriu o escrow: ${v.arbiter.opened_member}` : "") :
        "Nunca recebeu a chave deste relatório: nem o conteúdo nem o escrow lhe são acessíveis."],
  ];
  for (const [name, read, author, txt] of infra) {
    let detail = txt;
    if (name === "Broker") detail = h("div", {}, h("div", { class: "small" }, "Guardou exatamente isto (truncado):"),
      h("pre", { class: "json" }, JSON.stringify(v.broker_entry.body, null, 1)));
    if (name === "TSA") detail = h("div", {}, h("div", { class: "small" }, "Só recebeu o hash (imprint) e devolveu o token:"),
      h("pre", { class: "json" }, JSON.stringify(v.tsa_token, null, 1)));
    rows.push(h("tr", {}, h("td", {}, h("b", {}, name)), h("td", {}, yes(read, "sim (só porque foi disputado)")),
      h("td", {}, author ? h("span", { class: "alarm" }, "sim (abertura com prova)") : h("span", { class: "no" }, "não")), h("td", { class: "small" }, detail)));
  }
  $("#who").replaceChildren(
    h("div", { class: "row gap" }, h("span", { class: "badge acc" }, v.content.incident_type),
      h("span", { class: "small muted" }, `#${v.seq} · TSA ${isoShort(v.time)} · época ${v.epoch} · ${v.corroborations} corroborações`),
      v.ground_truth_author ? h("span", { class: "small" }, "autor real (só a consola de testes sabe): ", h("b", {}, v.ground_truth_author)) : null),
    h("table", { class: "who", style: "margin-top:10px" },
      h("thead", {}, h("tr", {}, h("th", {}, "parte"), h("th", {}, "lê o conteúdo?"), h("th", {}, "sabe quem é o autor?"), h("th", {}, "o que tem"))),
      h("tbody", {}, ...rows)),
    h("h3", {}, "Conteúdo (o que os membros ativos leem)"),
    h("pre", { class: "json" }, JSON.stringify(v.content, null, 2)));
}

/* ------------------------------------------------------------------ broker log */
async function loadLog() {
  const r = await api.get("/api/log");
  $("#logtable tbody").replaceChildren(...r.entries.slice().reverse().map((e) => h("tr", {},
    h("td", { class: "mono" }, e.seq),
    h("td", {}, h("span", { class: "badge " + (e.kind === "roster" ? "" : e.kind === "arbiter" ? "warn" : "acc") }, e.kind)),
    h("td", {}, e.epoch),
    h("td", { class: "mono" }, e.tst.serial),
    h("td", { class: "mono nowrap" }, isoShort(e.tst.gen_time)),
    h("td", {}, e.roster ? e.roster.members.length + " (roster público)" : e.opaque.wraps + " wraps"),
    h("td", { class: "mono" }, e.roster ? `roster: ${e.roster.reason}; ativos: ${e.roster.members.join(", ")}` +
        (e.roster.revoked.length ? `; revogados: ${e.roster.revoked.join(", ")}` : "")
      : `ct: ${e.opaque.ct_head}… (${e.opaque.ct_b64_chars} chars) · kc ${e.opaque.kc.slice(0, 12)}…` +
        (e.opaque.token_nonce ? ` · token ${e.opaque.token_nonce.slice(0, 12)}…` : " · (publicado pelo Árbitro)")))));
}

/* ------------------------------------------------------------------ audit */
$("#btn-audit").addEventListener("click", async () => { await api.post("/api/audit"); toast("auditoria iniciada (≈ 40 s)"); pollAudit(); });
let auditTimer = null;
async function pollAudit() {
  const a = await api.get("/api/audit");
  $("#auditlog").textContent = (a.log || []).join("\n");
  $("#auditlog").scrollTop = 1e9;
  $("#btn-audit").disabled = a.running;
  if (a.result) renderAudit(a.result);
  clearTimeout(auditTimer);
  if (a.running) auditTimer = setTimeout(pollAudit, 1000);
}
function renderAudit(res) {
  const out = [h("div", { class: "card" }, h("div", { class: "row gap" },
    h("span", { class: "badge " + (res.passed ? "ok" : "bad") }, res.passed ? "TODOS OS REQUISITOS CUMPRIDOS" : "HÁ FALHAS"),
    h("span", {}, `${res.total - res.failed}/${res.total} verificações · ${res.duration_s} s`)))];
  for (const r of Object.values(res.requirements)) {
    out.push(h("section", { class: "req" }, h("header", {}, h("h2", {}, r.title),
      h("span", { class: "badge " + (r.passed ? "ok" : "bad") }, `${r.passed ? "PASS" : "FAIL"} · ${r.checks.filter((c) => c.passed).length}/${r.checks.length}`)),
      ...r.checks.map((c) => h("div", { class: "chk" }, h("div", { class: "row gap" },
        h("span", { class: "badge " + (c.passed ? "ok" : "bad") }, c.passed ? "PASS" : "FAIL"),
        h("code", { class: "mono" }, c.id), h("span", {}, c.title)),
        h("ul", {}, ...c.evidence.map((e) => h("li", {}, e)))))));
  }
  $("#auditres").replaceChildren(...out);
}
$("#btn-leak").addEventListener("click", async () => {
  const r = await api.post("/api/leak");
  const rows = Object.entries(r.services).map(([svc, hits]) => {
    const bad = hits.filter((x) => !x.allowed);
    return h("tr", {}, h("td", {}, h("b", {}, PRETTY[svc] || svc)),
      h("td", {}, bad.length ? h("span", { class: "alarm" }, bad.length + " fuga(s)") : h("span", { class: "yes" }, "limpo")),
      h("td", { class: "small" }, hits.filter((x) => x.allowed).length ? `${hits.filter((x) => x.allowed).length} ocorrência(s) permitida(s): id de relatório disputado` : "—",
        bad.length ? " · " + bad.map((x) => `${x.marker} em ${x.file}`).join("; ") : ""));
  });
  $("#leak").replaceChildren(
    h("p", {}, h("span", { class: "badge " + (r.clean ? "ok" : "bad") }, r.clean ? "nenhuma fuga" : "FUGA DETETADA"),
      ` ${r.markers} marcadores de conteúdo procurados · ${r.time}`),
    h("table", { class: "who" }, h("tbody", {}, ...rows,
      h("tr", {}, h("td", {}, h("b", {}, "Entradas anónimas do broker")), h("td", {}, r.anon_identity_hits.length ? h("span", { class: "alarm" }, "ligação a membro!") : h("span", { class: "yes" }, "sem identidades")), h("td", { class: "small" }, "ids de membros procurados em todas as entradas não-roster")),
      h("tr", {}, h("td", {}, h("b", {}, "Observações da consola")), h("td", {}, r.trace_hits.length ? h("span", { class: "alarm" }, r.trace_hits.length + " fuga(s)") : h("span", { class: "yes" }, "limpo")), h("td", { class: "small" }, "os eventos de traço só contêm metadados")))));
});

/* ------------------------------------------------------------------ main loop */
{ const f = $("#repform"); const p = period(45, 5); f.elements.start.value = p.start; f.elements.end.value = p.end; }
try {
  const hashTab = (location.hash || "").slice(1);
  const t = ["flows", "members", "who", "log", "audit"].includes(hashTab) ? hashTab : localStorage.getItem("siren-tab");
  if (t) showTab(t);
} catch (e) { /* ignore */ }
pollState();
pollEvents();
setInterval(pollState, 1500);
setInterval(pollEvents, 700);
setInterval(() => { if (S.tab === "log") loadLog(); }, 3000);
