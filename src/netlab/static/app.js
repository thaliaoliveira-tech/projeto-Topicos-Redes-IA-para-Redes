"use strict";

const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const pct = (v, d = 0) => (v === null || v === undefined ? "—" : `${(100 * v).toFixed(d)}%`);
const hora = (t) => new Date(t * 1000).toLocaleTimeString("pt-BR", { hour12: false });
const NOME_TIPO = {
  falha_enlace: "Falha de enlace", degradacao: "Degradação", congestionamento: "Congestionamento",
  previsao_congestionamento: "Previsão de saturação", ddos: "DDoS", varredura: "Varredura", anomalia: "Anomalia (ML)",
};
const NOME_MODO = { estatico: "Estático", reativo: "Reativo (OSPF)", ia: "IA + escudo" };

let cy = null;
let estado = null;
let enlaceSel = null;
let hostSel = null;
let sondaSel = null;
let grafEnlace = null;
let grafSonda = null;
let arrastandoCarga = false;
let rotulos = {};

function corUtil(u) {
  if (u >= 0.95) return "#f85149";
  if (u >= 0.85) return "#f0883e";
  if (u >= 0.6) return "#d29922";
  return "#2ea043";
}

async function api(url, corpo) {
  try {
    const r = await fetch(url, {
      method: corpo === undefined ? "GET" : "POST",
      headers: { "Content-Type": "application/json" },
      body: corpo === undefined ? undefined : JSON.stringify(corpo),
    });
    const j = await r.json();
    if (j && j.ok === false) aviso(j.erro);
    return j;
  } catch (e) {
    aviso("Sem conexão com o servidor do laboratório.");
    return null;
  }
}

function aviso(msg) {
  const el = document.createElement("div");
  el.textContent = msg;
  Object.assign(el.style, {
    position: "fixed", bottom: "20px", left: "50%", transform: "translateX(-50%)", background: "#3a1d1d",
    color: "#ffd7d5", border: "1px solid #f85149", padding: "10px 16px", borderRadius: "8px", zIndex: 99, maxWidth: "90vw",
  });
  document.body.appendChild(el);
  setTimeout(() => el.remove(), 4500);
}

// ---------------------------------------------------------------- grafo
function montarGrafo(topo) {
  rotulos = {};
  const elementos = [];
  for (const n of topo.nos) {
    rotulos[n.id] = n.rotulo;
    elementos.push({
      group: "nodes",
      data: { id: n.id, label: n.tipo === "switch" ? n.rotulo : n.id, tipo: n.tipo, papel: n.papel },
      position: { x: n.x, y: n.y },
    });
  }
  for (const e of topo.enlaces) {
    elementos.push({
      group: "edges",
      data: { id: e.id, source: e.a, target: e.b, nucleo: e.nucleo ? 1 : 0, cor: "#2ea043", w: 3, rotulo: "" },
    });
  }
  cy = cytoscape({
    container: $("#cy"),
    elements: elementos,
    layout: { name: "preset", fit: true, padding: 30 },
    minZoom: 0.4, maxZoom: 3, wheelSensitivity: 0.2,
    style: [
      { selector: "node[tipo='switch']", style: {
        shape: "round-rectangle", width: 58, height: 30, "background-color": "#1c2836", "border-width": 2,
        "border-color": "#39c5cf", label: "data(label)", color: "#e6edf3", "font-size": 11, "font-weight": 600,
        "text-valign": "center", "text-halign": "center" } },
      { selector: "node[tipo='host']", style: {
        width: 16, height: 16, label: "data(label)", color: "#8b98a8", "font-size": 9,
        "text-valign": "bottom", "text-margin-y": 3, "border-width": 0 } },
      { selector: "node[papel='cliente']", style: { "background-color": "#4493f8" } },
      { selector: "node[papel='servidor']", style: { shape: "round-rectangle", width: 22, height: 22, "background-color": "#2ea043" } },
      { selector: "node[papel='atacante']", style: { shape: "triangle", width: 20, height: 20, "background-color": "#f85149" } },
      { selector: "node.mitigado", style: { "border-width": 3, "border-color": "#f2cc60", "border-style": "dashed" } },
      { selector: "node.sel", style: { "underlay-color": "#39c5cf", "underlay-opacity": 0.35, "underlay-padding": 7 } },
      { selector: "edge", style: {
        "curve-style": "straight", width: "data(w)", "line-color": "data(cor)", label: "data(rotulo)", "font-size": 9,
        color: "#c3ccd6", "text-background-color": "#0b0f14", "text-background-opacity": 0.85, "text-background-padding": 2,
        "text-background-shape": "roundrectangle" } },
      { selector: "edge[nucleo=0]", style: { width: 1.2, "line-color": "#2c3a4a", label: "" } },
      { selector: "edge.trafego", style: { "line-style": "dashed", "line-dash-pattern": [9, 5] } },
      { selector: "edge.down", style: { "line-style": "dotted", "line-color": "#5a6573", color: "#f85149", "font-weight": 700 } },
      { selector: "edge.alerta", style: { "underlay-color": "#f85149", "underlay-opacity": 0.22, "underlay-padding": 6 } },
      { selector: "edge.degradado", style: { "underlay-color": "#a371f7", "underlay-opacity": 0.4, "underlay-padding": 7 } },
      { selector: "edge.caminho", style: { "underlay-color": "#39c5cf", "underlay-opacity": 0.55, "underlay-padding": 5 } },
      { selector: "edge.sel", style: { "underlay-color": "#ffffff", "underlay-opacity": 0.3, "underlay-padding": 8 } },
    ],
  });
  cy.on("tap", "edge", (ev) => {
    const e = ev.target;
    if (e.data("nucleo")) selecionarEnlace(e.id());
  });
  cy.on("tap", "node[tipo='host']", (ev) => selecionarHost(ev.target.id()));
  cy.on("tap", (ev) => {
    if (ev.target === cy) { hostSel = null; sondaSel = null; enlaceSel = null; renderDetalhe(); destacar(); }
  });
  // reajusta o mapa sempre que o quadro muda de tamanho (o painel cresce depois do 1º render)
  let ajuste = null;
  new ResizeObserver(() => {
    clearTimeout(ajuste);
    ajuste = setTimeout(() => { if (cy) { cy.resize(); cy.fit(undefined, 30); } }, 120);
  }).observe($("#cy"));
  // "formigas" andando nos enlaces com tráfego: velocidade proporcional ao uso
  let fase = 0;
  setInterval(() => {
    if (!cy || !estado || !estado.enlaces) return;
    fase += 1;
    cy.batch(() => {
      cy.edges(".trafego").forEach((e) => {
        const d = estado.enlaces[e.id()];
        const vel = 0.6 + 4 * Math.min(d ? d.util : 0, 1);
        e.style("line-dash-offset", -fase * vel);
      });
    });
  }, 90);
}

function nomeEnlace(id) {
  const e = estado.topologia.enlaces.find((x) => x.id === id);
  return e ? `${rotulos[e.a] || e.a}–${rotulos[e.b] || e.b}` : id;
}

function atualizarGrafo() {
  if (!cy || !estado.enlaces) return;
  const host = estado.topologia.nos.filter((n) => n.tipo === "host");
  cy.batch(() => {
    for (const [id, d] of Object.entries(estado.enlaces)) {
      const e = cy.getElementById(id);
      if (!e.length) continue;
      e.data("cor", d.up ? corUtil(d.util) : "#5a6573");
      e.data("w", d.up ? 2.5 + 6 * Math.min(d.util, 1) : 2);
      e.data("rotulo", d.up ? `${Math.round(100 * d.util)}%${d.perda > 0.3 ? ` · perda ${d.perda.toFixed(1)}%` : ""}` : "✕ FALHA");
      e.toggleClass("down", !d.up);
      e.toggleClass("trafego", d.up && d.util > 0.03);
      e.toggleClass("degradado", d.alertas.includes("degradacao"));
      e.toggleClass("alerta", d.alertas.some((a) => a !== "degradacao"));
      e.toggleClass("sel", id === enlaceSel);
    }
    for (const h of host) {
      const n = cy.getElementById(h.id);
      n.toggleClass("mitigado", !!(estado.hosts[h.id] && estado.hosts[h.id].mitigado));
      n.toggleClass("sel", h.id === hostSel);
    }
  });
  destacar();
}

function enlacesAcesso(hosts) {
  return hosts.map((h) => {
    const n = estado.topologia.nos.find((x) => x.id === h);
    return n ? `${h}-${n.switch}` : null;
  }).filter(Boolean);
}

function destacar() {
  if (!cy) return;
  const ids = new Set();
  if (estado && estado.fluxos && hostSel) {
    for (const f of estado.fluxos) {
      if (f.src === hostSel || f.dst === hostSel) {
        f.enlaces.forEach((x) => ids.add(x));
        enlacesAcesso([f.src, f.dst]).forEach((x) => ids.add(x));
      }
    }
  }
  if (estado && estado.sondas && sondaSel) {
    const s = estado.sondas.find((x) => x.id === sondaSel);
    if (s) { s.enlaces.forEach((x) => ids.add(x)); enlacesAcesso([s.origem, s.destino]).forEach((x) => ids.add(x)); }
  }
  cy.batch(() => cy.edges().forEach((e) => e.toggleClass("caminho", ids.has(e.id()))));
}

function selecionarEnlace(id) {
  enlaceSel = id; hostSel = null; sondaSel = null;
  const tipo = $("#cen-tipo").value;
  if (tipo === "falha_enlace" || tipo === "degradacao") $("#cen-alvo").value = id;
  renderDetalhe(); atualizarGrafo(); carregarGraficoEnlace();
}

function selecionarHost(id) {
  hostSel = id; sondaSel = null;
  renderDetalhe(); atualizarGrafo();
}

function renderDetalhe() {
  const el = $("#detalhe");
  if (!estado || !estado.enlaces) return;
  if (enlaceSel && estado.enlaces[enlaceSel]) {
    const d = estado.enlaces[enlaceSel];
    const e = estado.topologia.enlaces.find((x) => x.id === enlaceSel);
    el.innerHTML = `<div class="linha"><span><b>${esc(nomeEnlace(enlaceSel))}</b> (${esc(enlaceSel)})</span>
      <span>Estado: <b class="${d.up ? "ok-txt" : "ruim-txt"}">${d.up ? "ativo" : "CAÍDO"}</b></span>
      <span>Capacidade: <b>${e.bw_mbps} Mbit/s</b> · atraso ${e.delay_ms} ms</span>
      <span>${esc(rotulos[e.a])}→${esc(rotulos[e.b])}: <b>${d.mbps_ab.toFixed(2)} Mbit/s</b> (${pct(d.util_ab)})</span>
      <span>${esc(rotulos[e.b])}→${esc(rotulos[e.a])}: <b>${d.mbps_ba.toFixed(2)} Mbit/s</b> (${pct(d.util_ba)})</span>
      <span>Perda: <b>${d.perda.toFixed(2)}%</b></span>
      <span>Previsão 10 s: p50 <b>${pct(d.p50)}</b> · p90 <b>${pct(d.p90)}</b></span>
      ${d.alertas.length ? `<span>Alertas: <b class="ruim-txt">${d.alertas.map((a) => NOME_TIPO[a] || a).join(", ")}</b></span>` : ""}</div>`;
  } else if (hostSel && estado.hosts[hostSel]) {
    const h = estado.hosts[hostSel];
    const n = estado.topologia.nos.find((x) => x.id === hostSel);
    const fl = estado.fluxos.filter((f) => f.src === hostSel || f.dst === hostSel);
    el.innerHTML = `<div class="linha"><span><b>${esc(n.rotulo)}</b> (${esc(hostSel)}, ${esc(n.ip)}, papel: ${esc(n.papel)})</span>
      <span>Envia: <b>${h.mbps_out.toFixed(2)} Mbit/s</b> · ${h.pps_out.toFixed(0)} pps</span>
      <span>Recebe: <b>${h.mbps_in.toFixed(2)} Mbit/s</b></span>
      <span>TCP SYN/s: <b class="${h.syn_s > (estado.ia.limiar_syn || 30) ? "ruim-txt" : ""}">${h.syn_s.toFixed(0)}</b></span>
      ${h.mitigado ? `<span><b class="meio-txt">SYN bloqueado na borda</b></span>` : ""}
      <span>Fluxos ativos destacados no mapa: <b>${fl.length}</b>${fl.some((f) => f.desviado) ? " (alguns desviados pela IA)" : ""}</span></div>`;
  } else {
    el.innerHTML = 'Clique num <b>enlace</b> para ver o gráfico e usá-lo como alvo, ou num <b>host</b> para ver os caminhos do tráfego dele.';
  }
}

// ---------------------------------------------------------------- gráficos
function criarGraficos() {
  const base = {
    animation: false, responsive: true, maintainAspectRatio: false,
    interaction: { mode: "index", intersect: false },
    plugins: { legend: { labels: { color: "#8b98a8", boxWidth: 12, font: { size: 11 } } } },
    scales: {
      x: { type: "linear", min: -180, max: 12, ticks: { color: "#6e7c8c", callback: (v) => `${v}s` }, grid: { color: "#1b2531" } },
      y: { ticks: { color: "#6e7c8c" }, grid: { color: "#1b2531" } },
    },
  };
  grafEnlace = new Chart($("#graf-enlace"), {
    type: "line",
    data: { datasets: [
      { label: "Utilização medida", data: [], borderColor: "#39c5cf", borderWidth: 2, pointRadius: 0, tension: 0.2 },
      { label: "Previsão p50 (+10 s)", data: [], borderColor: "#f2cc60", borderDash: [5, 4], borderWidth: 1.5, pointRadius: 0 },
      { label: "Banda p90", data: [], borderColor: "rgba(242,204,96,.35)", backgroundColor: "rgba(242,204,96,.12)", fill: "-1", borderWidth: 1, pointRadius: 0 },
      { label: "Capacidade", data: [{ x: -180, y: 100 }, { x: 12, y: 100 }], borderColor: "#f85149", borderDash: [3, 3], borderWidth: 1, pointRadius: 0 },
    ] },
    options: { ...base, scales: { ...base.scales, y: { ...base.scales.y, min: 0, suggestedMax: 110, ticks: { color: "#6e7c8c", callback: (v) => `${v}%` } } } },
  });
  grafSonda = new Chart($("#graf-sonda"), {
    type: "line",
    data: { datasets: [
      { label: "RTT (ms)", data: [], borderColor: "#4493f8", borderWidth: 2, pointRadius: 0, tension: 0.2, spanGaps: false },
      { label: "Limite SLA", data: [], borderColor: "#f85149", borderDash: [3, 3], borderWidth: 1, pointRadius: 0 },
    ] },
    options: { ...base, scales: { ...base.scales, x: { ...base.scales.x, max: 0 }, y: { ...base.scales.y, min: 0 } } },
  });
}

async function carregarGraficoEnlace() {
  if (!enlaceSel) return;
  const h = await api(`/api/historico/enlace/${encodeURIComponent(enlaceSel)}`);
  if (!h || !Array.isArray(h)) return;
  const agora = h.length ? h[h.length - 1].t : Date.now() / 1000;
  const ds = grafEnlace.data.datasets;
  ds[0].data = h.map((p) => ({ x: p.t - agora, y: p.up ? 100 * p.util : null }));
  ds[1].data = h.map((p) => ({ x: p.t - agora + 10, y: 100 * p.p50 }));
  ds[2].data = h.map((p) => ({ x: p.t - agora + 10, y: 100 * p.p90 }));
  $("#graf-enlace-titulo").textContent = `Utilização do enlace ${nomeEnlace(enlaceSel)} — medida vs. previsão com incerteza`;
  grafEnlace.update();
}

async function carregarGraficoSonda() {
  const id = sondaSel || (estado && estado.sondas && estado.sondas[0] && estado.sondas[0].id);
  if (!id) return;
  const h = await api(`/api/historico/sonda/${encodeURIComponent(id)}`);
  if (!h || !Array.isArray(h)) return;
  const agora = h.length ? h[h.length - 1].t : Date.now() / 1000;
  grafSonda.data.datasets[0].data = h.map((p) => ({ x: p.t - agora, y: p.rtt }));
  grafSonda.data.datasets[1].data = [{ x: -180, y: estado.topologia.sla_rtt_ms }, { x: 0, y: estado.topologia.sla_rtt_ms }];
  $("#graf-sonda-titulo").textContent = `Sondas de latência (SLA ≤ ${estado.topologia.sla_rtt_ms} ms, perda ≤ ${estado.topologia.sla_perda_pct}%) — gráfico: ${id}`;
  grafSonda.update();
}

// ---------------------------------------------------------------- painéis
function preencherAlvos() {
  if (!estado || !estado.topologia) return;
  const tipo = $("#cen-tipo").value;
  const sel = $("#cen-alvo");
  const atual = sel.value;
  let opcoes = [];
  if (tipo === "falha_enlace" || tipo === "degradacao") {
    opcoes = estado.topologia.enlaces.filter((e) => e.nucleo).map((e) => [e.id, `${nomeEnlace(e.id)} (${e.id})`]);
  } else if (tipo === "ddos" || tipo === "varredura") {
    opcoes = estado.topologia.nos.filter((n) => n.papel === "servidor").map((n) => [n.id, `${n.rotulo} (${n.id})`]);
  } else {
    opcoes = [["", "Fluxos pré-definidos da topologia"]];
  }
  sel.innerHTML = opcoes.map(([v, t]) => `<option value="${esc(v)}">${esc(t)}</option>`).join("");
  if (opcoes.some(([v]) => v === atual)) sel.value = atual;
  else if (enlaceSel && opcoes.some(([v]) => v === enlaceSel)) sel.value = enlaceSel;
  sel.disabled = tipo === "congestionamento";
}

function renderPaineis() {
  const s = estado;
  $("#descricao-topo").textContent = s.topologia ? s.topologia.descricao : "";
  const st = $("#status");
  st.className = "pilula";
  if (s.erro) { st.textContent = `erro: ${s.erro}`; st.classList.add("erro"); return; }
  if (!s.pronto) { st.textContent = "criando rede no Mininet…"; st.classList.add("aprendendo"); return; }
  if (!s.ia.treinado) { st.textContent = `aprendendo o normal ${s.ia.linha_base[0]}/${s.ia.linha_base[1]} s`; st.classList.add("aprendendo"); }
  else { st.textContent = "IA ativa · rede no ar"; st.classList.add("ok"); }

  document.querySelectorAll("#modos button").forEach((b) => b.classList.toggle("ativo", b.dataset.modo === s.modo));
  if (!arrastandoCarga) { $("#carga").value = s.carga; $("#carga-valor").textContent = `${Math.round(100 * s.carga)}%`; }

  // KPIs
  const slaM = s.sla[s.modo];
  $("#k-sla").textContent = slaM.violacao_pct === null ? "—" : `${slaM.violacao_pct.toFixed(1)}%`;
  $("#k-sla").className = slaM.violacao_pct > 10 ? "ruim-txt" : slaM.violacao_pct > 2 ? "meio-txt" : "ok-txt";
  $("#k-sla-sub").textContent = `modo ${NOME_MODO[s.modo]}, ${slaM.segundos} s observados`;
  const rtts = s.sondas.map((x) => x.rtt_ms).filter((x) => x !== null);
  $("#k-rtt").textContent = rtts.length ? `${(rtts.reduce((a, b) => a + b, 0) / rtts.length).toFixed(1)} ms` : "—";
  $("#k-rtt-sub").textContent = `${s.sondas.filter((x) => x.sla_ok).length}/${s.sondas.length} sondas dentro do SLA`;
  $("#k-alertas").textContent = s.alertas.length;
  $("#k-alertas-sub").textContent = `${s.pendentes.length} ação(ões) aguardando aprovação`;
  const av = s.avaliacao;
  $("#k-precisao").textContent = pct(av.precisao);
  $("#k-precisao-sub").textContent = `${av.vp} VP · ${av.fp} FP · ${av.fp_por_hora.toFixed(1)} FP/h`;
  $("#k-recall").textContent = pct(av.recall);
  $("#k-recall-sub").textContent = `${av.detectados} de ${av.incidentes} incidentes`;
  $("#k-mttd").textContent = av.mttd_medio_s === null ? "—" : `${av.mttd_medio_s.toFixed(1)} s`;
  if (s.previsao) {
    $("#k-prev").textContent = `${s.previsao.mae_holt_pct.toFixed(1)} pp`;
    const cob = s.previsao.cobertura_p90 === null ? "—" : pct(s.previsao.cobertura_p90);
    $("#k-prev-sub").textContent = `ingênuo ${s.previsao.mae_ingenuo_pct.toFixed(1)} pp · cobertura p90 ${cob}`;
  }

  // incidentes
  $("#incidentes").innerHTML = s.incidentes.filter((i) => i.ativo).map((i) => `
    <li class="sev-alto"><b>#${i.id} ${esc(i.nome)}</b> <small>${esc(i.descricao)} · desde ${hora(i.inicio)}</small>
      <div class="acoes-li"><button class="btn-encerrar" data-encerrar="${i.id}">encerrar</button></div></li>`).join("")
    || `<li><small>Nenhum incidente ativo. Escolha um tipo e um alvo acima.</small></li>`;

  // pendentes (humano no circuito)
  $("#pendentes").innerHTML = s.pendentes.map((p) => `
    <div class="pendente"><b>Aprovação necessária</b><br>${esc(p.descricao)}
      <div class="acoes-li" style="margin-top:6px;display:flex;gap:6px">
        <button class="btn-ok" data-pend="${p.id}" data-ok="1">Aprovar bloqueio</button>
        <button class="btn-nao" data-pend="${p.id}" data-ok="0">Rejeitar</button></div></div>`).join("");

  // alertas
  $("#alertas").innerHTML = s.alertas.map((a) => `
    <li class="sev-${a.severidade}"><span class="tag ${a.origem}">${esc(a.origem)}</span><b>${esc(NOME_TIPO[a.tipo] || a.tipo)}</b>
      <small>${esc(a.mensagem)}</small><small>desde ${hora(a.inicio)} (${Math.round(s.t - a.inicio)} s)</small></li>`).join("")
    || `<li><small>${s.ia.treinado ? "Nenhum alerta ativo." : "Aprendendo a linha de base: não injete incidentes até a IA ficar ativa."}</small></li>`;

  // ações
  const esc_info = [];
  if (s.ia.disjuntor_s > 0) esc_info.push(`disjuntor ${Math.round(s.ia.disjuntor_s)} s`);
  esc_info.push(`${s.ia.rollbacks} rollback(s)`);
  $("#escudo-info").textContent = esc_info.join(" · ");
  $("#acoes").innerHTML = s.acoes.map((a) => `
    <li class="t-${a.tipo}"><b>${esc(a.tipo.replace("_", " "))}</b> <small>${esc(a.descricao)}</small>
      <small>${hora(a.t)}${a.status && a.status !== "aplicada" ? ` · ${esc(a.status)}` : ""}${a.pares.length ? ` · ${esc(a.pares.slice(0, 4).join(", "))}` : ""}</small></li>`).join("")
    || `<li><small>Nenhuma decisão ainda.</small></li>`;

  // sondas
  $("#tab-sondas tbody").innerHTML = s.sondas.map((x) => `
    <tr data-sonda="${esc(x.id)}" class="${x.id === sondaSel ? "sel" : ""}"><td>${esc(x.id)}</td>
      <td>${!x.respondeu || x.rtt_ms === null ? "sem resposta" : `${x.rtt_ms.toFixed(1)} ms`}</td><td>${x.perda_pct.toFixed(0)}%</td>
      <td>${esc(x.rota.map((r) => rotulos[r] || r).join(" → ") || "sem rota")}</td>
      <td class="${x.sla_ok ? "ok-txt" : "ruim-txt"}">${x.sla_ok ? "ok" : "violado"}</td></tr>`).join("");

  // SLA por modo
  $("#tab-sla tbody").innerHTML = Object.entries(s.sla).map(([m, v]) => `
    <tr class="${m === s.modo ? "sel" : ""}"><td>${esc(NOME_MODO[m])}</td><td>${v.segundos} s</td>
      <td>${v.violacao_pct === null ? "—" : `${v.violacao_pct.toFixed(1)}%`}</td>
      <td>${v.rtt_medio_ms === null ? "—" : `${v.rtt_medio_ms.toFixed(1)} ms`}</td>
      <td>${v.perda_media_pct === null ? "—" : `${v.perda_media_pct.toFixed(2)}%`}</td></tr>`).join("");

  // avaliação
  $("#tab-aval tbody").innerHTML = av.detalhes.slice().reverse().map((d) => `
    <tr><td>${d.id}</td><td>${esc(NOME_TIPO[d.tipo] || d.tipo)}</td><td>${esc(d.alvo)}</td>
      <td class="${d.detectado ? "ok-txt" : "ruim-txt"}">${d.detectado ? "sim" : (d.fim ? "não" : "ainda não")}</td>
      <td>${d.mttd_s === null ? "—" : `${d.mttd_s} s`}</td><td>${d.alertas}</td></tr>`).join("")
    || `<tr><td colspan="6"><small>Injete incidentes para medir a IA.</small></td></tr>`;
  const fpTipos = Object.entries(av.por_tipo_alerta).filter(([, v]) => v.fp > 0).map(([k, v]) => `${NOME_TIPO[k] || k}: ${v.fp}`);
  $("#aval-nota").textContent = `Falsos positivos por tipo de alerta: ${fpTipos.join(" · ") || "nenhum"}. ` +
    "Alertas de ML (IsolationForest) sem incidente correspondente contam como FP.";

  // eventos
  $("#eventos").innerHTML = s.eventos.slice().reverse().map((e) => `
    <li class="ev-${esc(e.tipo)}"><time>${hora(e.t)}</time><span class="tipo">${esc(e.tipo.replace("_", " "))}</span><span>${esc(e.texto)}</span></li>`).join("");
}

// ---------------------------------------------------------------- ciclo
let grafoMontado = false;
let ticks = 0;
async function atualizar() {
  const s = await api("/api/estado");
  if (!s) return;
  estado = s;
  if (!grafoMontado && s.topologia) { montarGrafo(s.topologia); grafoMontado = true; preencherAlvos(); }
  renderPaineis();
  if (s.pronto && s.enlaces) {
    atualizarGrafo();
    renderDetalhe();
    ticks += 1;
    if (ticks % 2 === 0) { carregarGraficoEnlace(); carregarGraficoSonda(); }
  }
}

function ligarEventos() {
  document.querySelectorAll("#modos button").forEach((b) =>
    b.addEventListener("click", async () => { await api("/api/modo", { modo: b.dataset.modo }); atualizar(); }));
  const carga = $("#carga");
  carga.addEventListener("input", () => { arrastandoCarga = true; $("#carga-valor").textContent = `${Math.round(100 * carga.value)}%`; });
  carga.addEventListener("change", async () => { await api("/api/carga", { carga: parseFloat(carga.value) }); arrastandoCarga = false; });
  $("#cen-tipo").addEventListener("change", preencherAlvos);
  $("#cen-iniciar").addEventListener("click", async () => {
    const r = await api("/api/cenario", { tipo: $("#cen-tipo").value, alvo: $("#cen-alvo").value || null });
    if (r && r.ok && r.resultado && r.resultado.elementos && r.resultado.elementos.length === 1) selecionarEnlace(r.resultado.alvo);
    atualizar();
  });
  $("#cen-encerrar-todos").addEventListener("click", async () => { await api("/api/cenario/encerrar", {}); atualizar(); });
  $("#zerar-sla").addEventListener("click", async () => { await api("/api/sla/zerar", {}); atualizar(); });
  $("#reaprender").addEventListener("click", async () => { await api("/api/reaprender", {}); atualizar(); });
  document.body.addEventListener("click", async (ev) => {
    const t = ev.target.closest("[data-encerrar],[data-pend],[data-sonda]");
    if (!t) return;
    if (t.dataset.encerrar) { await api("/api/cenario/encerrar", { id: parseInt(t.dataset.encerrar, 10) }); atualizar(); }
    else if (t.dataset.pend) { await api(`/api/pendente/${t.dataset.pend}`, { aprovar: t.dataset.ok === "1" }); atualizar(); }
    else if (t.dataset.sonda) { sondaSel = t.dataset.sonda; hostSel = null; destacar(); carregarGraficoSonda(); renderPaineis(); }
  });
}

criarGraficos();
ligarEventos();
atualizar();
setInterval(atualizar, 1000);
