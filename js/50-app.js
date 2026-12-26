'use strict';
/* ============================================================================
   ScopeRecon — 50 · app
   Target registration, run orchestration, pivot, clear, and all UI bindings.
   ============================================================================ */

const MAX_TARGETS_PER_RUN = 25;
const MAX_LOGS_SHOWN = 450;

/* ── scope registration ────────────────────────────────────────────────── */
function ensureTargetRegistration(t, pivot){
  let node = null, created = false;
  const label = t.kind === 'host' ? t.host : t.ip;
  if (t.kind === 'host'){
    state.scopeRoots.add(t.host);
    state.apexSet.add(t.apex || apexOf(t.host));
    node = state.nodes.get('host:' + t.host);
    if (!node){
      node = getOrCreateNode({ id: 'host:' + t.host, type: 'target', label: t.host, host: t.host, scope: true, data: {} });
      node.isTarget = true; node.pivot = false; created = true;
    } else {
      node.scope = true;
      if (!pivot){
        node.type = 'target'; node.isTarget = true; node.pivot = false;
      } else if (!node.isTarget){
        node.pivot = true;
      }
    }
  } else {
    state.inScopeIps.add(t.ip);
    node = state.nodes.get('ip:' + t.ip);
    if (!node){
      node = ensureIp(t.ip, { scope: true });
      created = true;
    }
    if (node){
      node.isTarget = true; node.scope = true;
      node.data.scopeIp = true;
    }
  }
  if (node){
    if (isHostNode(node)){ if (!Array.isArray(node.ips)) node.ips = []; if (!Array.isArray(node.cnames)) node.cnames = []; }
    let entry = state.targets.find(x => x.label === label);
    if (!entry){
      entry = { label, kind: t.kind, host: t.host || null, ip: t.ip || null, input: t.input || label, pivot: !!pivot && !node.isTarget };
      state.targets.push(entry);
    } else if (pivot){
      entry.pivot = true;
    }
  }
  return { node, created };
}

function applyAnchors(){
  const targets = state.targets.slice();
  const n = targets.length;
  const R = Math.max(135, Math.min(430, 84 * n));
  const pos = new Map();
  targets.forEach((t, i) => {
    const a = n === 1 ? 0 : (-Math.PI / 2 + i * (Math.PI * 2 / n));
    pos.set(t.label, { x: Math.cos(a) * R * 1.14, y: Math.sin(a) * R * 0.84 });
  });
  const tmap = buildTargetMap();
  for (const node of state.nodes.values()){
    const lab = tmap.get(node.id);
    const p = lab ? pos.get(lab) : null;
    if (p){ node.ax = p.x; node.ay = p.y; }
  }
  return pos;
}

/* ── run orchestration ─────────────────────────────────────────────────── */
async function startRunTargets(list, opts = {}){
  if (state.running){ toast('A run is already in progress', true); return; }
  if (!list || !list.length) return;
  const pivot = !!opts.pivot;
  const wasEmpty = state.nodes.size === 0;

  const created = [];
  for (const t of list){
    const r = ensureTargetRegistration(t, pivot);
    if (r && r.created && r.node) created.push(r.node);
  }
  const pos = applyAnchors();
  for (const n of created){
    const key = n.host || (n.data && n.data.ip);
    const p = pos.get(key);
    if (p){ n.x = p.x + (Math.random() * 30 - 15); n.y = p.y + (Math.random() * 30 - 15); n.vx = 0; n.vy = 0; }
  }

  state.runSeq++;
  const token = state.runSeq;
  const controller = new AbortController();
  state.run = { signal: controller.signal, token, controller };
  state.running = true;
  state.srcState = {};
  state.srcStats = {};
  updateSourceChips();
  state.alpha = Math.max(state.alpha, 0.7);
  state.runStartedAt = Date.now();
  const total = list.length;
  setStatus(`Running — 0/${total} target${total === 1 ? '' : 's'}`, 'live');
  log('info', 'app', `${pivot ? 'Pivot' : 'Run'} started for ${total} target${total === 1 ? '' : 's'}: ${list.map(t => t.host || t.ip).join(', ')}`);
  queueUi();
  if (wasEmpty && state.nodes.size) Graph.fit(false);
  renderInspector();
  Graph.redraw();

  let done = 0;
  const roots = list.map(t => {
    if (t.kind === 'host') return state.nodes.get('host:' + t.host) || null;
    return state.nodes.get('ip:' + t.ip) || null;
  });
  try {
    await Promise.all(list.map(async (t, i) => {
      try {
        await runTarget(t, roots[i], controller.signal, token);
      } catch (err){
        if (!isAbortError(err) && token === state.runSeq && !controller.signal.aborted) log('err', 'app', `${t.host || t.ip}: ${cleanErr(err)}`);
      }
      done++;
      if (token === state.runSeq && !controller.signal.aborted){
        setStatus(`Running — ${done}/${total} target${total === 1 ? '' : 's'}${done < total ? '' : ' · finishing'}`, 'live');
      }
    }));
  } finally {
    if (token === state.runSeq && !controller.signal.aborted) finishRun(state.runStartedAt);
  }
}

function finishRun(startedAt){
  state.running = false;
  state.run = null;
  state.elapsedMs = Date.now() - startedAt;
  const s = computeStats();
  const secs = (state.elapsedMs / 1000).toFixed(1);
  const host = `${s.hosts} hostname${s.hosts === 1 ? '' : 's'}`;
  const ips = `${s.ips} IP${s.ips === 1 ? '' : 's'}`;
  const find = `${s.findings} finding${s.findings === 1 ? '' : 's'}`;
  setStatus(`Done in ${secs}s — ${host}, ${ips}, ${find}`, 'ok');
  log('ok', 'app', `Run finished in ${secs}s — ${host}, ${s.ips} address${s.ips === 1 ? '' : 'es'}, ${s.dns} DNS record${s.dns === 1 ? '' : 's'}, ${s.urls} URL${s.urls === 1 ? '' : 's'}, ${s.tech} technolog${s.tech === 1 ? 'y' : 'ies'}, ${find}`);
  renderRunUi();
  queueUi();
  if (state.options.autoFit !== false && state.nodes.size){
    setTimeout(() => { if (!state.running) Graph.fit(true); }, 80);
  }
}

function stopRun(silent){
  if (!state.running) return;
  state.runSeq++;                       // invalidate everything from the old run
  const run = state.run;
  state.running = false;
  state.run = null;
  state.srcState = {};
  state.srcStats = {};
  if (state.runStartedAt) state.elapsedMs = Date.now() - state.runStartedAt;
  if (run){ try { run.controller.abort(); } catch (e) {} }
  updateSourceChips();
  setStatus('Stopped', '');
  if (silent !== true) log('warn', 'app', 'Run stopped by user — in-flight requests were aborted');
  renderInspector();
  queueUi();
  renderRunUi();
}

async function onRunClick(){
  if (state.running) return;
  const ta = $('#targets');
  const parsed = parseTargets(ta ? ta.value : '');
  if (!parsed.targets.length){
    toast('Enter at least one domain, hostname or IP address', true);
    if (ta){
      ta.classList.add('flash');
      setTimeout(() => ta.classList.remove('flash'), 900);
      ta.focus();
    }
    return;
  }
  let list = parsed.targets;
  if (list.length > MAX_TARGETS_PER_RUN){
    log('warn', 'app', `Only the first ${MAX_TARGETS_PER_RUN} of ${list.length} targets are processed per run`);
    list = list.slice(0, MAX_TARGETS_PER_RUN);
  }
  if (parsed.ignored.length) log('warn', 'app', `Ignored ${parsed.ignored.length} unrecognised token${parsed.ignored.length === 1 ? '' : 's'}: ${parsed.ignored.slice(0, 6).join(', ')}${parsed.ignored.length > 6 ? '…' : ''}`);
  await startRunTargets(list, { pivot: false });
}

async function pivotNode(node){
  if (!node) return;
  if (state.running){ toast('Stop the current run before pivoting', true); return; }
  const isHost = isHostNode(node);
  const isIp = isIpNode(node);
  if (!isHost && !isIp){ toast('Only hostnames, domains and IP addresses can be pivoted', true); return; }
  const label = isHost ? node.host : (node.data.ip || node.label);
  if (node.isTarget){
    state.selected = node.id;
    renderInspector();
    toast(`${label} is already a scope target`);
    return;
  }
  const t = isHost
    ? { input: node.host, kind: 'host', host: node.host, apex: apexOf(node.host), isApex: node.host === apexOf(node.host), ip: null, pivot: true }
    : { input: label, kind: 'ip', ip: label, host: null, apex: null, pivot: true };
  state.selected = node.id;
  renderInspector();
  toast(`Pivoting on ${label} — expanding scope`);
  log('info', 'app', `Pivot → ${label}: added to scope, running applicable sources`);
  await startRunTargets([t], { pivot: true });
}

/* ── clear ─────────────────────────────────────────────────────────────── */
function clearAll(){
  if (state.running) stopRun(true);
  state.runSeq++;
  state.nodes.clear(); state.edges = []; state.edgeKeys.clear();
  state.records.clear(); state.findings = []; state.findingKeys.clear();
  state.targets = []; state.scopeRoots.clear(); state.apexSet.clear(); state.inScopeIps.clear();
  state.selected = null; state.hover = null; state.hiddenTypes.clear();
  state.srcState = {}; state.srcStats = {}; state.cache.clear(); state._rdapBootstrap = null;
  state.elapsedMs = null; state.runStartedAt = 0; state.alpha = 0.35; state.logs = [];
  state.assetUI = { tab: 'subdomains', q: '', target: 'all', dnsType: 'all', scopeOnly: !!state.options.inScopeOnly, resolvedOnly: false, ovSev: 'all', sort: null };
  const q = $('#asset-q'); if (q) q.value = '';
  closeModal();
  resetLogDom();
  updateSourceChips();
  renderHud(); renderLegend(); updateEmpty(); renderInspector();
  Graph.resetCamera(); Graph.redraw();
  setStatus('Idle — waiting for a target.', '');
  renderRunUi();
  toast('Cleared graph, logs and cached responses');
}

function nodeCopyValue(n){
  if (!n) return '';
  if (isHostNode(n)) return n.host;
  if (isIpNode(n)) return n.data.ip || n.label;
  if (n.type === 'url') return n.data.url || n.label;
  if (n.type === 'record') return n.data.value || n.label;
  if (n.type === 'finding') return n.data.title || n.label;
  if (n.type === 'email') return n.data.email || n.label;
  if (n.type === 'breach') return n.data.name || n.label;
  if (n.type === 'ns') return n.data.nameserver || n.label;
  if (n.type === 'mx') return n.data.exchange || n.label;
  if (n.type === 'tech') return n.data.name || n.label;
  return n.label;
}

/* ── init & event bindings ─────────────────────────────────────────────── */
function bindEvents(){
  const runBtn = $('#btn-run'); if (runBtn) runBtn.addEventListener('click', onRunClick);
  const stopBtn = $('#btn-stop'); if (stopBtn) stopBtn.addEventListener('click', () => stopRun());
  const ta = $('#targets');
  if (ta){
    ta.addEventListener('keydown', ev => {
      if (ev.key === 'Enter' && !ev.shiftKey && !ev.isComposing){ ev.preventDefault(); onRunClick(); }
    });
    ta.addEventListener('input', () => ta.classList.remove('flash'));
  }

  /* sources */
  const srclist = $('#srclist');
  if (srclist){
    srclist.addEventListener('change', ev => {
      const cb = ev.target.closest('input[data-src]');
      if (!cb) return;
      state.enabled[cb.dataset.src] = cb.checked;
      saveStore();
      updateSourceChips();
    });
    srclist.addEventListener('click', ev => {
      const g = ev.target.closest('.sg-chk');
      if (!g) return;
      ev.preventDefault(); ev.stopPropagation();
      const gid = g.dataset.srcgroupToggle;
      const items = SOURCES.filter(s => sourceGroupOf(s) === gid);
      const allOn = items.every(s => state.enabled[s.id] !== false);
      for (const s of items) state.enabled[s.id] = !allOn;
      saveStore();
      updateSourceChips();
    });
    srclist.addEventListener('keydown', ev => {
      if (ev.key !== 'Enter' && ev.key !== ' ') return;
      const g = ev.target.closest('.sg-chk');
      if (!g || !g.dataset.srcgroupToggle) return;
      ev.preventDefault();
      g.click();
    });
  }
  const srcFilter = $('#src-filter');
  if (srcFilter) srcFilter.addEventListener('input', applySourceFilter);
  const srcToggle = $('#src-toggle');
  if (srcToggle) srcToggle.addEventListener('click', () => {
    const allOn = SOURCES.every(s => state.enabled[s.id] !== false);
    for (const s of SOURCES) state.enabled[s.id] = !allOn;
    saveStore(); updateSourceChips();
  });

  /* keys */
  const keygrid = $('#keygrid');
  if (keygrid) keygrid.addEventListener('input', ev => {
    const inp = ev.target.closest('input[data-key]');
    if (!inp) return;
    const id = inp.dataset.key;
    const val = inp.value.trim();
    if (val) state.keys[id] = val; else delete state.keys[id];
    saveStore();
    updateSourceChips();
    if (typeof updateRailTabs === 'function') updateRailTabs();
  });
  const clearKeys = $('#btn-clearkeys');
  if (clearKeys) clearKeys.addEventListener('click', () => {
    let had = false;
    for (const p of PROVIDERS){ if (state.keys[p.id]){ delete state.keys[p.id]; had = true; } }
    saveStore(); renderKeys(); updateSourceChips();
    if (typeof updateRailTabs === 'function') updateRailTabs();
    toast(had ? 'Stored API keys cleared from this browser' : 'No API keys were stored');
  });

  /* options */
  const proxy = $('#opt-proxy');
  if (proxy) proxy.addEventListener('input', () => {
    state.options.proxy = proxy.value.trim();
    saveStore();
    updateSourceChips();
  });
  const scopeOnly = $('#opt-scopeonly');
  if (scopeOnly) scopeOnly.addEventListener('change', () => {
    state.options.inScopeOnly = scopeOnly.checked;
    state.assetUI.scopeOnly = scopeOnly.checked;
    saveStore();
    const cb = $('#asset-scope'); if (cb) cb.checked = scopeOnly.checked;
    if (state.modalOpen && state.assetUI.tab !== 'report') renderAssetBody();
  });
  const autoFit = $('#opt-autofit');
  if (autoFit) autoFit.addEventListener('change', () => {
    state.options.autoFit = autoFit.checked;
    saveStore();
  });

  /* legend */
  const legend = $('#legend');
  if (legend) legend.addEventListener('click', ev => {
    const btn = ev.target.closest('button[data-type]');
    if (!btn) return;
    const type = btn.dataset.type;
    if (type === '__all') state.hiddenTypes.clear();
    else if (state.hiddenTypes.has(type)) state.hiddenTypes.delete(type);
    else state.hiddenTypes.add(type);
    state.alpha = Math.max(state.alpha, 0.22);
    renderLegend();
    Graph.redraw();
  });

  /* graph controls */
  const fitBtn = $('#btn-fit'); if (fitBtn) fitBtn.addEventListener('click', () => Graph.fit(true));
  const pauseBtn = $('#btn-pause');
  if (pauseBtn) pauseBtn.addEventListener('click', () => {
    state.simPaused = !state.simPaused;
    pauseBtn.textContent = state.simPaused ? 'Resume' : 'Pause';
    pauseBtn.title = state.simPaused ? 'Resume the force layout' : 'Pause the force layout';
    if (!state.simPaused){ state.alpha = Math.max(state.alpha, 0.25); Graph.redraw(); }
  });

  /* stage actions */
  const on = (id, fn) => { const el = $('#' + id); if (el) el.addEventListener('click', fn); };
  on('btn-assets', () => openAssetsBrowser());
  on('btn-ai', () => copyAiSummary());
  on('btn-json', () => downloadJsonReport());
  on('btn-png', () => exportGraphPng());
  on('btn-clear', () => clearAll());

  /* inspector (event delegation) */
  const inspector = $('#inspector');
  if (inspector) inspector.addEventListener('click', async ev => {
    const rel = ev.target.closest('[data-goto]');
    if (rel){
      const id = rel.dataset.goto;
      const target = state.nodes.get(id);
      if (target){ selectNode(id); Graph.focus(target); }
      return;
    }
    const act = ev.target.closest('[data-act]');
    if (!act) return;
    const n = state.selected ? state.nodes.get(state.selected) : null;
    if (!n) return;
    const a = act.dataset.act;
    if (a === 'close'){ selectNode(null); }
    else if (a === 'focus'){ Graph.focus(n); }
    else if (a === 'pivot'){ await pivotNode(n); }
    else if (a === 'copy'){ await copyWithToast(nodeCopyValue(n), 'Copied to clipboard'); }
    else if (a === 'copyjson'){
      const payload = { id: n.id, type: n.type, label: n.label, host: n.host || null, scope: n.scope !== false, sources: n.sources || [], data: n.data || {} };
      await copyWithToast(JSON.stringify(payload, null, 2), 'Node JSON copied');
    }
  });

  /* modal */
  const modal = $('#modal');
  if (modal) modal.addEventListener('mousedown', ev => { if (ev.target === modal) closeModal(); });
  on('btn-modal-close', () => closeModal());
  const tabs = $('#asset-tabs');
  if (tabs) tabs.addEventListener('click', ev => {
    const b = ev.target.closest('button[data-tab]');
    if (!b) return;
    switchAssetTab(b.dataset.tab);
  });
  const q = $('#asset-q');
  if (q) q.addEventListener('input', () => { state.assetUI.q = q.value; renderAssetBody(); });
  const at = $('#asset-target');
  if (at) at.addEventListener('change', () => { state.assetUI.target = at.value || 'all'; renderAssetBody(); });
  const dt = $('#asset-dnstype');
  if (dt) dt.addEventListener('change', () => { state.assetUI.dnsType = dt.value || 'all'; renderAssetBody(); });
  const asc = $('#asset-scope');
  if (asc) asc.addEventListener('change', () => { state.assetUI.scopeOnly = asc.checked; renderAssetBody(); });
  const ars = $('#asset-res');
  if (ars) ars.addEventListener('change', () => { state.assetUI.resolvedOnly = ars.checked; renderAssetBody(); });
  on('asset-copy', () => copyCurrentAssetList());
  on('asset-save', () => saveCurrentAssetList());
  on('asset-csv', () => saveCurrentAssetCsv());
  on('m-ai', () => copyAiSummary());
  on('m-jsoncopy', () => copyJsonReport());
  on('m-jsondl', () => downloadJsonReport());
  on('m-png', () => exportGraphPng());

  /* log bar */
  on('log-toggle', () => {
    const bar = $('#logbar'); if (!bar) return;
    const collapsed = bar.classList.toggle('collapsed');
    const btn = $('#log-toggle'); if (btn){ btn.textContent = collapsed ? '▸' : '▾'; btn.title = collapsed ? 'Expand the log' : 'Collapse the log'; }
  });
  on('btn-clearlog', () => {
    state.logs = [];
    resetLogDom();
  });

  /* keyboard */
  window.addEventListener('keydown', ev => {
    if (ev.key === 'Escape'){
      if (state.modalOpen){ closeModal(); return; }
      if (state.selected){ selectNode(null); }
    }
  });
}

function switchAssetTab(tab){
  if (!ASSET_TABS.some(t => t.id === tab)) return;
  state.assetUI.tab = tab;
  state.assetUI.q = '';
  const q = $('#asset-q'); if (q) q.value = '';
  renderAssetTabs();
  renderAssetFilterOptions();
  renderAssetBody();
}
function openAssetsBrowser(){
  const cur = state.assetUI.tab;
  openModal(cur === 'overview' || cur === 'report' ? 'subdomains' : cur);
}

function init(){
  loadStore();
  state.assetUI = { tab: 'overview', q: '', target: 'all', dnsType: 'all', scopeOnly: !!state.options.inScopeOnly, resolvedOnly: false, ovSev: 'all', sort: null };
  renderSources();
  renderKeys();
  renderOptions();
  renderRunUi();
  renderHud();
  renderLegend();
  updateEmpty();
  renderInspector();
  bindEvents();
  Graph.init($('#canvas'));
  setStatus('Idle — waiting for a target.', '');
  log('info', 'app', 'ScopeRecon ready — passive recon runs entirely in this browser tab.');
  if (typeof initEnhancements === 'function') initEnhancements();
}

/* main */
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
else init();

/* small debug handle for the console (no secrets beyond what the page already holds) */
window.ScopeRecon = {
  state, Graph, computeStats, collectAssets, buildReport, aiSummary, startRunTargets, clearAll, stopRun, openModal, closeModal, switchAssetTab,
  selectNode, openPalette, closePalette, openHelp, closeHelp, switchRailTab, updateRailTabs, renderTargetChips, overviewHtml,
};
