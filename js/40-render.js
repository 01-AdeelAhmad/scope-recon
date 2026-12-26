'use strict';
/* ============================================================================
   ScopeRecon — 40 · render
   Sources / keys / options rail, HUD, legend, inspector and run-state chrome.
   ============================================================================ */

const REALTIME_TYPES = ['target', 'domain', 'subdomain', 'ip', 'ip6', 'netblock', 'asn', 'org', 'ns', 'mx', 'record', 'tech', 'port', 'cert', 'url', 'email', 'breach', 'finding'];

let _uiQueued = false;
function queueUi(){
  if (_uiQueued) return;
  _uiQueued = true;
  requestAnimationFrame(() => { _uiQueued = false; refreshLiveUi(); });
}
function refreshLiveUi(){
  renderHud();
  renderLegend();
  updateEmpty();
  if (state.selected) renderInspector();
  if (state.modalOpen && typeof scheduleModalRefresh === 'function') scheduleModalRefresh();
}

/* ── live statistics ───────────────────────────────────────────────────── */
function computeStats(){
  const s = {
    hosts: 0, targets: 0, domains: 0, subdomains: 0, ips: 0, ipv6: 0, dns: state.records.size,
    urls: 0, tech: 0, certs: 0, breaches: 0, asns: 0, netblocks: 0, ports: 0, orgs: 0, ns: 0, mx: 0, emails: 0, records: 0,
    findings: state.findings.length, high: 0, medium: 0, low: 0, info: 0,
  };
  for (const n of state.nodes.values()){
    if (n.isTarget) s.targets++;
    if (isHostNode(n)){
      s.hosts++;
      const root = n.isTarget || n.pivot || isRootHost(n.host);
      if (!root && n.scope !== false) s.subdomains++;
      else if (n.host === apexOf(n.host)) s.domains++;
      continue;
    }
    switch (n.type){
      case 'ip': s.ips++; break;
      case 'ip6': s.ips++; s.ipv6++; break;
      case 'url': s.urls++; break;
      case 'tech': s.tech++; break;
      case 'cert': s.certs++; break;
      case 'breach': s.breaches++; break;
      case 'asn': s.asns++; break;
      case 'netblock': s.netblocks++; break;
      case 'port': s.ports++; break;
      case 'org': s.orgs++; break;
      case 'ns': s.ns++; break;
      case 'mx': s.mx++; break;
      case 'email': s.emails++; break;
      case 'record': s.records++; break;
      default: break;
    }
  }
  for (const f of state.findings) s[f.severity] = (s[f.severity] || 0) + 1;
  return s;
}
function renderHud(){
  const s = computeStats();
  const set = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = fmtNum(v); };
  set('stat-sub', s.subdomains);
  set('stat-host', s.hosts);
  set('stat-ip', s.ips);
  set('stat-dns', s.dns);
  set('stat-url', s.urls);
  set('stat-tech', s.tech);
  set('stat-find', s.findings);
  const prog = $('#hud-progress'), bar = prog ? prog.querySelector('i') : null;
  if (prog && bar){
    const runnable = SOURCES.filter(src => isRunnableSource(src));
    const finished = runnable.filter(src => ['done', 'partial', 'err'].includes(state.srcState[src.id])).length;
    if (state.running && runnable.length){
      prog.hidden = false;
      prog.classList.remove('done');
      const pct = Math.max(4, Math.min(100, Math.round(finished / runnable.length * 100)));
      bar.style.width = pct + '%';
      prog.title = `${finished} of ${runnable.length} ready sources finished`;
    } else if (state.elapsedMs && runnable.length){
      prog.hidden = false;
      prog.classList.add('done');
      bar.style.width = '100%';
      prog.title = 'Last run finished';
    } else {
      prog.hidden = true;
      bar.style.width = '0%';
    }
  }
}
function updateEmpty(){
  const el = $('#empty'); if (!el) return;
  el.hidden = state.nodes.size > 0;
}

/* ── legend ────────────────────────────────────────────────────────────── */
function renderLegend(){
  const wrap = $('#legend'); if (!wrap) return;
  const counts = new Map();
  for (const n of state.nodes.values()) counts.set(n.type, (counts.get(n.type) || 0) + 1);
  const parts = [];
  for (const type of REALTIME_TYPES){
    const c = counts.get(type) || 0;
    if (!c) continue;
    const meta = TYPES[type];
    const hidden = state.hiddenTypes.has(type);
    parts.push(`<button type="button" class="legend-chip${hidden ? ' hidden-type' : ''}" data-type="${type}" title="${hidden ? 'Hidden — click to show' : 'Visible — click to hide'} ${esc(meta.label)} nodes" aria-pressed="${hidden ? 'false' : 'true'}"><span class="dot" style="background:${meta.color}"></span>${esc(meta.label)}<span class="n">${fmtNum(c)}</span></button>`);
  }
  if (state.hiddenTypes.size) parts.push(`<button type="button" class="legend-chip ctl" data-type="__all" title="Show every node class again">show all</button>`);
  wrap.innerHTML = parts.join('');
}

/* ── rail: sources ────────────────────────────────────────────────────── */
function renderSources(){
  const wrap = $('#srclist'); if (!wrap) return;
  const anyKeyedKey = SOURCES.some(s => sourceGroupOf(s) === 'keyed' && s.key && providerKey(s.key));
  wrap.innerHTML = `
    <div class="src-tools">
      <input id="src-filter" type="search" placeholder="Filter sources…" spellcheck="false" autocomplete="off" aria-label="Filter sources">
      <button type="button" class="mini" id="src-toggle" title="Enable every source" aria-pressed="false">Select all</button>
    </div>
    <div class="src-groups">${SOURCE_GROUPS.map(g => {
      const items = SOURCES.filter(s => sourceGroupOf(s) === g.id);
      if (!items.length) return '';
      const open = g.id === 'keyless' || (g.id === 'proxy' && proxyConfigured()) || (g.id === 'keyed' && anyKeyedKey);
      return `<details class="src-group" data-srcgroup-box="${g.id}"${open ? ' open' : ''}>
        <summary title="${esc(g.hint)}">
          <span class="sg-chk" aria-hidden="true" data-srcgroup-toggle="${g.id}" title="Enable / disable all ${esc(g.label)} sources"></span>
          <span class="sg-name">${esc(g.label)}</span>
          <span class="sg-count" data-srcgroup-count="${g.id}"></span>
        </summary>
        <div class="src-group-list">${items.map(src => `
          <label class="src${state.enabled[src.id] === false ? ' off' : ''}" data-src-row="${src.id}" data-src-search="${esc((src.name + ' ' + src.desc + ' ' + src.id).toLowerCase())}" title="${esc(src.desc)}">
            <input type="checkbox" data-src="${src.id}"${state.enabled[src.id] === false ? '' : ' checked'} aria-label="${esc(src.name)}">
            <span class="nm">${esc(src.name)}</span>
            <span class="chip" data-chip="${src.id}"></span>
          </label>`).join('')}</div>
      </details>`;
    }).join('')}</div>`;
  updateSourceChips();
}
function updateSourceChips(){
  let enabled = 0, ready = 0;
  for (const src of SOURCES){
    const on = state.enabled[src.id] !== false;
    if (on) enabled++;
    const row = document.querySelector(`.src[data-src-row="${src.id}"]`);
    if (row) row.classList.toggle('off', !on);
    const cb = document.querySelector(`input[data-src="${src.id}"]`);
    if (cb) cb.checked = on;
    const st = baseSourceStatus(src);
    if (on && st === 'ready') ready++;
    if (typeof setSourceChip === 'function') setSourceChip(src.id);
    else {
      const chip = document.querySelector(`.chip[data-chip="${src.id}"]`);
      if (chip){
        chip.className = sourceChipClass(st);
        chip.textContent = sourceChipText(st, src);
      }
    }
  }
  for (const g of SOURCE_GROUPS){
    const items = SOURCES.filter(s => sourceGroupOf(s) === g.id);
    if (!items.length) continue;
    const on = items.filter(s => state.enabled[s.id] !== false);
    const readyG = on.filter(s => baseSourceStatus(s) === 'ready').length;
    const cnt = document.querySelector(`[data-srcgroup-count="${g.id}"]`);
    if (cnt) cnt.textContent = `${on.length}/${items.length} on · ${readyG} ready`;
    const chk = document.querySelector(`[data-srcgroup-toggle="${g.id}"]`);
    if (chk){
      const all = on.length === items.length, some = on.length > 0;
      chk.classList.toggle('on', all);
      chk.classList.toggle('some', !all && some);
    }
  }
  const cnt = $('#srccount'); if (cnt) cnt.textContent = `${enabled} on · ${ready} ready`;
  const toggleBtn = $('#src-toggle');
  if (toggleBtn){
    const allOn = enabled === SOURCES.length;
    toggleBtn.textContent = allOn ? 'Deselect all' : 'Select all';
    toggleBtn.title = allOn ? 'Disable every source' : 'Enable every source';
    toggleBtn.setAttribute('aria-pressed', allOn ? 'true' : 'false');
    toggleBtn.dataset.all = allOn ? '1' : '0';
  }
  renderSourceNote();
  if (typeof updateRailTabs === 'function') updateRailTabs();
}
function applySourceFilter(){
  const wrap = $('#srclist'); if (!wrap) return;
  const inp = $('#src-filter');
  const q = String((inp && inp.value) || '').trim().toLowerCase();
  const toks = q ? q.split(/\s+/) : [];
  let visible = 0;
  for (const box of wrap.querySelectorAll('.src-group')){
    let boxVisible = 0;
    for (const row of box.querySelectorAll('.src')){
      const hay = row.dataset.srcSearch || row.textContent.toLowerCase();
      const ok = !toks.length || toks.every(t => hay.includes(t));
      row.hidden = !ok;
      if (ok) boxVisible++;
    }
    box.hidden = !boxVisible;
    if (toks.length && boxVisible) box.open = true;
    visible += boxVisible;
  }
  const old = wrap.querySelector('.src-empty'); if (old) old.remove();
  if (!visible && toks.length){
    const p = document.createElement('p'); p.className = 'src-empty'; p.textContent = 'No sources match that filter.';
    wrap.appendChild(p);
  }
}
function renderSourceNote(){
  const el = $('#srcnote'); if (!el) return;
  let ready = 0, enabled = 0; const proxy = [], key = [];
  for (const s of SOURCES){
    if (state.enabled[s.id] === false) continue;
    enabled++;
    const st = baseSourceStatus(s);
    if (st === 'ready') ready++;
    else if (st === 'needs-proxy') proxy.push(s.name);
    else if (st === 'needs-key') key.push(s.name);
  }
  const parts = [];
  if (proxy.length) parts.push(`<strong>${proxy.length}</strong> enabled source${proxy.length === 1 ? '' : 's'} need${proxy.length === 1 ? 's' : ''} the local CORS proxy (${esc(proxy.slice(0, 3).join(', '))}${proxy.length > 3 ? ' +' + (proxy.length - 3) + ' more' : ''}). Run <code>node cors-proxy.mjs</code> and paste its URL under <button type="button" class="linklike" data-goto-rail="setup">Setup</button>.`);
  if (key.length) parts.push(`<strong>${key.length}</strong> enabled source${key.length === 1 ? ' needs' : 's need'} an API key${key.length <= 3 ? ' (' + esc(key.join(', ')) + ')' : ''} — <button type="button" class="linklike" data-goto-rail="keys">add ${key.length === 1 ? 'it' : 'them'} under Keys</button> or untick.`);
  if (!parts.length){ el.hidden = true; el.innerHTML = ''; el.removeAttribute('title'); return; }
  el.hidden = false;
  el.title = [...proxy, ...key].join(', ');
  el.innerHTML = `${ready} of ${enabled} enabled sources are ready to run. ${parts.join(' ')}`;
}

/* ── rail: API keys ───────────────────────────────────────────────────── */
function renderKeys(){
  const wrap = $('#keygrid'); if (!wrap) return;
  wrap.innerHTML = PROVIDERS.map(p => {
    const required = { shodan: 1, virustotal: 1, securitytrails: 1, chaos: 1, fullhunt: 1, censys: 1, abuseipdb: 1 }[p.id];
    return `<label class="field" for="key-${p.id}">
      <span>${esc(p.name)} <a href="${esc(p.url)}" target="_blank" rel="noopener noreferrer">get key ↗</a></span>
      <input id="key-${p.id}" type="password" data-key="${p.id}" value="${esc(state.keys[p.id] || '')}" placeholder="${required ? 'required' : 'optional'}" spellcheck="false" autocomplete="off" autocapitalize="off">
      <span class="small" style="display:block;margin-top:4px;font-weight:400">${esc(p.note)}</span>
    </label>`;
  }).join('');
}
function renderOptions(){
  const proxy = $('#opt-proxy'); if (proxy) proxy.value = state.options.proxy || '';
  const sc = $('#opt-scopeonly'); if (sc) sc.checked = !!state.options.inScopeOnly;
  const af = $('#opt-autofit'); if (af) af.checked = state.options.autoFit !== false;
  if (typeof syncAssetFilterDefaults === 'function') syncAssetFilterDefaults();
  if (typeof renderAccentPicker === 'function') renderAccentPicker();
}

/* ── run chrome ───────────────────────────────────────────────────────── */
function renderRunUi(){
  const run = $('#btn-run'), stop = $('#btn-stop');
  if (run){ run.disabled = state.running; run.textContent = state.running ? 'Running…' : 'Run recon'; }
  if (stop) stop.disabled = !state.running;
  const rs = $('#runstate');
  if (rs){
    rs.textContent = state.statusText || '';
    rs.classList.toggle('live', state.statusKind === 'live');
    rs.classList.toggle('ok', state.statusKind === 'ok');
    rs.classList.toggle('err', state.statusKind === 'err');
  }
}
function setStatus(text, kind){
  state.statusText = text; state.statusKind = kind || '';
  renderRunUi();
}

/* ── inspector ────────────────────────────────────────────────────────── */
function neighborsOf(id){
  const out = [];
  for (const e of state.edges){
    if (e.a === id){ const m = state.nodes.get(e.b); if (m) out.push({ node: m, rel: e.rel }); }
    else if (e.b === id){ const m = state.nodes.get(e.a); if (m) out.push({ node: m, rel: e.rel }); }
  }
  return out;
}
function _kv(k, v, cls = ''){
  if (v === undefined || v === null || v === '') return '';
  return `<div class="kv"><div class="k">${esc(k)}</div><div class="v${cls ? ' ' + cls : ''}">${v}</div></div>`;
}
function _kvText(k, v, cls = ''){ return _kv(k, esc(v), cls); }
function _sec(title, inner){
  if (!inner || !String(inner).trim()) return '';
  return `<div class="insp-sec"><h4>${esc(title)}</h4>${inner}</div>`;
}
function _chips(list, cls = 'srcchip'){
  const arr = uniq((list || []).filter(Boolean));
  if (!arr.length) return '';
  return `<div class="chiprow">${arr.map(x => `<span class="${cls}">${esc(x)}</span>`).join('')}</div>`;
}
const REL_ORDER = ['finding', 'A', 'AAAA', 'CNAME', 'PTR', 'observed', 'ASN', 'in prefix', 'announces', 'assigned from', 'port', 'service', 'tech', 'CT', 'NS', 'MX', 'registrar', 'registrant', 'org', 'isp', 'breach', 'URL', 'TXT', 'SOA', 'CAA', 'SRV', 'DS', 'record', 'email', 'subdomain', 'shodan', 'host', 'history', 'archive', 'brute', 'co-hosted', 'seen on IP', 'seen at', 'neighbour', 'lookalike', 'passive dns', 'crawled', 'stealer log', 'dataset', 'homepage', 'resolution', 'DMARC', 'DKIM', 'mail'];

function inspectorFields(n){
  const d = n.data || {};
  let out = '';
  if (isHostNode(n)){
    const nb = neighborsOf(n.id);
    const nsList = nb.filter(x => x.node.type === 'ns').map(x => x.node.data.nameserver || x.node.label);
    const mxList = nb.filter(x => x.node.type === 'mx').map(x => (x.node.data.exchange || x.node.label) + (x.node.data.preference != null ? ` (pref ${x.node.data.preference})` : ''));
    const orgList = nb.filter(x => x.node.type === 'org').map(x => `${x.node.data.name} (${(x.node.data.roles || []).join(', ') || 'org'})`);
    const mailb = nb.filter(x => x.node.type === 'email').map(x => `${x.node.data.email} (${x.node.data.role || 'contact'})`);
    const ptrs = (n.ips || []).map(ip => { const ipn = state.nodes.get('ip:' + ip); return ipn && ipn.data.ptr ? ipn.data.ptr : []; }).flat();
    out += _sec('Identity', [
      _kvText('Hostname', n.host),
      _kvText('Role', n.isTarget ? 'scope target' : (n.pivot ? 'pivot' : (isRootHost(n.host) ? 'scope root' : 'discovered host'))),
      _kvText('Apex domain', apexOf(n.host)),
      _kvText('Scope', n.scope === false ? 'out of scope (co-hosted / neighbour)' : 'in scope'),
      _kvText('Resolved', isHostResolved(n) ? 'yes' : 'not observed'),
      _kvText('CNAME', (n.cnames || []).join(' → ')),
      _kvText('Addresses', (n.ips || []).join(', ')),
      _kvText('PTR names', uniq(ptrs).join(', ')),
      _kvText('Hostnames on same IP', d.observedIps ? d.observedIps.join(', ') : ''),
    ].join(''));
    out += _sec('Registration', [
      _kvText('Registrar', d.registrar),
      _kvText('Registrant', d.registrant),
      _kvText('Registered', d.registered),
      _kvText('Expires', d.expires),
      _kvText('Updated', d.updated),
      _kvText('Registry status', d.registryStatus),
      _kvText('Abuse contact', d.abuseEmail),
      _kvText('Nameservers', uniq(nsList).join(', ')),
      _kvText('Mail servers', mxList.join(', ')),
      _kvText('Organisations', orgList.join('; ')),
      _kvText('Contact emails', mailb.join('; ')),
      _kvText('RDAP handle', d.rdapHandle),
    ].join(''));
    if (d.http){
      out += _sec('Last HTTP response', [
        _kvText('Probed URL', d.http.url),
        _kvText('Status', d.http.status),
        _kvText('Server', d.http.server),
        _kvText('X-Powered-By', d.http.poweredBy),
        _kvText('CDN', d.http.cdn),
        _kvText('Content-Type', d.http.contentType),
        _kvText('Security headers', (d.secHeaders || []).join(', ')),
        _kv('Raw headers', d.http.raw ? `<pre class="rawhdr">${esc(d.http.raw)}</pre>` : '', d.http.raw ? 'long' : ''),
      ].join(''));
    }
    if (d.whois && d.whois.raw){
      out += _sec('Whois excerpt', _kv('Raw record', esc(d.whois.raw), 'long'));
    }
    const techs = state.nodes.get('host:' + n.host) ? nb.filter(x => x.node.type === 'tech').map(x => x.node.data.name || x.node.label) : [];
    if (techs.length) out += _sec('Technologies', _chips(uniq(techs)));
    const certs = nb.filter(x => x.node.type === 'cert').map(x => x.node.label);
    if (certs.length) out += _sec('Certificate issuers', _chips(uniq(certs)));
    return out;
  }
  if (isIpNode(n)){
    const nb = neighborsOf(n.id);
    const sh = d.shodan || {};
    const ports = nb.filter(x => x.node.type === 'port').map(x => { const p = x.node.data; return `${p.port}/${p.transport || 'tcp'}${p.product ? ' ' + p.product + (p.version ? ' ' + p.version : '') : ''}`; }).sort();
    const hostnames = uniq([...(sh.hostnames || []), ...(d.hostnames || []), ...nb.filter(x => isHostNode(x.node) && x.rel === 'seen on IP').map(x => x.node.host)]).filter(Boolean);
    const orgs = uniq([d.org, sh.org, d.isp, sh.isp].filter(Boolean)).join(', ');
    const asnList = uniq(nb.filter(x => x.node.type === 'asn').map(x => x.node.label));
    const netblocks = uniq(nb.filter(x => x.node.type === 'netblock').map(x => x.node.data.cidr || x.node.label));
    return _sec('Address', [
      _kvText('IP', d.ip),
      _kvText('Version', n.type === 'ip6' ? 'IPv6' : 'IPv4'),
      _kvText('Scope', n.scope === false ? 'out of scope' : 'in scope'),
      _kvText('PTR', (d.ptr || []).join(', ')),
      _kvText('Organisation', d.org || sh.org),
      _kvText('ISP', d.isp || sh.isp),
      _kvText('ASN', asnList.join(', ') || (sh.asn ? 'AS' + String(sh.asn).replace(/^AS/i, '') : '')),
      _kvText('Netblocks', netblocks.join(', ')),
      _kvText('Country', sh.country || d.country),
      _kvText('City', sh.city || d.city),
      _kvText('OS', sh.os),
      _kvText('Tags', (d.tags || []).join(', ')),
      _kvText('Shodan hostnames', hostnames.join(', ')),
      _kvText('Shodan domains', (sh.domains || []).join(', ')),
      _kvText('Open ports', ports.join(', ')),
    ].join('')) + _sec('Vulnerabilities (Shodan)', [
      _kvText('CVEs', (d.vulns || []).join(', ')),
    ].join('')) + _sec('Co-hosted domains', _kvText('Reverse IP', (d.cohosted || []).join(', '))) + _sec('Other names', _chips(orgs ? orgs.split(', ') : [], 'badge'));
  }
  if (n.type === 'url'){
    return _sec('URL', [
      _kvText('URL', d.url || n.label, 'long'),
      _kvText('Hostname', d.host),
      _kvText('HTTP status', d.status),
      _kvText('Captured', d.timestamp ? String(d.timestamp) : ''),
      _kvText('MIME type', d.mime),
      _kvText('Title', d.title),
      _kvText('Source', d.source),
    ].join(''));
  }
  if (n.type === 'tech'){
    return _sec('Technology', [
      _kvText('Name', d.name || n.label),
      _kvText('Category', d.category),
      _kvNum('Seen on', (d.hosts || []).length),
      _kvText('Hosts', (d.hosts || []).join(', ')),
    ].join(''));
  }
  if (n.type === 'cert'){
    const counts = d.counts || {};
    return _sec('Certificate authority', [
      _kvText('Issuer', d.issuer || n.label),
      _kvText('Distinguished name', d.issuerFull),
      _kvNum('Certificates seen', certTotal(n)),
      _kvText('By source', Object.entries(counts).map(([k, v]) => `${k}: ${v}`).join(', ')),
      _kvText('Latest expiry', certLatest(n) || ''),
      _kvText('Sample names', (d.samples || []).join(', ')),
    ].join(''));
  }
  if (n.type === 'asn') return _sec('Autonomous system', [
    _kvText('ASN', 'AS' + (d.asn || '')), _kvText('Name', d.name || d.network), _kvText('Holder', d.holder),
    _kvText('Country', d.country), _kvText('Network', d.network), _kvText('AKA', d.aka),
    _kvText('Website', d.website), _kvText('Type', d.networkType), _kvText('Traffic', d.traffic),
    _kvText('Peering policy', d.peeringPolicy), _kvText('AS-SET', d.asSet),
    _kvNum('IPv4 prefixes announced', d.prefixCount),
  ].join(''));
  if (n.type === 'netblock') return _sec('Netblock', [
    _kvText('Prefix / range', d.cidr || n.label, 'long'),
    _kvText('ASN', d.asn),
    _kvText('Name', d.name),
    _kvText('Description', d.desc),
    _kvText('Range', d.start && d.end ? `${d.start} – ${d.end}` : ''),
    _kvText('Country', d.country),
    _kvText('Type', d.type),
  ].join(''));
  if (n.type === 'org') return _sec('Organisation', [_kvText('Name', d.name || n.label), _kvText('Roles', (d.roles || []).join(', '))].join(''));
  if (n.type === 'ns') return _sec('Nameserver', [_kvText('Hostname', d.nameserver || n.label)].join(''));
  if (n.type === 'mx') return _sec('Mail server', [_kvText('Exchange', d.exchange || n.label), _kvText('Preference', d.preference != null ? String(d.preference) : '')].join(''));
  if (n.type === 'email') return _sec('Email address', [_kvText('Address', d.email || n.label), _kvText('Role', d.role)].join(''));
  if (n.type === 'breach'){
    return _sec('Breach', [
      _kvText('Name', d.title || d.name || n.label),
      _kvText('Domain', d.domain),
      _kvText('Breach date', d.breachDate),
      _kvText('Added to HIBP', d.addedDate),
      _kvNum('Accounts', d.pwnCount),
      _kvText('Verified', d.verified ? 'yes' : 'no'),
      _kvText('Data classes', (d.dataClasses || []).join(', ')),
      _kvText('Notes', d.description, 'long'),
    ].join(''));
  }
  if (n.type === 'port'){
    return _sec('Port', [
      _kvText('Port', `${d.port}/${d.transport || 'tcp'}`),
      _kvText('Address', d.ip),
      _kvText('Product', d.product),
      _kvText('Version', d.version),
      _kvText('CPE', d.cpe),
    ].join(''));
  }
  if (n.type === 'record'){
    return _sec('DNS record', [
      _kvText('Name', d.name),
      _kvText('Type', d.recordType),
      _kv('Value', esc(d.value), 'long'),
    ].join(''));
  }
  if (n.type === 'finding'){
    const g = (typeof findingGuidance === 'function') ? findingGuidance(d, n) : null;
    return _sec('Finding', [
      _kv('Severity', `<span class="sev ${esc(d.severity || 'info')}">${esc(d.severity || 'info')}</span>`),
      _kvText('Title', d.title || n.label),
      _kvText('Asset', d.asset),
      _kvText('Source', d.source),
      _kvText('Detail', d.detail),
    ].join(''))
      + (g ? `<div class="insp-sec guide-why"><h4>Why it matters</h4><p class="insp-note">${esc(g.why)}</p></div>` : '')
      + (g ? `<div class="insp-sec guide-fix"><h4>Recommended action</h4><p class="insp-note">${esc(g.fix)}</p></div>` : '');
  }
  return _sec('Details', Object.entries(d).map(([k, v]) => _kvText(prettyKey(k), typeof v === 'object' ? JSON.stringify(v) : String(v))).join(''));
}
function _kvNum(k, v){ if (v === undefined || v === null || v === '') return ''; return _kv(k, esc(fmtNum(v))); }

function renderInspector(){
  const el = $('#inspector'); if (!el) return;
  const n = state.selected ? state.nodes.get(state.selected) : null;
  if (!n){ el.hidden = true; el.innerHTML = ''; return; }
  const meta = TYPES[n.type] || TYPES.record;
  const prev = el.querySelector('.insp-body');
  const prevScroll = prev ? prev.scrollTop : 0;
  const badges = [];
  badges.push(`<span class="badge" style="color:${meta.color};border-color:${meta.color}55">${esc(meta.label)}</span>`);
  if (isHostNode(n) || isIpNode(n) || n.type === 'url') badges.push(n.scope === false ? '<span class="badge out">out of scope</span>' : '<span class="badge scope">in scope</span>');
  if (n.isTarget) badges.push('<span class="badge target">target</span>');
  if (n.pivot) badges.push('<span class="badge pivotbadge">pivot</span>');
  if (isHostNode(n)) badges.push(`<span class="badge">${isHostResolved(n) ? 'resolves' : 'unresolved'}</span>`);

  const nb = neighborsOf(n.id);
  const rank = x => { const i = REL_ORDER.indexOf(x.rel); return i < 0 ? 90 : i; };
  nb.sort((a, b) => rank(a) - rank(b) || a.node.type.localeCompare(b.node.type));
  let relHtml = '';
  if (nb.length){
    const shown = nb.slice(0, 80);
    relHtml = `<div class="insp-sec"><h4>Relationships (${nb.length})</h4>${shown.map(x => {
      const m = TYPES[x.node.type] || TYPES.record;
      return `<button type="button" class="relrow" data-goto="${esc(x.node.id)}" title="${esc(x.node.id)}"><span class="rdot" style="background:${m.color}"></span><span class="rlabel">${esc(trunc(x.node.label, 46))}</span><span class="rrel">${esc(x.rel || m.label)}</span></button>`;
    }).join('')}${nb.length > shown.length ? `<div class="trunc-note">… and ${nb.length - shown.length} more — see the Assets browser.</div>` : ''}</div>`;
  }
  const canPivot = isHostNode(n) || isIpNode(n);
  const pivotIsRoot = isHostNode(n) && (isRootHost(n.host) || n.pivot) || isIpNode(n) && n.isTarget;
  const copyValue = isHostNode(n) ? n.host : isIpNode(n) ? (n.data.ip || n.label) : n.type === 'url' ? (n.data.url || n.label) : n.label;

  const html = `
    <div class="insp-head">
      <span class="insp-dot" style="background:${meta.color};color:${meta.color}"></span>
      <div class="insp-title">
        <h3>${esc(n.type === 'finding' ? (n.data.title || n.label) : n.label)}</h3>
        <div class="meta">${badges.join('')}</div>
      </div>
      <button type="button" class="insp-close" data-act="close" aria-label="Close inspector" title="Close">✕</button>
    </div>
    <div class="insp-body">
      ${(typeof inspectorSummary === 'function' ? inspectorSummary(n) : '')}
      ${inspectorFields(n)}
      ${n.sources && n.sources.length ? `<div class="insp-sec"><h4>Discovered by</h4>${_chips(n.sources)}</div>` : ''}
      ${relHtml}
    </div>
    <div class="insp-actions">
      ${canPivot ? `<button type="button" class="primary" data-act="pivot" ${pivotIsRoot ? 'title="This node is already in scope — re-run sources for it"' : 'title="Add this node to scope and run the applicable sources"'}${pivotIsRoot && state.running ? ' disabled' : ''}>Pivot here</button>` : ''}
      <button type="button" data-act="focus" title="Centre the graph on this node">Focus</button>
      <button type="button" data-act="copy" title="Copy this node’s value">Copy</button>
      <button type="button" data-act="copyjson" title="Copy this node’s structured data as JSON">Copy JSON</button>
    </div>`;
  el.innerHTML = html;
  el.hidden = false;
  const body = el.querySelector('.insp-body');
  if (body && prevScroll) body.scrollTop = prevScroll;
}

function selectNode(id){
  state.selected = id && state.nodes.has(id) ? id : null;
  renderInspector();
  Graph.redraw();
  if (state.selected && state.modalOpen) closeModal();
}
