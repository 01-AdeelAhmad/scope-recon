'use strict';
/* ============================================================================
   ScopeRecon — 45 · assets & report
   Asset collection, filtering, modal tables, JSON report, AI summary, exports.
   ============================================================================ */

const APP_VERSION = '1.3.2';
const ASSET_TABS = [
  { id: 'overview',   label: 'Overview'   },
  { id: 'subdomains', label: 'Subdomains' },
  { id: 'hostnames',  label: 'Hostnames'  },
  { id: 'ips',        label: 'IPs'        },
  { id: 'netblocks',  label: 'Netblocks'  },
  { id: 'dns',        label: 'DNS'        },
  { id: 'urls',       label: 'URLs'       },
  { id: 'tech',       label: 'Tech'       },
  { id: 'certs',      label: 'Certificates' },
  { id: 'breaches',   label: 'Breaches'   },
  { id: 'findings',   label: 'Findings'   },
  { id: 'report',     label: 'Report'     },
];
const ASSET_ROW_CAP = 500;

function scopeSlug(){
  const first = state.targets[0];
  return fileSafe((first && (first.host || first.ip)) || 'recon');
}

/* ── target attribution (multi-source BFS over the graph) ─────────────── */
function buildTargetMap(){
  const map = new Map(); const adj = new Map();
  const link = (x, y) => { let a = adj.get(x); if (!a){ a = []; adj.set(x, a); } a.push(y); };
  for (const e of state.edges){ link(e.a, e.b); link(e.b, e.a); }
  const q = [];
  for (const n of state.nodes.values()){
    let label = '';
    if (n.isTarget) label = n.host || (n.data && n.data.ip) || n.label;
    else if (isHostNode(n) && n.host){
      let best = '';
      for (const r of state.scopeRoots) if (n.host === r || n.host.endsWith('.' + r)){ if (r.length > best.length) best = r; }
      label = best;
    }
    if (label && !map.has(n.id)){ map.set(n.id, label); q.push(n.id); }
  }
  for (let i = 0; i < q.length; i++){
    const id = q[i], lab = map.get(id);
    for (const nb of adj.get(id) || []) if (!map.has(nb) && state.nodes.has(nb)){ map.set(nb, lab); q.push(nb); }
  }
  return map;
}

/* ── collect every asset class into plain, exportable rows ─────────────── */
function collectAssets(){
  const tmap = buildTargetMap();
  const tl = n => (n ? (tmap.get(n.id) || '') : '');
  const hostNodes = [];
  const ipNodes = [];
  for (const n of state.nodes.values()){
    if (isHostNode(n)) hostNodes.push(n);
    else if (isIpNode(n)) ipNodes.push(n);
  }
  hostNodes.sort((a, b) => String(a.host).localeCompare(String(b.host)));
  ipNodes.sort((a, b) => String(a.data.ip || a.label).localeCompare(String(b.data.ip || b.label), undefined, { numeric: true }));

  const hosts = hostNodes.map(n => ({
    nodeId: n.id, host: n.host, kind: n.type, isRoot: isRootHost(n.host) || !!n.isTarget || !!n.pivot,
    target: tl(n), scope: n.scope !== false, resolved: isHostResolved(n),
    ips: hostIps(n).slice(), cnames: (n.cnames || []).slice(), sources: hostSources(n).slice(),
    registrar: n.data.registrar || '', registered: n.data.registered || '', expires: n.data.expires || '',
    registryStatus: n.data.registryStatus || '', http: n.data.http || null,
    cnameDangling: false,
  }));
  const hostByHost = new Map(hosts.map(h => [h.host, h]));
  const subdomains = hosts.filter(h => h.scope && !h.isRoot);

  const portsByIp = new Map();
  for (const n of state.nodes.values()){
    if (n.type !== 'port') continue;
    const ip = n.data.ip || '';
    if (!portsByIp.has(ip)) portsByIp.set(ip, []);
    const p = n.data;
    portsByIp.get(ip).push({ port: Number(p.port) || 0, transport: p.transport || 'tcp', product: p.product || '', version: p.version || '', cpe: p.cpe || '' });
  }
  const ips = ipNodes.map(n => {
    const ip = n.data.ip || n.label;
    const sh = n.data.shodan || {};
    const ports = (portsByIp.get(ip) || []).slice().sort((a, b) => a.port - b.port);
    return {
      nodeId: n.id, ip, version: n.type === 'ip6' ? 'v6' : 'v4', scope: n.scope !== false, target: tl(n),
      ptr: (n.data.ptr || []).slice(), cohosted: (n.data.cohosted || []).slice(),
      org: n.data.org || sh.org || '', isp: n.data.isp || sh.isp || '',
      asn: n.data.asn || (sh.asn ? 'AS' + String(sh.asn).replace(/^AS/i, '') : ''),
      country: sh.country || n.data.country || '', city: sh.city || '', os: sh.os || '',
      hostnames: (sh.hostnames || []).slice(), portList: ports, vulns: (n.data.vulns || []).slice(),
      sources: n.sources.slice(), isTarget: !!n.isTarget,
    };
  });

  const dns = Array.from(state.records.values()).map(r => {
    const hn = state.nodes.get('host:' + r.host);
    let target = hn ? tl(hn) : '';
    if (!target){ for (const root of state.scopeRoots) if (r.host === root || r.host.endsWith('.' + root)){ if (root.length > target.length) target = root; } }
    return { host: r.host, type: r.type, value: r.value, source: r.source || '', target, scope: hn ? hn.scope !== false : inScopeHost(r.host) };
  }).sort((a, b) => a.host.localeCompare(b.host) || a.type.localeCompare(b.type) || a.value.localeCompare(b.value));
  const dnsTypes = uniq(dns.map(r => r.type)).sort();

  const urls = []; const tech = []; const certs = []; const breaches = []; const asns = []; const netblocks = []; const orgs = []; const nameservers = []; const mailServers = []; const emails = [];
  for (const n of state.nodes.values()){
    const d = n.data || {};
    switch (n.type){
      case 'url':
        urls.push({ nodeId: n.id, url: d.url || n.label, host: d.host || '', status: d.status || '', timestamp: d.timestamp || '', mime: d.mime || '', title: d.title || '', source: d.source || '', scope: n.scope !== false, target: tl(n) });
        break;
      case 'tech':
        tech.push({ nodeId: n.id, name: d.name || n.label, category: d.category || '', hosts: (d.hosts || []).slice(), sources: n.sources.slice(), scope: n.scope !== false, target: tl(n) });
        break;
      case 'cert':
        certs.push({ nodeId: n.id, issuer: d.issuer || n.label, issuerFull: d.issuerFull || '', total: certTotal(n), counts: { ...(d.counts || {}) }, latest: certLatest(n), samples: (d.samples || []).slice(), sources: n.sources.slice(), scope: n.scope !== false, target: tl(n) });
        break;
      case 'breach':
        breaches.push({ nodeId: n.id, name: d.name || n.label, title: d.title || d.name || n.label, domain: d.domain || '', breachDate: d.breachDate || '', addedDate: d.addedDate || '', pwnCount: Number(d.pwnCount || 0), dataClasses: (d.dataClasses || []).slice(), description: d.description || '', verified: !!d.verified, scope: n.scope !== false, target: tl(n) });
        break;
      case 'asn':
        asns.push({ asn: 'AS' + String(d.asn || ''), name: d.name || d.network || '', holder: d.holder || '', country: d.country || '', network: d.network || '', website: d.website || '', policy: d.peeringPolicy || '', prefixCount: d.prefixCount != null ? Number(d.prefixCount) : null, target: tl(n) });
        break;
      case 'netblock':
        netblocks.push({ nodeId: n.id, netblock: d.cidr || n.label, name: d.name || '', desc: d.desc || '', asn: d.asn || '', start: d.start || '', end: d.end || '', country: d.country || '', type: d.type || '', sources: n.sources.slice(), scope: n.scope !== false, target: tl(n) });
        break;
      case 'org':
        orgs.push({ name: d.name || n.label, roles: (d.roles || []).slice(), target: tl(n) });
        break;
      case 'ns':
        nameservers.push({ nameserver: d.nameserver || n.label, target: tl(n) });
        break;
      case 'mx':
        mailServers.push({ exchange: d.exchange || n.label, preference: d.preference != null ? d.preference : null, target: tl(n) });
        break;
      case 'email':
        emails.push({ email: d.email || n.label, role: d.role || '', target: tl(n) });
        break;
      default: break;
    }
  }
  urls.sort((a, b) => a.url.localeCompare(b.url));
  tech.sort((a, b) => b.hosts.length - a.hosts.length || a.name.localeCompare(b.name));
  certs.sort((a, b) => b.total - a.total || a.issuer.localeCompare(b.issuer));
  breaches.sort((a, b) => b.pwnCount - a.pwnCount);
  netblocks.sort((a, b) => String(a.netblock).localeCompare(String(b.netblock), undefined, { numeric: true }));

  const findings = state.findings.map(f => {
    const nodeId = 'finding:' + f.id.replace(/^f:/, '');
    const fn = state.nodes.get(nodeId);
    return { ...f, nodeId, target: tl(fn || null), scope: fn ? fn.scope !== false : true };
  });

  const targets = state.targets.map(t => ({ label: t.label, kind: t.kind, host: t.host || null, ip: t.ip || null, input: t.input || '', pivot: !!t.pivot }));
  return { targets, hosts, subdomains, ips, dns, dnsTypes, urls, tech, certs, breaches, findings, asns, netblocks, orgs, nameservers, mailServers, emails, hostByHost };
}

/* ── generic filters ───────────────────────────────────────────────────── */
function _tokens(q){ q = String(q || '').trim().toLowerCase(); return q ? q.split(/\s+/) : []; }
function _tokMatch(hay, toks){ if (!toks.length) return true; hay = String(hay || '').toLowerCase(); return toks.every(t => hay.includes(t)); }
function _targetOk(row, target, tab){
  if (!target || target === 'all') return true;
  if (tab === 'tech') return row.target === target || (row.hosts || []).some(h => h === target || h.endsWith('.' + target));
  if (tab === 'certs' || tab === 'subdomains' || tab === 'hostnames' || tab === 'urls') return row.target === target || (tab !== 'hostnames' && tab !== 'subdomains' ? false : row.host === target || String(row.host).endsWith('.' + target));
  return row.target === target;
}

function assetRows(tab, A, ui){
  ui = ui || state.assetUI;
  const toks = _tokens(ui.q);
  const target = ui.target || 'all';
  const scopeOnly = !!ui.scopeOnly;
  const resolvedOnly = !!ui.resolvedOnly;
  switch (tab){
    case 'subdomains': return A.subdomains.filter(r => _targetOk(r, target, tab) && (!scopeOnly || r.scope) && (!resolvedOnly || r.resolved) && _tokMatch([r.host, r.target, r.ips.join(' '), r.cnames.join(' '), r.sources.join(' '), r.registrar].join(' '), toks));
    case 'hostnames': return A.hosts.filter(r => _targetOk(r, target, tab) && (!scopeOnly || r.scope) && (!resolvedOnly || r.resolved) && _tokMatch([r.host, r.target, r.ips.join(' '), r.cnames.join(' '), r.sources.join(' '), r.registrar].join(' '), toks));
    case 'ips': return A.ips.filter(r => _targetOk(r, target, tab) && (!scopeOnly || r.scope) && _tokMatch([r.ip, r.target, r.ptr.join(' '), r.cohosted.join(' '), r.org, r.isp, r.asn, r.country, r.os, r.vulns.join(' '), r.portList.map(p => `${p.port} ${p.product} ${p.version}`).join(' '), r.sources.join(' ')].join(' '), toks));
    case 'netblocks': return A.netblocks.filter(r => _targetOk(r, target, tab) && (!scopeOnly || r.scope) && _tokMatch([r.netblock, r.name, r.desc, r.asn, r.start, r.end, r.country, r.type, r.sources.join(' '), r.target].join(' '), toks));
    case 'dns': return A.dns.filter(r => _targetOk(r, target, tab) && (!scopeOnly || r.scope) && (ui.dnsType === 'all' || !ui.dnsType || r.type === ui.dnsType) && _tokMatch([r.host, r.type, r.value, r.source, r.target].join(' '), toks));
    case 'urls': return A.urls.filter(r => _targetOk(r, target, tab) && (!scopeOnly || r.scope) && _tokMatch([r.url, r.host, r.status, r.mime, r.title, r.source, r.target].join(' '), toks));
    case 'tech': return A.tech.filter(r => _targetOk(r, target, tab) && _tokMatch([r.name, r.category, r.hosts.join(' '), r.sources.join(' '), r.target].join(' '), toks));
    case 'certs': return A.certs.filter(r => _targetOk(r, target, tab) && _tokMatch([r.issuer, r.issuerFull, r.samples.join(' '), r.sources.join(' '), r.target].join(' '), toks));
    case 'breaches': return A.breaches.filter(r => _targetOk(r, target, tab) && (!scopeOnly || r.scope) && _tokMatch([r.name, r.title, r.domain, r.breachDate, r.dataClasses.join(' '), r.target].join(' '), toks));
    case 'findings': return A.findings.filter(r => _targetOk(r, target, tab) && (!scopeOnly || r.scope) && _tokMatch([r.severity, r.title, r.detail, r.asset, r.source, r.target].join(' '), toks));
    default: return [];
  }
}
function tabCount(tab, A){
  switch (tab){
    case 'overview': return A.findings.length;
    case 'subdomains': return A.subdomains.length;
    case 'hostnames': return A.hosts.length;
    case 'ips': return A.ips.length;
    case 'netblocks': return A.netblocks.length;
    case 'dns': return A.dns.length;
    case 'urls': return A.urls.length;
    case 'tech': return A.tech.length;
    case 'certs': return A.certs.length;
    case 'breaches': return A.breaches.length;
    case 'findings': return A.findings.length;
    default: return 0;
  }
}
function assetListText(tab, rows){
  return rows.map(r => {
    switch (tab){
      case 'subdomains': case 'hostnames': return r.host;
      case 'ips': return r.ip;
      case 'netblocks': return `${r.netblock}${r.asn ? '\t' + r.asn : ''}${r.name ? '\t' + r.name : ''}`;
      case 'dns': return `${r.host}\t${r.type}\t${r.value}`;
      case 'urls': return r.url;
      case 'tech': return r.name;
      case 'certs': return r.issuer;
      case 'breaches': return r.name;
      case 'findings': return `[${String(r.severity).toUpperCase()}] ${r.title}${r.asset ? ' — ' + r.asset : ''}`;
      default: return '';
    }
  }).join('\n');
}

/* ── modal rendering ───────────────────────────────────────────────────── */
let _modalTimer = null;
function scheduleModalRefresh(){
  if (_modalTimer) return;
  _modalTimer = setTimeout(() => { _modalTimer = null; refreshModal(); }, 320);
}
function refreshModal(){
  if (!state.modalOpen) return;
  const A = collectAssets();
  renderAssetTabs(A); renderAssetFilterOptions(A); renderAssetBody(A);
}
function syncAssetFilterDefaults(){ /* kept for the options panel hook */ }

function openModal(tab){
  if (tab) state.assetUI.tab = tab;
  state.modalOpen = true;
  const modal = $('#modal'); if (modal) modal.hidden = false;
  refreshModal();
  const q = $('#asset-q'); if (q && state.assetUI.q) q.value = state.assetUI.q;
}
function closeModal(){
  state.modalOpen = false;
  const modal = $('#modal'); if (modal) modal.hidden = true;
}
function renderAssetTabs(A){
  const wrap = $('#asset-tabs'); if (!wrap) return;
  A = A || collectAssets();
  wrap.innerHTML = ASSET_TABS.map(t => {
    const n = t.id === 'report' ? '' : `<span class="tc">${fmtNum(tabCount(t.id, A))}</span>`;
    return `<button type="button" class="tab${state.assetUI.tab === t.id ? ' active' : ''}" data-tab="${t.id}" role="tab" aria-selected="${state.assetUI.tab === t.id ? 'true' : 'false'}">${esc(t.label)}${n}</button>`;
  }).join('');
  const title = $('#modal-title');
  if (title) title.textContent = state.assetUI.tab === 'overview' ? 'Insights' : state.assetUI.tab === 'report' ? 'JSON report' : 'Assets';
  const card = document.querySelector('#modal .modal-card');
  if (card) card.setAttribute('aria-label', title ? title.textContent : 'Assets');
  const sub = $('#modal-sub');
  if (sub){
    const s = computeStats();
    sub.textContent = `${s.hosts} hostnames · ${s.ips} IPs · ${s.dns} DNS records · ${s.findings} findings`;
  }
}
function renderAssetFilterOptions(A){
  A = A || collectAssets();
  const sel = $('#asset-target'); if (!sel) return;
  const labels = uniq([...A.targets.map(t => t.label), ...(state.assetUI.target !== 'all' ? [state.assetUI.target] : [])].filter(Boolean));
  const sig = labels.join('|');
  if (sel.dataset.sig !== sig){
    sel.dataset.sig = sig;
    sel.innerHTML = `<option value="all">All targets</option>` + labels.map(l => `<option value="${esc(l)}">${esc(l)}</option>`).join('');
  }
  if (Array.from(sel.options).some(o => o.value === state.assetUI.target)) sel.value = state.assetUI.target; else { state.assetUI.target = 'all'; sel.value = 'all'; }
  const dt = $('#asset-dnstype');
  if (dt){
    const tsig = A.dnsTypes.join('|');
    if (dt.dataset.sig !== tsig){
      dt.dataset.sig = tsig;
      dt.innerHTML = `<option value="all">All DNS types</option>` + A.dnsTypes.map(t => `<option value="${esc(t)}">${esc(t)}</option>`).join('');
    }
    if (!Array.from(dt.options).some(o => o.value === state.assetUI.dnsType)) state.assetUI.dnsType = 'all';
    dt.value = state.assetUI.dnsType;
  }
  const sc = $('#asset-scope'); if (sc) sc.checked = !!state.assetUI.scopeOnly;
  const rs = $('#asset-res'); if (rs) rs.checked = !!state.assetUI.resolvedOnly;
}

function _cell(v){ return v ? esc(v) : '<span class="dim">—</span>'; }
function _table(headers, rowsHtml, tab){
  const sort = state.assetUI.sort || {};
  const sorted = tab && sort.col != null ? ' sorted' : '';
  return `<table class="assets"><thead><tr>${headers.map((h, i) => {
    const arrow = tab ? `<span class="sarrow">${sort.col === i ? (sort.dir === 'desc' ? '▼' : '▲') : '↕'}</span>` : '';
    return `<th${tab ? ` class="sortable${sort.col === i ? sorted : ''}" data-sortcol="${i}" title="Click to sort"` : ''}>${esc(h)}${arrow}</th>`;
  }).join('')}<th class="actth">Actions</th></tr></thead><tbody>${rowsHtml.join('')}</tbody></table>`;
}
function _scopePill(scope){ return scope ? '<span class="pill in">in</span>' : '<span class="pill out">out</span>'; }
function _rowActs(nodeId, copyVal, copyTitle){
  let b = '';
  if (nodeId) b += `<button type="button" data-goto-node="${esc(nodeId)}" title="Show on the graph">Locate</button>`;
  if (copyVal) b += `<button type="button" data-copy-text="${esc(copyVal)}" title="Copy ${esc(copyTitle || copyVal)}">Copy</button>`;
  return `<td class="acts">${b || '<span class="dim">—</span>'}</td>`;
}
function _findingGuideHtml(r){
  if (typeof findingGuidance !== 'function') return '';
  const g = findingGuidance(r, null);
  if (!g) return '';
  return `<details class="rowguide"><summary>Why it matters &amp; how to fix</summary><p><b>Why:</b> ${esc(g.why)}</p><p><b>Fix:</b> ${esc(g.fix)}</p></details>`;
}

function assetTableHtml(tab, rows){
  if (!rows.length) return `<div class="empty-msg"><b>No rows match the current filters.</b><br>Clear the search box or loosen the filters — or run the recon sources that produce this asset class.</div>`;
  if (typeof sortAssetRows === 'function') rows = sortAssetRows(tab, rows);
  const shown = rows.slice(0, ASSET_ROW_CAP);
  const body = [];
  const trunc = `<div class="trunc-note">Showing the first ${fmtNum(shown.length)} of ${fmtNum(rows.length)} rows. Filters and Copy/Save still use the full set.</div>`;
  switch (tab){
    case 'subdomains': case 'hostnames':
      for (const r of shown){
        const role = r.isRoot ? ` <span class="pill">${r.kind === 'target' ? 'target' : 'root'}</span>` : '';
        body.push(`<tr><td class="mono">${esc(r.host)}${role}</td><td>${_scopePill(r.scope)}</td><td class="mono">${r.ips.length ? esc(r.ips.join(', ')) : '<span class="dim">unresolved</span>'}</td><td class="dim">${_cell(r.sources.join(', '))}</td><td class="dim tgt">${_cell(r.target)}</td>${_rowActs(r.nodeId, r.host, 'hostname')}</tr>`);
      }
      return _table(['Hostname', 'Scope', 'Addresses', 'Sources', 'Target'], body, tab) + (rows.length > shown.length ? trunc : '');
    case 'ips':
      for (const r of shown){
        const net = [r.asn, r.org, r.isp].filter(Boolean).join(' · ');
        const ports = r.portList.map(p => `${p.port}/${p.transport}`).join(', ');
        body.push(`<tr><td class="mono">${esc(r.ip)}${r.isTarget ? ' <span class="pill">target</span>' : ''}</td><td>${r.version}</td><td>${_scopePill(r.scope)}</td><td class="mono">${_cell(r.ptr.join(', '))}</td><td>${_cell(net)}</td><td class="mono">${_cell(ports)}</td><td class="dim tgt">${_cell(r.target)}</td>${_rowActs(r.nodeId, r.ip, 'IP address')}</tr>`);
      }
      return _table(['IP', 'Ver', 'Scope', 'PTR', 'Organisation / ASN', 'Shodan ports', 'Target'], body, tab) + (rows.length > shown.length ? trunc : '');
    case 'netblocks':
      for (const r of shown){
        const label = [r.name, r.desc].filter(Boolean).join(' — ');
        body.push(`<tr><td class="mono">${esc(r.netblock)}</td><td class="mono">${_cell(r.asn)}</td><td>${_cell(label)}</td><td>${_scopePill(r.scope)}</td><td class="dim">${_cell(r.sources.join(', '))}</td><td class="dim tgt">${_cell(r.target)}</td>${_rowActs(r.nodeId, r.netblock, 'netblock')}</tr>`);
      }
      return _table(['Netblock', 'ASN', 'Name / description', 'Scope', 'Sources', 'Target'], body, tab) + (rows.length > shown.length ? trunc : '');
    case 'dns':
      for (const r of shown) body.push(`<tr><td class="mono">${esc(r.host)}</td><td>${esc(r.type)}</td><td class="mono">${esc(r.value)}</td><td class="dim">${_cell(r.source)}</td><td class="dim tgt">${_cell(r.target)}</td>${_rowActs(null, r.value, 'record value')}</tr>`);
      return _table(['Name', 'Type', 'Value', 'Source', 'Target'], body, tab) + (rows.length > shown.length ? trunc : '');
    case 'urls':
      for (const r of shown) body.push(`<tr><td class="mono">${esc(r.url)}</td><td class="num">${_cell(r.status)}</td><td class="mono">${esc(r.host)}</td><td class="dim">${_cell(r.source)}</td><td class="dim tgt">${_cell(r.target)}</td>${_rowActs(r.nodeId, r.url, 'URL')}</tr>`);
      return _table(['URL', 'Status', 'Hostname', 'Source', 'Target'], body, tab) + (rows.length > shown.length ? trunc : '');
    case 'tech':
      for (const r of shown) body.push(`<tr><td>${esc(r.name)}</td><td class="dim">${_cell(r.category)}</td><td class="mono">${_cell(r.hosts.slice(0, 6).join(', ') + (r.hosts.length > 6 ? ` (+${r.hosts.length - 6})` : ''))}</td><td class="dim">${_cell(r.sources.join(', '))}</td><td class="dim tgt">${_cell(r.target)}</td>${_rowActs(r.nodeId, r.name, 'technology')}</tr>`);
      return _table(['Technology', 'Category', 'Seen on', 'Sources', 'Target'], body, tab) + (rows.length > shown.length ? trunc : '');
    case 'certs':
      for (const r of shown) body.push(`<tr><td>${esc(r.issuer)}</td><td class="num">${fmtNum(r.total)}</td><td class="mono">${_cell(r.latest)}</td><td class="mono">${_cell(r.samples.slice(0, 4).join(', ') + (r.samples.length > 4 ? ' …' : ''))}</td><td class="dim">${_cell(r.sources.join(', '))}</td>${_rowActs(r.nodeId, r.issuer, 'certificate issuer')}</tr>`);
      return _table(['Issuer', 'Certificates', 'Latest expiry', 'Sample names', 'Sources'], body, tab) + (rows.length > shown.length ? trunc : '');
    case 'breaches':
      for (const r of shown) body.push(`<tr><td>${esc(r.title)}${r.verified ? ' <span class="pill">verified</span>' : ''}</td><td class="mono">${_cell(r.domain)}</td><td class="mono">${_cell(r.breachDate)}</td><td class="num">${fmtNum(r.pwnCount)}</td><td class="dim">${_cell(r.dataClasses.join(', '))}</td>${_rowActs(r.nodeId, r.name, 'breach')}</tr>`);
      return _table(['Breach', 'Domain', 'Breach date', 'Accounts', 'Data classes'], body, tab) + (rows.length > shown.length ? trunc : '');
    case 'findings':
      for (const r of shown) body.push(`<tr><td><span class="sev ${esc(r.severity)}">${esc(r.severity)}</span></td><td><b>${esc(r.title)}</b><div class="dim" style="margin-top:2px">${esc(r.detail)}</div>${_findingGuideHtml(r)}</td><td class="mono">${_cell(r.asset)}</td><td class="dim">${_cell(r.source)}</td><td class="dim tgt">${_cell(r.target)}</td>${_rowActs(r.nodeId, r.asset || r.title, 'asset')}</tr>`);
      return _table(['Severity', 'Finding', 'Asset', 'Source', 'Target'], body, tab) + (rows.length > shown.length ? trunc : '');
    default:
      return '';
  }
}

function renderAssetBody(A){
  const body = $('#asset-body'); if (!body) return;
  A = A || collectAssets();
  const tab = state.assetUI.tab;
  const tools = $('#asset-tools');
  const dnsSel = $('#asset-dnstype'), scopeWrap = $('#asset-scope-wrap'), resWrap = $('#asset-res-wrap'), targetSel = $('#asset-target');
  const custom = tab === 'report' || tab === 'overview';
  if (tools) tools.hidden = custom;
  if (dnsSel) dnsSel.hidden = tab !== 'dns';
  if (scopeWrap) scopeWrap.hidden = custom || !['subdomains', 'hostnames', 'ips', 'netblocks', 'dns', 'urls', 'breaches', 'findings'].includes(tab);
  if (resWrap) resWrap.hidden = custom || !['subdomains', 'hostnames'].includes(tab);
  if (targetSel) targetSel.hidden = custom;
  const countEl = $('#asset-count');
  const copyBtn = $('#asset-copy'), saveBtn = $('#asset-save'), csvBtn = $('#asset-csv');
  if (csvBtn) csvBtn.hidden = custom || tab === 'report';

  if (tab === 'overview'){
    body.innerHTML = (typeof overviewHtml === 'function') ? overviewHtml(A) : '';
    if (countEl) countEl.textContent = `${fmtNum(A.findings.length)} findings · ${fmtNum(A.hosts.length)} hostnames · ${fmtNum(A.ips.length)} IPs`;
    if (copyBtn) copyBtn.disabled = true;
    if (saveBtn) saveBtn.disabled = true;
    if (csvBtn) csvBtn.disabled = true;
    return;
  }
  if (csvBtn) csvBtn.disabled = false;
  if (tab === 'report'){
    const text = JSON.stringify(buildReport(A), null, 2);
    body.innerHTML = `<pre class="report">${esc(text)}</pre>`;
    if (countEl) countEl.textContent = `${fmtNum(text.split('\n').length)} lines · JSON`;
    if (copyBtn) copyBtn.disabled = true;
    if (saveBtn) saveBtn.disabled = true;
    return;
  }
  if (copyBtn) copyBtn.disabled = false;
  if (saveBtn) saveBtn.disabled = false;
  const rows = assetRows(tab, A, state.assetUI);
  body.innerHTML = assetTableHtml(tab, rows);
  if (countEl) countEl.textContent = `${fmtNum(rows.length)} of ${fmtNum(tabCount(tab, A))} ${tab} shown${state.assetUI.q ? ` · filter “${state.assetUI.q}”` : ''}`;
}

/* ── JSON report ───────────────────────────────────────────────────────── */
function buildReport(A){
  A = A || collectAssets();
  const s = computeStats();
  const elapsed = state.elapsedMs ? Math.round(state.elapsedMs) : null;
  const hosts = A.hosts.map(h => ({
    host: h.host, kind: h.kind, inScope: h.scope, isScopeRoot: h.isRoot, target: h.target || null,
    resolved: h.resolved, ips: h.ips, cnames: h.cnames, sources: h.sources,
    registrar: h.registrar || null, registered: h.registered || null, expires: h.expires || null, registryStatus: h.registryStatus || null,
    http: h.http || null,
  }));
  const ips = A.ips.map(r => ({ ip: r.ip, version: r.version, inScope: r.scope, target: r.target || null, ptr: r.ptr, cohosted: r.cohosted, organisation: r.org || null, isp: r.isp || null, asn: r.asn || null, country: r.country || null, city: r.city || null, os: r.os || null, shodanHostnames: r.hostnames, openPorts: r.portList, shodanCves: r.vulns, sources: r.sources }));
  const sources = {};
  for (const src of SOURCES){
    const st = state.srcStats[src.id];
    sources[src.id] = { enabled: state.enabled[src.id] !== false, status: sourceStatus(src), requestsOk: st ? st.ok : 0, requestsFailed: st ? st.err : 0 };
  }
  const tmap = buildTargetMap();
  return {
    tool: 'ScopeRecon', version: APP_VERSION, generatedAt: new Date().toISOString(), elapsedMs: elapsed,
    scope: { targets: A.targets.map(t => ({ value: t.label, kind: t.kind, pivot: t.pivot })), roots: Array.from(state.scopeRoots) },
    stats: { ...s },
    hosts,
    subdomains: A.subdomains.map(h => h.host),
    ips,
    dns: A.dns.map(r => ({ name: r.host, type: r.type, value: r.value, source: r.source || null, inScope: r.scope, target: r.target || null })),
    urls: A.urls.map(r => ({ url: r.url, host: r.host, status: r.status || null, capturedAt: r.timestamp || null, mimeType: r.mime || null, title: r.title || null, source: r.source || null, inScope: r.scope, target: r.target || null })),
    technologies: A.tech.map(r => ({ name: r.name, category: r.category || null, seenOn: r.hosts, sources: r.sources, target: r.target || null })),
    certificateIssuers: A.certs.map(r => ({ issuer: r.issuer, distinguishedName: r.issuerFull || null, certificates: r.total, bySource: r.counts, latestExpiry: r.latest || null, sampleNames: r.samples, sources: r.sources, target: r.target || null })),
    breaches: A.breaches.map(r => ({ name: r.name, title: r.title, domain: r.domain || null, breachDate: r.breachDate || null, addedDate: r.addedDate || null, accounts: r.pwnCount, dataClasses: r.dataClasses, verified: r.verified, target: r.target || null })),
    findings: state.findings.map(f => {
      const nodeId = 'finding:' + f.id.replace(/^f:/, '');
      const fn = state.nodes.get(nodeId);
      const t = fn ? tmap.get(fn.id) : '';
      return { severity: f.severity, title: f.title, detail: f.detail, asset: f.asset || null, source: f.source, firstSeen: new Date(f.time).toISOString(), target: t || null };
    }),
    asns: A.asns, netblocks: A.netblocks.map(r => ({ netblock: r.netblock, asn: r.asn || null, name: r.name || null, description: r.desc || null, start: r.start || null, end: r.end || null, country: r.country || null, type: r.type || null, sources: r.sources, inScope: r.scope, target: r.target || null })),
    organisations: A.orgs, nameservers: A.nameservers, mailServers: A.mailServers, contactEmails: A.emails,
    sources,
    warnings: state.logs.filter(l => l.level === 'warn' || l.level === 'err').slice(-80).map(l => ({ time: new Date(l.t).toISOString(), level: l.level, source: l.src, message: l.msg })),
  };
}

/* ── AI summary (compact markdown) ─────────────────────────────────────── */
function aiSummary(A){
  A = A || collectAssets();
  const s = computeStats();
  const L = [];
  L.push(`# ScopeRecon report — ${A.targets.map(t => t.label).join(', ') || 'no targets'}`);
  L.push(`Generated ${new Date().toISOString()}${state.elapsedMs ? ` · run time ${(state.elapsedMs / 1000).toFixed(1)}s` : ''} · ${A.targets.length} target${A.targets.length === 1 ? '' : 's'}`);
  L.push('', '## Snapshot');
  L.push(`- Hostnames: ${s.hosts} (${s.subdomains} subdomains, ${s.domains} apex domains, ${s.targets} targets)`);
  L.push(`- IP addresses: ${s.ips}${s.ipv6 ? ` (${s.ipv6} IPv6)` : ''} · DNS records: ${s.dns} · URLs: ${s.urls}`);
  L.push(`- Technologies: ${s.tech} · Certificate issuers: ${s.certs} · Breaches: ${s.breaches} · Open ports: ${s.ports}`);
  L.push(`- Netblocks: ${s.netblocks} · ASNs: ${s.asns} · Organisations: ${s.orgs}`);
  L.push(`- Findings: ${s.findings} (${s.high} high, ${s.medium} medium, ${s.low} low, ${s.info} info)`);
  if (A.findings.length){
    L.push('', '## Findings');
    for (const f of A.findings.slice(0, 60)) L.push(`- [${String(f.severity).toUpperCase()}] ${f.title}${f.asset ? ` (asset: ${f.asset})` : ''} — ${f.detail}`);
    if (A.findings.length > 60) L.push(`- … ${A.findings.length - 60} more in the JSON report`);
  }
  L.push('', '## Targets');
  for (const t of A.targets){
    L.push(`### ${t.label} (${t.kind}${t.pivot ? ', pivot' : ''})`);
    if (t.kind === 'ip'){
      const r = A.ips.find(x => x.ip === t.ip);
      if (r){
        if (r.ptr.length) L.push(`- PTR: ${r.ptr.join(', ')}`);
        const net = [r.org, r.isp, r.asn, r.country].filter(Boolean).join(' · ');
        if (net) L.push(`- Network: ${net}`);
        if (r.portList.length) L.push('- Ports: ' + r.portList.map(p => `${p.port}/${p.transport}${p.product ? ' ' + p.product + (p.version ? ' ' + p.version : '') : ''}`).join(', '));
        if (r.vulns.length) L.push('- Shodan CVEs: ' + r.vulns.join(', '));
      }
      continue;
    }
    const r = A.hosts.find(x => x.host === t.label);
    if (!r){ L.push('- Not resolved in this graph yet.'); continue; }
    const reg = [];
    if (r.registrar) reg.push('registrar ' + r.registrar);
    if (r.registered) reg.push('registered ' + r.registered);
    if (r.expires) reg.push('expires ' + r.expires);
    if (r.registryStatus) reg.push('status ' + r.registryStatus);
    if (reg.length) L.push('- Registry: ' + reg.join(' · '));
    const ns = uniq(neighborsOf('host:' + r.host).filter(x => x.node.type === 'ns').map(x => x.node.data.nameserver || x.node.label));
    if (ns.length) L.push('- Nameservers: ' + ns.join(', '));
    const mx = neighborsOf('host:' + r.host).filter(x => x.node.type === 'mx').map(x => x.node.data.exchange || x.node.label);
    if (mx.length) L.push('- Mail servers: ' + uniq(mx).slice(0, 6).join(', '));
    if (r.ips.length) L.push('- Resolves to: ' + r.ips.join(', '));
    if (r.http) L.push(`- HTTP: ${r.http.status || '?'}${r.http.server ? ' · ' + r.http.server : ''}${r.http.cdn ? ' · ' + r.http.cdn : ''}`);
  }
  if (A.breaches.length){
    L.push('', '## Breach exposure');
    for (const b of A.breaches.slice(0, 25)) L.push(`- ${b.title} (${b.domain || '?'}) — ${b.breachDate || 'date unknown'} · ${fmtNum(b.pwnCount)} accounts · ${b.dataClasses.slice(0, 6).join(', ')}`);
  }
  if (A.subdomains.length){
    L.push('', `## In-scope hostnames (${A.subdomains.length})`);
    for (const h of A.subdomains.slice(0, 250)) L.push(`- ${h.host}${h.ips.length ? ' → ' + h.ips.join(', ') : ''}${h.cnames.length && !h.ips.length ? ' → CNAME ' + h.cnames.join(', ') : ''}`);
    if (A.subdomains.length > 250) L.push(`- … ${A.subdomains.length - 250} more`);
  }
  if (A.ips.length){
    L.push('', `## Addresses (${A.ips.length})`);
    for (const r of A.ips.slice(0, 80)){
      const bits = [r.ptr.length ? 'PTR ' + r.ptr.join(', ') : '', [r.asn, r.org, r.isp, r.country].filter(Boolean).join(' '), r.portList.length ? 'ports ' + r.portList.map(p => p.port).join(',') : '', r.vulns.length ? 'CVEs ' + r.vulns.slice(0, 5).join(', ') : ''].filter(Boolean);
      L.push(`- ${r.ip}${r.scope ? '' : ' (out of scope)'}${bits.length ? ' — ' + bits.join(' · ') : ''}`);
    }
    if (A.ips.length > 80) L.push(`- … ${A.ips.length - 80} more`);
  }
  if (A.tech.length){
    L.push('', '## Technologies');
    for (const t of A.tech.slice(0, 60)) L.push(`- ${t.name}${t.category ? ' (' + t.category + ')' : ''}${t.hosts.length ? ' — ' + t.hosts.slice(0, 5).join(', ') + (t.hosts.length > 5 ? ` +${t.hosts.length - 5}` : '') : ''}`);
  }
  if (A.certs.length){
    L.push('', '## Certificate issuers');
    for (const c of A.certs.slice(0, 25)) L.push(`- ${c.issuer}${c.total ? ' ×' + c.total : ''}${c.latest ? ' · latest expiry ' + c.latest : ''}`);
  }
  if (A.netblocks.length){
    L.push('', `## Netblocks (${A.netblocks.length})`);
    for (const nb of A.netblocks.slice(0, 60)) L.push(`- ${nb.netblock}${nb.asn ? ' (' + nb.asn + ')' : ''}${nb.name || nb.desc ? ' — ' + [nb.name, nb.desc].filter(Boolean).join(': ') : ''}`);
    if (A.netblocks.length > 60) L.push(`- … ${A.netblocks.length - 60} more`);
  }
  if (A.urls.length){
    L.push('', `## Archived / observed URLs (${A.urls.length})`);
    for (const u of A.urls.slice(0, 40)) L.push(`- ${u.status ? '[' + u.status + '] ' : ''}${u.url}`);
    if (A.urls.length > 40) L.push(`- … ${A.urls.length - 40} more`);
  }
  L.push('', '_Passive OSINT only — validate every finding before reporting._');
  return L.join('\n');
}

/* ── exports ───────────────────────────────────────────────────────────── */
async function copyAiSummary(){
  const text = aiSummary();
  await copyWithToast(text, `AI summary copied (${text.length.toLocaleString()} chars)`);
}
async function copyJsonReport(){
  const text = JSON.stringify(buildReport(), null, 2);
  await copyWithToast(text, `JSON report copied (${text.length.toLocaleString()} chars)`);
}
function downloadJsonReport(){
  downloadText(`scoperecon-${scopeSlug()}-${dateSlug()}.json`, JSON.stringify(buildReport(), null, 2), 'application/json');
  toast('JSON report downloaded');
}
function exportGraphPng(){
  const dataUrl = Graph.snapshot();
  if (!dataUrl){ toast('Could not render the graph canvas', true); return; }
  try {
    const [head, b64] = dataUrl.split(',');
    const mime = (head.match(/data:([^;]+)/) || [])[1] || 'image/png';
    const bin = atob(b64); const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    downloadBlob(`scoperecon-${scopeSlug()}-${dateSlug()}.png`, new Blob([bytes], { type: mime }));
    toast('Graph PNG downloaded');
  } catch (e){ toast('PNG export failed in this browser', true); }
}
async function copyCurrentAssetList(){
  const tab = state.assetUI.tab;
  if (tab === 'report'){ await copyJsonReport(); return; }
  const A = collectAssets();
  const rows = assetRows(tab, A, state.assetUI);
  if (!rows.length){ toast('Nothing to copy — no rows in the current view', true); return; }
  const text = assetListText(tab, rows);
  await copyWithToast(text, `Copied ${fmtNum(rows.length)} ${tab}${rows.length === 1 ? '' : ''} row${rows.length === 1 ? '' : 's'}`);
}
function saveCurrentAssetList(){
  const tab = state.assetUI.tab;
  if (tab === 'report'){ downloadJsonReport(); return; }
  if (tab === 'overview'){ toast('Switch to a data tab to save a list', true); return; }
  const A = collectAssets();
  const rows = assetRows(tab, A, state.assetUI);
  if (!rows.length){ toast('Nothing to save — no rows in the current view', true); return; }
  downloadText(`scoperecon-${scopeSlug()}-${tab}-${dateSlug()}.txt`, assetListText(tab, rows) + '\n');
  toast(`Saved ${fmtNum(rows.length)} ${tab} row${rows.length === 1 ? '' : 's'} as .txt`);
}
function saveCurrentAssetCsv(){
  const tab = state.assetUI.tab;
  if (tab === 'report' || tab === 'overview'){ toast('Switch to a data tab to save CSV', true); return; }
  const A = collectAssets();
  const rows = assetRows(tab, A, state.assetUI);
  if (!rows.length){ toast('Nothing to save — no rows in the current view', true); return; }
  const drop = new Set(['nodeId']);
  const cols = [];
  for (const r of rows) for (const k of Object.keys(r)) if (!drop.has(k) && !cols.includes(k)) cols.push(k);
  if (!cols.length) cols.push('value');
  const cell = v => {
    if (v == null) return '';
    let s = Array.isArray(v) ? v.map(x => (x && typeof x === 'object') ? JSON.stringify(x) : String(x)).join('; ') : (typeof v === 'object' ? JSON.stringify(v) : String(v));
    if (/^[=+@-]/.test(s) && !/^[-\d]/.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
  };
  const csv = [cols.map(cell).join(',')].concat(rows.map(r => cols.map(c => cell(r[c])).join(','))).join('\r\n');
  downloadText(`scoperecon-${scopeSlug()}-${tab}-${dateSlug()}.csv`, '\ufeff' + csv, 'text/csv;charset=utf-8');
  toast(`Saved ${fmtNum(rows.length)} ${tab} row${rows.length === 1 ? '' : 's'} as .csv`);
}
