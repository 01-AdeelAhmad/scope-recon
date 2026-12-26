'use strict';
/* ============================================================================
   ScopeRecon — 00 · core
   Utilities, taxonomy, state model, persistence, graph model helpers.
   Everything runs in the browser tab. No backend, no telemetry.
   ============================================================================ */

/* ── DOM & misc helpers ─────────────────────────────────────────────────── */
const $  = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const clamp = (v, a, b) => Math.max(a, Math.min(b, v));
const trunc = (s, n) => { s = String(s ?? ''); return s.length > n ? s.slice(0, Math.max(0, n - 1)) + '…' : s; };
const uniq = arr => Array.from(new Set(arr));
const addUnique = (arr, v) => { if (v && !arr.includes(v)) arr.push(v); };
const stripHtml = s => String(s ?? '').replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
const fmtNum = n => Number(n || 0).toLocaleString('en-US');

function hashStr(str){
  let h = 2166136261 >>> 0;
  str = String(str);
  for (let i = 0; i < str.length; i++){ h ^= str.charCodeAt(i); h = Math.imul(h, 16777619); }
  return (h >>> 0).toString(36);
}
function fmtTime(ts){
  const d = ts ? new Date(ts) : new Date();
  return d.toTimeString().slice(0, 8);
}
function dateSlug(){ return new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19); }
function fileSafe(s){ return String(s || 'recon').toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60) || 'recon'; }
function prettyKey(k){
  return String(k).replace(/_/g, ' ').replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/^./, c => c.toUpperCase());
}
function prettyList(arr){ return Array.isArray(arr) ? arr.filter(x => x !== '' && x != null).join(', ') : String(arr ?? ''); }

/* ── clipboard / download / toast ──────────────────────────────────────── */
let toastTimer = null;
function toast(msg, isErr = false){
  const el = $('#toast'); if (!el) return;
  el.textContent = msg;
  el.classList.toggle('err', !!isErr);
  el.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove('show'), 2600);
}
async function copyText(text){
  try {
    if (navigator.clipboard && window.isSecureContext !== false){ await navigator.clipboard.writeText(text); return true; }
  } catch (e) {}
  try {
    const ta = document.createElement('textarea');
    ta.value = text; ta.setAttribute('readonly', ''); ta.style.cssText = 'position:fixed;left:-9999px;top:0;opacity:0';
    document.body.appendChild(ta); ta.select();
    const ok = document.execCommand('copy');
    ta.remove(); return ok;
  } catch (e){ return false; }
}
async function copyWithToast(text, okMsg){
  const ok = await copyText(text);
  toast(ok ? (okMsg || 'Copied to clipboard') : 'Clipboard unavailable — copy the text manually', !ok);
}
function downloadBlob(name, blob){
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = name; a.style.display = 'none';
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}
function downloadText(name, text, mime = 'text/plain;charset=utf-8'){
  downloadBlob(name, new Blob([text], { type: mime }));
}

/* ── taxonomy ──────────────────────────────────────────────────────────── */
const TYPES = {
  target:    { label: 'Target',       color: '#d24a20', r: 11,  shape: 'square'  },
  domain:    { label: 'Domain',       color: '#215aa8', r: 9,   shape: 'circle'  },
  subdomain: { label: 'Hostname',     color: '#3d76bb', r: 6.4, shape: 'circle'  },
  ip:        { label: 'IPv4',         color: '#1b7d62', r: 7.2, shape: 'circle'  },
  ip6:       { label: 'IPv6',         color: '#12857d', r: 7.2, shape: 'circle'  },
  asn:       { label: 'ASN',          color: '#5c48b0', r: 7,   shape: 'circle'  },
  org:       { label: 'Organisation', color: '#8446ad', r: 7,   shape: 'circle'  },
  netblock:  { label: 'Netblock',     color: '#6257b8', r: 5.2, shape: 'circle'  },
  ns:        { label: 'Nameserver',   color: '#b23a74', r: 5.4, shape: 'circle'  },
  mx:        { label: 'Mail server',  color: '#bf6420', r: 5.4, shape: 'circle'  },
  record:    { label: 'DNS record',   color: '#6a7482', r: 4.4, shape: 'circle'  },
  tech:      { label: 'Technology',   color: '#0e7683', r: 5,   shape: 'circle'  },
  port:      { label: 'Port',         color: '#96740f', r: 4.8, shape: 'circle'  },
  cert:      { label: 'Certificate',  color: '#a53f92', r: 6.6, shape: 'circle'  },
  url:       { label: 'URL',          color: '#557a1f', r: 4.4, shape: 'circle'  },
  email:     { label: 'Email',        color: '#7452b8', r: 5,   shape: 'circle'  },
  breach:    { label: 'Breach',       color: '#bf2f38', r: 7,   shape: 'circle'  },
  finding:   { label: 'Finding',      color: '#c2372e', r: 8,   shape: 'diamond' },
};
const HOST_TYPES = new Set(['target', 'domain', 'subdomain']);
const isHostNode = n => !!n && HOST_TYPES.has(n.type);
const isIpNode = n => !!n && (n.type === 'ip' || n.type === 'ip6');

/* ── source / provider catalogue ───────────────────────────────────────── */
const SOURCES = [
  { id: 'dns',           name: 'DNS records',           desc: 'A, AAAA, CNAME, MX, NS, TXT, SOA, CAA over DoH', default: true  },
  { id: 'rdap',          name: 'RDAP registry',         desc: 'Registrar, dates, status, nameservers, contacts', default: true  },
  { id: 'whois',         name: 'Whois',                 desc: 'Raw whois record and contacts (HackerTarget)', default: true, key: 'hackertarget', optionalKey: true },
  { id: 'ct',            name: 'CertSpotter CT',        desc: 'Subdomains and certificate issuers from CT logs', default: true, key: 'certspotter', optionalKey: true },
  { id: 'crtsh',         name: 'crt.sh CT',             desc: 'Second certificate-log view (often slow; needs proxy)', default: false, proxy: true },
  { id: 'hostsearch',    name: 'HackerTarget hosts',    desc: 'Host / IP pairs for the domain', default: true, key: 'hackertarget', optionalKey: true },
  { id: 'mail',          name: 'Mail & service DNS',    desc: 'DMARC, DKIM, MTA-STS, BIMI, TLS-RPT, SRV', default: true },
  { id: 'hibp',          name: 'Breach exposure',       desc: 'Known breaches naming the domain (HIBP)', default: true },
  { id: 'brute',         name: 'Name guessing',         desc: 'Common hostnames checked against DoH', default: true },
  { id: 'wayback',       name: 'Wayback URLs',          desc: 'Archived hostnames and URLs', default: true, proxy: true },
  { id: 'urlscan',       name: 'urlscan.io',            desc: 'Observed hosts, IPs, ASNs, servers and URLs', default: true, proxy: true, key: 'urlscan', optionalKey: true },
  { id: 'virustotal',    name: 'VirusTotal',            desc: 'Subdomains and historical DNS resolutions', default: true, key: 'virustotal', proxy: true },
  { id: 'securitytrails',name: 'SecurityTrails',        desc: 'Subdomain list', default: true, key: 'securitytrails', proxy: true },
  { id: 'headers',       name: 'HTTP headers',          desc: 'Server, framework, CDN and WAF tells (HackerTarget)', default: true, key: 'hackertarget', optionalKey: true },
  { id: 'reverseip',     name: 'Reverse IP',            desc: 'Other domains sharing each address', default: true, key: 'hackertarget', optionalKey: true },
  { id: 'ptr',           name: 'Reverse DNS',           desc: 'PTR names for discovered addresses', default: true },
  { id: 'shodan',        name: 'Shodan',                desc: 'Subdomains, ports, services, org, ASN, CVEs', default: true, key: 'shodan' },
  { id: 'hostprofile',   name: 'Host profile',          desc: 'Ports, services, CVEs, ASN, netblock and geo', default: true },
  { id: 'otx',           name: 'AlienVault OTX',        desc: 'Passive DNS history', default: true },
  { id: 'commoncrawl',   name: 'Common Crawl',          desc: 'Hostnames and URLs from the public web crawl', default: true },
  { id: 'subdomaincenter', name: 'subdomain.center',    desc: 'Open subdomain dataset', default: true, proxy: true },
  { id: 'rapiddns',      name: 'RapidDNS',              desc: 'Passive DNS table', default: true, proxy: true },
  { id: 'hudsonrock',    name: 'Hudson Rock',           desc: 'Logins seen in infostealer malware logs', default: true, proxy: true },
  { id: 'xon',           name: 'XposedOrNot',           desc: 'Second breach dataset', default: true },
  { id: 'github',        name: 'GitHub',                desc: 'Org, repositories and code mentions', default: true, key: 'github', optionalKey: true },
  { id: 'peeringdb',     name: 'PeeringDB',             desc: 'The company behind each ASN', default: true },
  { id: 'asn-prefixes',  name: 'ASN prefixes',          desc: 'Every netblock the owning ASN announces', default: true },
  { id: 'neighbours',    name: 'Address neighbours',    desc: 'Reverse DNS either side of each address', default: true },
  { id: 'lookalike',     name: 'Lookalike domains',     desc: 'Typo and homoglyph variants that are registered', default: true },
  { id: 'chaos',         name: 'ProjectDiscovery Chaos', desc: 'Bug-bounty & internet-wide DNS dataset', default: true, key: 'chaos', proxy: true },
  { id: 'fullhunt',      name: 'FullHunt',              desc: 'Attack-surface subdomain list', default: true, key: 'fullhunt', proxy: true },
  { id: 'censys-host',   name: 'Censys hosts',          desc: 'Ports, software, ASN and PTR per address', default: true, key: 'censys', proxy: true },
  { id: 'censys-web',    name: 'Censys web properties', desc: 'TLS names, cert expiry and weak-config labels', default: true, key: 'censys', proxy: true },
  { id: 'abuseipdb',     name: 'AbuseIPDB',             desc: 'Abuse reports and reputation per address', default: true, key: 'abuseipdb', proxy: true },
  { id: 'st-dns',        name: 'SecurityTrails DNS',    desc: 'Current DNS snapshot with owner attribution', default: true, key: 'securitytrails', proxy: true },
  { id: 'st-whois',      name: 'SecurityTrails whois',  desc: 'Whois contacts plus associated domains', default: true, key: 'securitytrails', proxy: true },
];
const SOURCE_BY_ID = Object.fromEntries(SOURCES.map(s => [s.id, s]));
const SOURCE_GROUPS = [
  { id: 'keyless', label: 'Keyless', hint: 'No API key or proxy required' },
  { id: 'proxy',   label: 'Proxy-backed', hint: 'Needs the local CORS proxy' },
  { id: 'keyed',   label: 'API-key providers', hint: 'Needs a provider API key' },
];
function sourceGroupOf(src){
  if (!src) return 'keyless';
  if (src.key && !src.optionalKey) return 'keyed';
  if (src.proxy) return 'proxy';
  return 'keyless';
}

const PROVIDERS = [
  { id: 'shodan',         name: 'Shodan',         url: 'https://account.shodan.io/', note: 'ports, banners, org, CVEs' },
  { id: 'virustotal',     name: 'VirusTotal',     url: 'https://www.virustotal.com/gui/my-apikey', note: 'subdomains and resolutions (needs proxy)' },
  { id: 'securitytrails', name: 'SecurityTrails', url: 'https://securitytrails.com/app/account/credentials', note: 'subdomains (needs proxy)' },
  { id: 'certspotter',    name: 'CertSpotter',    url: 'https://sslmate.com/account/api_credentials', note: 'optional — lifts CT rate limits' },
  { id: 'hackertarget',   name: 'HackerTarget',   url: 'https://hackertarget.com/ip-tools/', note: 'optional — lifts the free daily quota' },
  { id: 'urlscan',        name: 'urlscan.io',     url: 'https://urlscan.io/user/profile/', note: 'optional — raises search limits' },
  { id: 'github',         name: 'GitHub token',   url: 'https://github.com/settings/tokens', note: 'optional — enables code search' },
  { id: 'chaos',          name: 'ProjectDiscovery Chaos', url: 'https://cloud.projectdiscovery.io/', note: 'free API key — subdomain dataset' },
  { id: 'fullhunt',       name: 'FullHunt',       url: 'https://fullhunt.io/user/settings/', note: 'subdomain list — free tier available, paid plans for higher limits' },
  { id: 'censys',         name: 'Censys',         url: 'https://platform.censys.io/settings/api', note: 'free token reads host/web-property assets — needs proxy' },
  { id: 'abuseipdb',      name: 'AbuseIPDB',      url: 'https://www.abuseipdb.com/account/api', note: 'free 1,000 IP checks/day — needs proxy' },
];
const PROVIDER_BY_ID = Object.fromEntries(PROVIDERS.map(p => [p.id, p]));

/* ── option keys we care about for readiness ────────────────────────────── */
const SETUP_SOURCES = ['rdap', 'whois', 'ct', 'crtsh', 'hostsearch', 'mail', 'hibp', 'brute', 'wayback', 'urlscan', 'virustotal', 'securitytrails', 'headers', 'reverseip', 'ptr', 'shodan'];

/* ── runtime state ─────────────────────────────────────────────────────── */
const STORE_KEY = 'scoperecon:v1';
const DEFAULT_OPTIONS = { proxy: '', inScopeOnly: false, autoFit: true, uiTab: 'scan', accent: 'vermilion' };

const state = {
  /* graph */
  nodes: new Map(), edges: [], edgeKeys: new Set(),
  alpha: 0.35,
  /* findings / records */
  records: new Map(), findings: [], findingKeys: new Set(),
  /* scope */
  targets: [], scopeRoots: new Set(), apexSet: new Set(), inScopeIps: new Set(),
  /* UI */
  selected: null, hover: null, hiddenTypes: new Set(), simPaused: false,
  /* run */
  running: false, runSeq: 0, run: null, startedAt: 0, srcState: {}, srcStats: {},
  cache: new Map(), statusText: 'Idle — waiting for a target.', statusKind: '',
  /* persistence */
  keys: {}, enabled: {}, options: { ...DEFAULT_OPTIONS },
  /* logs */
  logs: [],
  /* assets modal */
  modalOpen: false,
  assetUI: { tab: 'subdomains', q: '', target: 'all', dnsType: 'all', scopeOnly: false, resolvedOnly: false, ovSev: 'all', sort: null },
  /* a snapshot of whatever was last copied / exported */
  lastFocus: null,
};

/* ── persistence ───────────────────────────────────────────────────────── */
function defaultEnabled(){
  const o = {};
  for (const s of SOURCES) o[s.id] = s.default !== false;
  return o;
}
function loadStore(){
  state.enabled = defaultEnabled();
  try {
    const raw = JSON.parse(localStorage.getItem(STORE_KEY) || '{}');
    if (raw.keys && typeof raw.keys === 'object') state.keys = { ...raw.keys };
    if (raw.enabled && typeof raw.enabled === 'object') state.enabled = { ...state.enabled, ...raw.enabled };
    if (raw.options && typeof raw.options === 'object') state.options = { ...DEFAULT_OPTIONS, ...raw.options };
  } catch (e) {}
  state.options.proxy = String(state.options.proxy || '').trim();
  state.options.inScopeOnly = !!state.options.inScopeOnly;
  state.options.autoFit = state.options.autoFit !== false;
}
function saveStore(){
  try {
    localStorage.setItem(STORE_KEY, JSON.stringify({ keys: state.keys, enabled: state.enabled, options: state.options }));
  } catch (e) {}
}
function providerKey(id){ return String(state.keys[id] || '').trim(); }
function proxyConfigured(){ return !!String(state.options.proxy || '').trim(); }
function baseSourceStatus(src){
  if (src.key && !src.optionalKey && !providerKey(src.key)) return 'needs-key';
  if (src.proxy && !proxyConfigured()) return 'needs-proxy';
  return 'ready';
}
function sourceStatus(src){
  return state.srcState[src.id] || baseSourceStatus(src);
}
function isRunnableSource(src){
  return state.enabled[src.id] !== false && baseSourceStatus(src) === 'ready';
}
function sourceChipText(status, src){
  switch (status){
    case 'run': return 'running…';
    case 'done': return 'done';
    case 'partial': return 'partial';
    case 'err': return 'failed';
    case 'needs-proxy': return 'needs proxy';
    case 'needs-key': return 'needs ' + ((PROVIDER_BY_ID[src.key] && PROVIDER_BY_ID[src.key].name) || src.key) + ' key';
    default: return 'ready';
  }
}
function sourceChipClass(status){
  return status === 'needs-key' ? 'chip key' : status === 'needs-proxy' ? 'chip proxy'
    : status === 'run' ? 'chip run' : status === 'done' ? 'chip done' : status === 'partial' ? 'chip partial'
    : status === 'err' ? 'chip err' : 'chip';
}

/* ── logs ──────────────────────────────────────────────────────────────── */
function log(level, src, msg){
  const entry = { t: Date.now(), level: level || 'info', src: src || 'app', msg: String(msg ?? '') };
  state.logs.push(entry);
  if (state.logs.length > 600) state.logs.splice(0, state.logs.length - 600);
  const wrap = $('#loglines');
  if (wrap){
    const empty = wrap.querySelector('.log-empty'); if (empty) empty.remove();
    const okLevel = (typeof logLevelVisible === 'function') ? logLevelVisible(entry.level) : true;
    const filterEmpty = wrap.querySelector('.log-filter-empty'); if (okLevel && filterEmpty) filterEmpty.remove();
    const line = document.createElement('div');
    line.className = 'log-line ' + entry.level;
    line.dataset.level = entry.level;
    line.dataset.src = entry.src;
    if (!okLevel) line.hidden = true;
    line.innerHTML = `<span class="lt">${fmtTime(entry.t)}</span><span class="ls">[${esc(entry.src)}]</span><span class="lm">${esc(entry.msg)}</span>`;
    wrap.appendChild(line);
    while (wrap.children.length > 450) wrap.removeChild(wrap.firstChild);
    const nearBottom = wrap.scrollHeight - wrap.scrollTop - wrap.clientHeight < 90;
    if (nearBottom) wrap.scrollTop = wrap.scrollHeight;
  }
  if (typeof applyLogFilter === 'function'){ applyLogFilter(); }
  else {
    const count = $('#logcount');
    if (count) count.textContent = `${state.logs.length} event${state.logs.length === 1 ? '' : 's'}`;
  }
}
function resetLogDom(){
  const wrap = $('#loglines');
  if (wrap) wrap.innerHTML = '<div class="log-empty">Nothing yet — enter a target and press “Run recon”.</div>';
  const count = $('#logcount'); if (count) count.textContent = '0 events';
}

/* ── target parsing / host helpers ─────────────────────────────────────── */
const MULTI_SUFFIXES = new Set([
  'co.uk','org.uk','me.uk','ac.uk','gov.uk','net.uk','ltd.uk','plc.uk','sch.uk',
  'com.au','net.au','org.au','edu.au','gov.au','asn.au','id.au',
  'co.nz','net.nz','org.nz','govt.nz','ac.nz','school.nz',
  'co.jp','ne.jp','or.jp','ac.jp','go.jp','ed.jp','gr.jp','lg.jp',
  'com.br','net.br','org.br','gov.br','edu.br','art.br','blog.br',
  'co.in','net.in','org.in','gen.in','firm.in','ind.in','ac.in','edu.in','gov.in','res.in',
  'com.cn','net.cn','org.cn','gov.cn','edu.cn','ac.cn',
  'com.mx','org.mx','gob.mx','edu.mx','net.mx',
  'co.za','org.za','net.za','gov.za','ac.za','web.za',
  'co.kr','or.kr','ne.kr','go.kr','re.kr','ac.kr',
  'com.sg','net.sg','org.sg','gov.sg','edu.sg','per.sg',
  'com.hk','net.hk','org.hk','gov.hk','edu.hk','idv.hk',
  'com.tw','net.tw','org.tw','gov.tw','edu.tw','idv.tw',
  'co.id','or.id','ac.id','go.id','web.id','my.id','biz.id',
  'com.tr','net.tr','org.tr','gov.tr','edu.tr','gen.tr',
  'com.ar','net.ar','org.ar','gov.ar','edu.ar','gob.ar',
  'com.pl','net.pl','org.pl','info.pl','biz.pl','edu.pl','gov.pl',
  'co.il','org.il','net.il','ac.il','gov.il','muni.il',
  'com.ua','net.ua','org.ua','gov.ua','edu.ua','in.ua','kiev.ua',
  'com.vn','net.vn','org.vn','gov.vn','edu.vn','info.vn',
  'co.th','or.th','ac.th','go.th','in.th','mi.th',
  'com.my','net.my','org.my','gov.my','edu.my',
  'com.ph','net.ph','org.ph','gov.ph','edu.ph',
  'com.pk','net.pk','org.pk','gov.pk','edu.pk',
  'co.ke','or.ke','ne.ke','go.ke','ac.ke','sc.ke',
  'com.ng','net.ng','org.ng','gov.ng','edu.ng',
  'com.co','net.co','org.co','gov.co','edu.co','nom.co',
  'com.pe','net.pe','org.pe','gob.pe','edu.pe','nom.pe',
  'com.ve','net.ve','org.ve','gob.ve','edu.ve',
  'com.eg','net.eg','org.eg','gov.eg','edu.eg','sci.eg',
  'com.sa','net.sa','org.sa','gov.sa','edu.sa','sch.sa',
  'co.ae','net.ae','org.ae','gov.ae','ac.ae','sch.ae',
  'com.qa','net.qa','org.qa','gov.qa','edu.qa',
  'com.kw','net.kw','org.kw','gov.kw','edu.kw',
  'co.om','com.om','net.om','org.om','gov.om','edu.om',
  'com.bd','net.bd','org.bd','gov.bd','edu.bd','ac.bd',
  'com.np','net.np','org.np','gov.np','edu.np',
  'com.lk','net.lk','org.lk','gov.lk','edu.lk','ac.lk',
  'com.fj','net.fj','org.fj','gov.fj','edu.fj','ac.fj',
  'com.pg','net.pg','org.pg','gov.pg','edu.pg',
  'com.sv','com.gt','com.hn','com.ni','com.pa','com.py','com.uy','com.ec','com.bo','com.do',
  'com.cu','com.jm','com.pr','com.tt','com.bz',
  'com.af','com.ag','com.ai','com.bh','com.bn','com.cy','com.dm','com.et','com.gh','com.gi',
  'com.gn','com.gr','com.gy','com.im','com.iq','com.jo','com.kh','com.lb','com.ly','com.mt',
  'com.mu','com.na','com.om','com.sb','com.sl','com.tj','com.tn','com.ug','com.vc','com.zm','com.zw',
]);
const IPV4_RE = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
function isIPv4(s){ return IPV4_RE.test(String(s || '')); }
function isIPv6(s){
  s = String(s || '');
  if (!s.includes(':') || !/^[0-9a-f:.]+$/i.test(s)) return false;
  try { return new URL('http://[' + s + ']/').hostname.startsWith('['); } catch (e){ return false; }
}
function isIp(s){ return isIPv4(s) || isIPv6(s); }
function normalizeHost(h){
  h = String(h || '').trim().toLowerCase().replace(/\.$/, '');
  if (!h || h.length > 253 || !h.includes('.')) return '';
  return isValidHost(h) ? h : '';
}
function isValidHost(h){
  h = String(h || '').toLowerCase().replace(/\.$/, '');
  if (!h || h.length > 253) return false;
  const labels = h.split('.');
  if (labels.length < 2) return false;
  const tld = labels[labels.length - 1];
  if (!/^[a-z]{2,63}$/.test(tld) && !/^xn--[a-z0-9-]{2,59}$/.test(tld)) return false;
  return labels.every(l => l.length >= 1 && l.length <= 63 && /^[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?$/.test(l));
}
function apexOf(host){
  host = String(host || '').toLowerCase().replace(/\.$/, '');
  const parts = host.split('.');
  if (parts.length <= 2) return host;
  const lastTwo = parts.slice(-2).join('.');
  if (MULTI_SUFFIXES.has(lastTwo)) return parts.slice(-3).join('.');
  return lastTwo;
}
function parseTarget(raw){
  if (!raw) return null;
  let s = String(raw).trim();
  if (!s) return null;
  // URLs -> hostname
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)){
    try { s = new URL(s).hostname; } catch (e) { return null; }
  }
  s = s.replace(/^\[|\]$/g, '').trim();
  // CIDR -> take the network address as an IP target
  if (s.includes('/')) s = s.split('/')[0];
  s = s.replace(/:\d+$/, ''); // strip a port from host:port
  s = s.replace(/\.$/, '').toLowerCase();
  if (!s) return null;
  if (isIp(s)) return { input: String(raw).trim(), kind: 'ip', ip: s, host: null, apex: null };
  if (!isValidHost(s)) return null;
  const apex = apexOf(s);
  return { input: String(raw).trim(), kind: 'host', host: s, apex, ip: null };
}
function parseTargets(text){
  const parts = String(text || '').split(/[\s,;]+/).map(x => x.trim()).filter(Boolean);
  const out = []; const seen = new Set(); const ignored = [];
  for (const raw of parts){
    const t = parseTarget(raw);
    if (!t){ ignored.push(raw); continue; }
    const k = t.kind === 'ip' ? 'ip:' + t.ip : 'host:' + t.host;
    if (seen.has(k)) continue;
    seen.add(k); out.push(t);
  }
  return { targets: out, ignored };
}

/* scope is always “host or anything beneath it” for every host root */
function inScopeHost(host){
  if (!host) return false;
  host = String(host).toLowerCase();
  for (const r of state.scopeRoots){
    if (host === r || host.endsWith('.' + r)) return true;
  }
  return false;
}
function isRootHost(host){ return state.scopeRoots.has(host); }
function ipInScope(ip){
  return state.inScopeIps.has(ip) || state.nodes.get('ip:' + ip)?.data?.scopeIp === true;
}

/* ── graph model helpers ───────────────────────────────────────────────── */
function bumpGraph(){
  state.alpha = Math.max(state.alpha, 0.6);
  if (typeof queueUi === 'function') queueUi();
}
function addEdge(a, b, rel, source){
  if (!a || !b || a === b) return null;
  const [x, y] = a < b ? [a, b] : [b, a];
  const key = x + '|' + y + '|' + (rel || '');
  if (state.edgeKeys.has(key)) return null;
  const e = { a, b, rel: rel || '', source: source || '' };
  state.edgeKeys.add(key); state.edges.push(e);
  state.alpha = Math.max(state.alpha, 0.4);
  return e;
}
function getOrCreateNode(spec){
  let n = state.nodes.get(spec.id);
  const isNew = !n;
  if (isNew){
    const meta = TYPES[spec.type] || TYPES.record;
    const parent = spec.parent && !spec.parent._gone ? spec.parent : null;
    let ax = spec.anchor ? spec.anchor.x : 0;
    let ay = spec.anchor ? spec.anchor.y : 0;
    if (parent){ ax = parent.ax || 0; ay = parent.ay || 0; }
    let x, y;
    if (spec.x !== undefined && spec.y !== undefined){ x = spec.x; y = spec.y; }
    else if (parent){ x = parent.x + (Math.random() * 2 - 1) * 46; y = parent.y + (Math.random() * 2 - 1) * 46; }
    else { x = ax + (Math.random() * 2 - 1) * 110; y = ay + (Math.random() * 2 - 1) * 110; }
    n = {
      id: spec.id, type: spec.type, label: spec.label || spec.id, host: spec.host || null,
      scope: spec.scope !== false, data: spec.data ? { ...spec.data } : {},
      sources: spec.source ? [spec.source] : [],
      x, y, vx: 0, vy: 0, r: meta.r, ax, ay, created: Date.now(),
    };
    if (Array.isArray(n.data.hosts)) n.data.hosts = [...n.data.hosts];
    if (HOST_TYPES.has(n.type)){ if (!Array.isArray(n.ips)) n.ips = []; if (!Array.isArray(n.cnames)) n.cnames = []; }
    state.nodes.set(n.id, n);
    bumpGraph();
  } else {
    if (HOST_TYPES.has(n.type)){ if (!Array.isArray(n.ips)) n.ips = []; if (!Array.isArray(n.cnames)) n.cnames = []; }
    if (spec.source) addUnique(n.sources, spec.source);
    if (spec.scope === true) n.scope = true;
    if (spec.data) Object.assign(n.data, spec.data);
    if (spec.label && spec.label !== spec.id && (n.label === n.id || !n.label)) n.label = spec.label;
  }
  if (spec.parent && spec.parent.id !== n.id && spec.rel) addEdge(spec.parent.id, n.id, spec.rel, spec.source || '');
  return n;
}
function ensureHost(rawHost, opts = {}){
  const host = normalizeHost(rawHost);
  if (!host) return null;
  const id = 'host:' + host;
  const existing = state.nodes.get(id);
  const sc = opts.scope !== undefined ? opts.scope : (existing ? existing.scope : inScopeHost(host));
  let type = opts.type;
  if (!type){
    if (existing) type = existing.type;
    else if (sc && state.apexSet.has(host)) type = 'domain';
    else type = 'subdomain';
  }
  const n = getOrCreateNode({
    id, type, label: host, host, scope: sc,
    parent: opts.parent || null, rel: opts.rel || null, source: opts.source || null, data: opts.data || null,
  });
  if (opts.scope === true) n.scope = true;
  return n;
}
function ensureIp(rawIp, opts = {}){
  const ip = String(rawIp || '').trim().toLowerCase();
  if (!isIp(ip)) return null;
  const sc = opts.scope !== undefined ? opts.scope : (opts.parent ? opts.parent.scope : true);
  const n = getOrCreateNode({
    id: 'ip:' + ip, type: ip.includes(':') ? 'ip6' : 'ip', label: ip, scope: sc,
    parent: opts.parent || null, rel: opts.rel || null, source: opts.source || null, data: { ip },
  });
  if (sc) n.scope = true;
  return n;
}
function addRecord(host, type, value, opts = {}){
  host = String(host || '').toLowerCase(); type = String(type || '').toUpperCase();
  let val = String(value ?? '').trim();
  if (!host || !type || !val) return null;
  if (val.length > 700) val = val.slice(0, 699) + '…';
  const key = host + '|' + type + '|' + val;
  if (state.records.has(key)) return state.records.get(key);
  if (state.records.size > 6000) return null;
  const rec = { host, type, value: val, source: opts.source || '', ttl: opts.ttl || null };
  state.records.set(key, rec);
  return rec;
}
function addFinding(opts){
  const severity = ['high', 'medium', 'low', 'info'].includes(opts.severity) ? opts.severity : 'info';
  const title = String(opts.title || 'Finding');
  const asset = String(opts.asset || '');
  const key = opts.key || (title + '|' + asset);
  if (state.findingKeys.has(key)) return null;
  state.findingKeys.add(key);
  const f = {
    id: 'f:' + hashStr(key), severity, title, detail: String(opts.detail || ''),
    asset, source: opts.source || 'analysis', time: Date.now(),
  };
  state.findings.push(f);
  state.findings.sort((a, b) => ({ high: 0, medium: 1, low: 2, info: 3 }[a.severity] - { high: 0, medium: 1, low: 2, info: 3 }[b.severity]));
  let parent = opts.parentNode || null;
  if (!parent && asset) parent = state.nodes.get('host:' + asset) || state.nodes.get('ip:' + asset) || null;
  getOrCreateNode({
    id: 'finding:' + hashStr(key), type: 'finding', label: title,
    scope: parent ? parent.scope : true, parent, rel: 'finding', source: opts.source || 'analysis',
    data: { severity, title, detail: f.detail, asset, source: f.source },
  });
  return f;
}
function addTech(name, parent, opts = {}){
  name = String(name || '').trim();
  if (!name || !parent) return null;
  const safe = name.toLowerCase().replace(/[^a-z0-9.+#_-]+/g, '-').replace(/^-+|-+$/g, '');
  if (!safe) return null;
  const id = 'tech:' + safe;
  const existing = state.nodes.get(id);
  const label = existing ? existing.label : name;
  const n = getOrCreateNode({
    id, type: 'tech', label, scope: true, parent, rel: opts.rel || 'tech', source: opts.source || null,
    data: { name: label, category: opts.cat || (existing && existing.data.category) || 'tech', hosts: existing ? existing.data.hosts || [] : [] },
  });
  if (opts.cat && n.data.category === 'tech') n.data.category = opts.cat;
  const tag = opts.host || (parent.host || parent.label || '');
  if (tag) addUnique(n.data.hosts, tag);
  return n;
}
function ensureNs(hostNode, nsHost, source){
  nsHost = normalizeHost(nsHost); if (!hostNode || !nsHost) return null;
  return getOrCreateNode({
    id: 'ns:' + nsHost, type: 'ns', label: nsHost, scope: hostNode.scope,
    parent: hostNode, rel: 'NS', source, data: { nameserver: nsHost },
  });
}
function ensureMx(hostNode, mxHost, pref, source){
  mxHost = normalizeHost(mxHost); if (!hostNode || !mxHost) return null;
  return getOrCreateNode({
    id: 'mx:' + mxHost, type: 'mx', label: mxHost + (pref != null ? ` (${pref})` : ''), scope: hostNode.scope,
    parent: hostNode, rel: 'MX', source, data: { exchange: mxHost, preference: pref != null ? Number(pref) : null },
  });
}
function ensureOrg(hostNode, name, role, source){
  name = String(name || '').trim(); if (!hostNode || !name) return null;
  const existing = state.nodes.get('org:' + hashStr(name.toLowerCase()));
  return getOrCreateNode({
    id: 'org:' + hashStr(name.toLowerCase()), type: 'org', label: name, scope: hostNode.scope,
    parent: hostNode, rel: role || 'org', source,
    data: { name, roles: existing ? existing.data.roles || [] : [] },
    // roles are appended below
  }) && (() => { const n = state.nodes.get('org:' + hashStr(name.toLowerCase())); if (role) addUnique(n.data.roles, role); return n; })();
}
function ensureEmail(hostNode, addr, role, source){
  addr = String(addr || '').trim(); if (!hostNode || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(addr)) return null;
  return getOrCreateNode({
    id: 'email:' + addr.toLowerCase(), type: 'email', label: addr, scope: hostNode.scope,
    parent: hostNode, rel: 'email', source, data: { email: addr, role: role || '' },
  });
}
function ensureRr(parent, owner, type, value, source, rel = 'record', labelOverride){
  if (!parent) return null;
  type = String(type || 'TXT').toUpperCase();
  value = String(value ?? '');
  const id = 'rr:' + type + ':' + String(owner || '').toLowerCase() + ':' + hashStr(value);
  const label = labelOverride || `${type} ${trunc(value, 34)}`;
  return getOrCreateNode({
    id, type: 'record', label, scope: parent.scope, parent, rel: rel || 'record', source,
    data: { name: String(owner || '').toLowerCase(), recordType: type, value },
  });
}
function urlLabel(url){
  try {
    const u = new URL(url);
    const p = u.pathname === '/' ? '' : u.pathname + u.search;
    return trunc(u.hostname + p, 54);
  } catch (e){ return trunc(url, 54); }
}
function ensureUrl(parent, rawUrl, opts = {}){
  if (!parent) return null;
  let u; try { u = new URL(rawUrl); } catch (e){ return null; }
  if (!/^https?:$/.test(u.protocol)) return null;
  const url = u.href;
  const id = 'url:' + url;
  const host = u.hostname.toLowerCase();
  return getOrCreateNode({
    id, type: 'url', label: urlLabel(url), scope: parent.scope, parent, rel: 'URL', source: opts.source || null,
    data: {
      url, host, status: opts.status != null ? String(opts.status) : '', timestamp: opts.timestamp || '',
      mime: opts.mime || '', title: opts.title || '', source: opts.source || '',
    },
  });
}
function ensureCertIssuer(parent, issuerLabel, issuerFull, source, stats = {}){
  if (!parent) return null;
  issuerLabel = String(issuerLabel || 'Unknown issuer').trim() || 'Unknown issuer';
  const id = 'cert:' + issuerLabel.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
  let n = state.nodes.get(id);
  if (!n){
    n = getOrCreateNode({
      id, type: 'cert', label: issuerLabel, scope: parent.scope, parent, rel: 'CT', source,
      data: { issuer: issuerLabel, issuerFull: issuerFull || issuerLabel, counts: {}, latest: {}, samples: [] },
    });
  } else if (source && !n.sources.includes(source)) addUnique(n.sources, source);
  addEdge(parent.id, n.id, 'CT', source);
  n.data.counts = n.data.counts || {};
  n.data.latest = n.data.latest || {};
  n.data.samples = n.data.samples || [];
  const count = Number(stats.count || 0);
  if (count) n.data.counts[source] = Math.max(n.data.counts[source] || 0, count);
  if (stats.latest && (!n.data.latest[source] || stats.latest > n.data.latest[source])) n.data.latest[source] = stats.latest;
  for (const s of stats.samples || []) addUnique(n.data.samples, s);
  if (n.data.samples.length > 8) n.data.samples.length = 8;
  if (stats.issuerFull && (!n.data.issuerFull || n.data.issuerFull === n.data.issuer)) n.data.issuerFull = stats.issuerFull;
  const total = Object.values(n.data.counts).reduce((a, b) => a + b, 0);
  n.label = issuerLabel + (total ? ` ×${total}` : '');
  return n;
}
function certTotal(n){
  const c = n && n.data && n.data.counts ? n.data.counts : {};
  return Object.values(c).reduce((a, b) => a + (Number(b) || 0), 0);
}
function certLatest(n){
  const c = n && n.data && n.data.latest ? Object.values(n.data.latest).filter(Boolean).sort() : [];
  return c.length ? c[c.length - 1] : '';
}
function isHostResolved(n){ return !!n && (n.resolved === true || (Array.isArray(n.ips) && n.ips.length > 0)); }

/* ownership snapshots for hosts — quick aggregate used by HUD / inspector */
function hostIps(n){ return n && Array.isArray(n.ips) ? n.ips : []; }
function hostSources(n){ return n && Array.isArray(n.sources) ? n.sources : []; }
