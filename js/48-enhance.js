'use strict';
/* ============================================================================
   ScopeRecon — 48 · enhance
   Tabbed rail, target preview chips, explained findings + overview tab,
   sortable tables, quick-find palette, help sheet, log filter and accents.
   ============================================================================ */

const ACCENT_CHOICES = [
  { id: 'vermilion', label: 'Vermilion', color: '#c9481f' },
  { id: 'blue',      label: 'Cobalt',    color: '#2f5fb3' },
  { id: 'emerald',   label: 'Emerald',   color: '#1f7a5a' },
  { id: 'violet',    label: 'Violet',    color: '#5a48a8' },
  { id: 'amber',     label: 'Ochre',     color: '#a8640c' },
  { id: 'rose',      label: 'Rose',      color: '#b23566' },
];
const RAIL_TAB_IDS = ['scan', 'sources', 'keys', 'setup'];

/* ── accent + drawer tabs ────────────────────────────────────────────── */
function applyAccent(){
  const id = String(state.options.accent || 'vermilion');
  if (id === 'vermilion') document.documentElement.removeAttribute('data-accent');
  else document.documentElement.setAttribute('data-accent', id);
}
function renderAccentPicker(){
  const row = $('#accent-row'); if (!row) return;
  const cur = state.options.accent || 'vermilion';
  row.innerHTML = ACCENT_CHOICES.map(a =>
    `<button type="button" class="accent-dot${a.id === cur ? ' active' : ''}" style="--sw:${a.color}" data-accent-pick="${a.id}" title="${esc(a.label)}" aria-label="${esc(a.label)} accent" aria-pressed="${a.id === cur ? 'true' : 'false'}"></button>`
  ).join('');
}
function switchRailTab(tab){
  if (!RAIL_TAB_IDS.includes(tab)) tab = 'scan';
  state.options.uiTab = tab;
  const open = tab !== 'scan';
  const drawer = $('#setup-drawer'), scrim = $('#drawer-scrim');
  if (drawer) drawer.hidden = !open;
  if (scrim) scrim.hidden = !open;
  const title = $('#drawer-title');
  if (title) title.textContent = tab === 'sources' ? 'Sources' : tab === 'keys' ? 'API keys' : tab === 'setup' ? 'Setup & options' : 'Configuration';
  for (const b of $$('#railtabs .rtab')){
    const on = b.dataset.railtab === tab;
    b.classList.toggle('active', on);
    b.setAttribute('aria-selected', on ? 'true' : 'false');
  }
  for (const pane of $$('.rail-pane')) pane.hidden = pane.dataset.railpane !== tab;
  for (const b of $$('#topbar [data-goto-rail]')){
    const on = b.dataset.gotoRail === tab;
    b.classList.toggle('active', on);
    if (on) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
  }
  saveStore();
}
function updateRailTabs(){
  const badge = $('#rt-src-badge');
  if (badge){
    let enabled = 0, ready = 0;
    for (const s of SOURCES){
      if (state.enabled[s.id] === false) continue;
      enabled++;
      if (baseSourceStatus(s) === 'ready') ready++;
    }
    badge.textContent = `${ready}/${enabled}`;
    badge.classList.toggle('warn', ready < enabled);
    badge.title = `${ready} of ${enabled} enabled sources are ready to run`;
  }
  const kb = $('#rt-key-badge');
  if (kb){
    const stored = PROVIDERS.filter(p => providerKey(p.id)).length;
    kb.textContent = String(stored);
    kb.classList.toggle('warn', stored === 0 && SOURCES.some(s => sourceGroupOf(s) === 'keyed' && state.enabled[s.id] !== false));
    kb.title = `${stored} API key${stored === 1 ? '' : 's'} stored in this browser`;
  }
  const cur = state.options.uiTab || 'scan';
  for (const p of $$('#railtabs .rtab')) p.classList.toggle('active', p.dataset.railtab === cur);
  for (const b of $$('#topbar [data-goto-rail]')) b.classList.toggle('active', b.dataset.gotoRail === cur);
}

/* ── target chips + presets ────────────────────────────────────────────── */
function renderTargetChips(){
  const wrap = $('#target-chips'); if (!wrap) return;
  const ta = $('#targets'); if (!ta) return;
  const parsed = parseTargets(ta.value);
  const parts = [];
  for (const t of parsed.targets){
    const label = t.kind === 'ip' ? t.ip : t.host;
    parts.push(`<span class="tchip ${t.kind === 'ip' ? 'ip' : ''}" title="${esc(t.kind === 'ip' ? 'IP address' : 'Hostname / domain')}"><span class="tkind">${t.kind === 'ip' ? 'IP' : 'host'}</span>${esc(label)}<button type="button" data-remove-token="${esc(t.input)}" title="Remove" aria-label="Remove ${esc(label)}">×</button></span>`);
  }
  for (const bad of parsed.ignored){
    parts.push(`<span class="tchip bad" title="Not recognised as a domain, hostname or IP"><span class="tkind">skip</span>${esc(trunc(bad, 28))}<button type="button" data-remove-token="${esc(bad)}" title="Remove" aria-label="Remove ${esc(bad)}">×</button></span>`);
  }
  wrap.innerHTML = parts.join('');
}
function removeTargetToken(token){
  const ta = $('#targets'); if (!ta) return;
  const keep = ta.value.split(/[\s,;]+/).map(x => x.trim()).filter(Boolean).filter(x => x !== token);
  ta.value = keep.join('\n');
  ta.dispatchEvent(new Event('input', { bubbles: true }));
  ta.focus();
}
function applyPreset(kind){
  for (const s of SOURCES){
    const needsKey = !!(s.key && !s.optionalKey);
    const needsProxy = !!s.proxy;
    let on;
    if (kind === 'keyless') on = !needsKey && !needsProxy;
    else if (kind === 'proxy') on = !needsKey;
    else on = true;
    state.enabled[s.id] = on;
  }
  saveStore();
  updateSourceChips();
  const ready = SOURCES.filter(s => state.enabled[s.id] !== false && baseSourceStatus(s) === 'ready').length;
  const labels = { keyless: 'Keyless only', proxy: 'Keyless + proxy', all: 'Everything enabled' };
  toast(`${labels[kind] || 'Preset'} — ${ready} source${ready === 1 ? '' : 's'} ready`);
}

/* ── log level filter ──────────────────────────────────────────────────── */
let _logFilter = 'all';
function logLevelVisible(level){
  if (_logFilter === 'all') return true;
  if (_logFilter === 'hit') return level === 'hit';
  if (_logFilter === 'issues') return level === 'warn' || level === 'err';
  if (_logFilter === 'ok') return level === 'ok';
  return true;
}
function applyLogFilter(){
  const sel = $('#log-filter');
  _logFilter = sel ? sel.value : 'all';
  const wrap = $('#loglines'); if (!wrap) return;
  const old = wrap.querySelector('.log-filter-empty'); if (old) old.remove();
  let visible = 0;
  for (const line of wrap.querySelectorAll('.log-line')){
    const ok = logLevelVisible(line.dataset.level || 'info');
    line.hidden = !ok;
    if (ok) visible++;
  }
  if (_logFilter !== 'all' && wrap.querySelector('.log-line') && !visible){
    const d = document.createElement('div');
    d.className = 'log-empty log-filter-empty';
    d.textContent = 'No events at this level yet.';
    wrap.appendChild(d);
  }
  const cnt = $('#logcount');
  if (cnt){
    const total = state.logs.length;
    cnt.textContent = _logFilter === 'all' ? `${total} event${total === 1 ? '' : 's'}` : `${visible} of ${total} event${total === 1 ? '' : 's'}`;
  }
}

/* ── finding guidance: plain-language why + fix ─────────────────────────── */
const GUIDE_RULES = [
  { re: /subdomain takeover/i,
    why: 'A CNAME points at a third-party service that no longer claims the name. Anyone who registers that resource can serve content on your subdomain.',
    fix: 'Confirm with the provider that the resource is unclaimed, remove or repoint the CNAME, and add the hostname to continuous monitoring.' },
  { re: /dangling cname/i,
    why: 'The CNAME target does not resolve. If an attacker gains control of the target name, they can take over the hostname and serve content under your domain.',
    fix: 'Remove stale CNAME records or claim the target resource with the provider.' },
  { re: /employee logins/i,
    why: 'Employee credentials and session cookies from infected machines are circulating in stealer malware logs. Those accounts should be treated as compromised.',
    fix: 'Force password resets and revoke active sessions for affected users, roll out phishing-resistant MFA, and block known stealer command-and-control infrastructure.' },
  { re: /customer logins/i,
    why: 'Customer login URLs for this domain appear in infostealer logs, so credential-stuffing attempts against customer accounts are likely.',
    fix: 'Reset affected customer sessions, notify exposed users, and add credential-stuffing detection or rate limiting on login endpoints.' },
  { re: /known breach/i,
    why: 'Third-party breaches containing accounts for this domain are publicly indexed. Attackers reuse these credentials across services.',
    fix: 'Force resets for affected accounts, check for password reuse, and adopt MFA and breached-password blocking.' },
  { re: /missing security headers/i,
    why: 'The main site omits browser hardening headers, making clickjacking, MIME sniffing and some script-injection attacks easier to exploit.',
    fix: 'Add HSTS, Content-Security-Policy, X-Content-Type-Options, Referrer-Policy and frame-ancestors protections at the edge or app layer.' },
  { re: /no dmarc|dmarc policy is p=none/i,
    why: 'Without an enforcing DMARC policy, attackers can spoof email from this domain and bypass the protections DMARC would give recipients.',
    fix: 'Publish a DMARC record (start at p=none for monitoring, then move to p=quarantine or p=reject) and review reports.' },
  { re: /no spf record/i,
    why: 'SPF tells receiving servers which hosts may send mail for the domain; without it, spoofed mail is harder to reject.',
    fix: 'Publish a single v=spf1 TXT record listing authorised senders and end it with -all (or ~all while rolling out).' },
  { re: /certificate (has )?expired|tls certificate expires/i,
    why: 'An expiring or expired TLS certificate breaks encryption and trust for users, and signals a gap in certificate lifecycle management.',
    fix: 'Renew the certificate and automate renewal and expiry monitoring for all hostnames.' },
  { re: /no registrar transfer lock/i,
    why: 'The domain can be transferred away from its current registrar without an explicit lock, increasing hijacking risk if an account is compromised.',
    fix: 'Enable registrar lock (clientTransferProhibited) and confirm registrar and registry contact details are current.' },
  { re: /registry status/i,
    why: 'The registry reports a status that suggests the domain is on hold, pending deletion or in redemption — service interruption or hijack risk.',
    fix: 'Contact the registrar or registry immediately and resolve the billing, compliance or dispute issue.' },
  { re: /expires in \d+ day|expiry date has passed/i,
    why: 'The domain registration expires soon (or has lapsed). A lapsed domain can be lost or re-registered by someone else.',
    fix: 'Renew the registration, enable auto-renew, and verify the billing contact.' },
  { re: /dnssec/i,
    why: 'DNSSEC is not enabled, so DNS answers are not cryptographically protected against cache poisoning.',
    fix: 'Enable DNSSEC signing at the DNS provider and publish the DS record at the registrar when practical.' },
  { re: /wildcard dns/i,
    why: 'Every name under the domain resolves, so typo-squatting or dangling records are easier to hide and name-guessing results are unreliable.',
    fix: 'Confirm the wildcard is intentional, and monitor for unexpected hosts rather than relying on failed lookups.' },
  { re: /lookalike domain/i,
    why: 'Typosquatted or homoglyph variants of the brand resolve. Some are defensive, but others may be used for phishing or malware.',
    fix: 'Identify which variants are owned by the organisation, take down malicious ones, and monitor key variants.' },
  { re: /abuse confidence|abuseipdb/i,
    why: 'This address has a poor reputation and recent abuse reports, which is risky for outbound traffic, email deliverability and customer trust.',
    fix: 'Investigate the reports, remove malicious content or compromised accounts, and block or report abusive traffic.' },
  { re: /tor exit node/i,
    why: 'The address is a Tor exit node, so traffic from it can appear to originate from your infrastructure and some partners may block it.',
    fix: 'Confirm the node is expected on this network; if not, remove it, otherwise document and monitor it.' },
  { re: /active directory|exchange/i,
    why: 'On-premises identity or mail infrastructure is exposed through public DNS records, widening the attack surface for credential attacks.',
    fix: 'Restrict management endpoints behind VPN/zero-trust access and remove unnecessary public records.' },
  { re: /unauthenticated service/i,
    why: 'An internet-facing service appears reachable without authentication, which can expose data or control plane functionality.',
    fix: 'Restrict the service to trusted networks or enable authentication immediately and review access logs.' },
  { re: /database exposed/i,
    why: 'A database service is reachable from the internet, which is a common path to data theft or ransomware.',
    fix: 'Remove public exposure, require authentication, restrict source IP ranges and review for unauthorised access.' },
  { re: /remote access service/i,
    why: 'Remote access services (RDP, SSH, VPN portals, VNC) are exposed and are prime targets for credential stuffing and brute force.',
    fix: 'Put remote access behind MFA and a VPN or zero-trust gateway, restrict source IPs, and monitor login attempts.' },
  { re: /admin panel|network administration/i,
    why: 'An administrative interface is visible on the public internet, making it a high-value target for credential attacks or product exploits.',
    fix: 'Limit access by IP range or SSO, enforce MFA, and keep the product updated.' },
  { re: /login page/i,
    why: 'A login page is publicly reachable and can be targeted with credential stuffing or phishing clones.',
    fix: 'Enforce MFA, monitor for credential stuffing and ensure rate limiting and bot detection are in place.' },
  { re: /no hsts/i,
    why: 'Without HSTS, browsers may connect over plain HTTP first, leaving users open to downgrade and cookie-theft attacks.',
    fix: 'Add a Strict-Transport-Security header with a sensible max-age for the HTTPS site.' },
  { re: /weak tls|weak ssl|deprecated tls|self-signed/i,
    why: 'Weak, outdated or self-signed TLS configurations expose traffic to interception or browser trust warnings.',
    fix: 'Disable legacy protocols and weak ciphers, and install a certificate from a trusted CA with automated renewal.' },
  { re: /file sharing/i,
    why: 'A file-sharing or storage service is exposed to the internet and may leak documents or credentials.',
    fix: 'Require authentication, restrict access, and audit the service for open shares.' },
  { re: /iot device/i,
    why: 'An internet-facing IoT or embedded device may have weak default credentials and rarely receives security updates.',
    fix: 'Isolate the device on a separate network, change defaults, restrict access and update firmware.' },
  { re: /\bcve-\d{4}-\d+\b|shodan reports .*cve/i,
    why: 'A version-based service fingerprint matches known vulnerabilities. These are leads, not proof of exploitability.',
    fix: 'Identify the affected service and version, verify the exposure, and patch or mitigate the vulnerable software.' },
];

function findingGuidance(f){
  const text = `${f.title || ''} ${f.detail || ''}`;
  for (const r of GUIDE_RULES) if (r.re.test(text)) return { why: r.why, fix: r.fix };
  const sev = f.severity || 'info';
  if (sev === 'high' || sev === 'medium') return {
    why: 'This observation can increase the attack surface or expose sensitive information about the target.',
    fix: 'Validate the finding against the underlying asset, confirm whether the exposure is expected, and remediate or document it.',
  };
  return {
    why: 'This is contextual information that is useful for building an accurate asset inventory or planning follow-up checks.',
    fix: 'Review it alongside the related assets and decide whether any follow-up validation is needed.',
  };
}

function nextSteps(A){
  const out = [];
  const has = re => A.findings.some(f => re.test(`${f.title} ${f.detail}`));
  if (has(/subdomain takeover|dangling cname/i)) out.push('Check every dangling CNAME / takeover candidate with the provider before it is claimed by someone else.');
  if (has(/infostealer/i)) out.push('Reset credentials and revoke sessions for the logins found in stealer logs; enable phishing-resistant MFA.');
  if (has(/known breach/i)) out.push('Force password resets for accounts exposed in third-party breaches and watch for credential stuffing.');
  if (has(/dmarc|spf/i)) out.push('Fix email authentication (SPF, DKIM, DMARC) so attackers cannot spoof the domain.');
  if (has(/expires in|expiry date has passed/i)) out.push('Renew the domain registration and turn on auto-renew for all in-scope domains.');
  if (has(/security headers|no hsts/i)) out.push('Add missing security headers and HSTS at the edge or application layer.');
  if (has(/certificate|tls|ssl/i)) out.push('Renew or replace weak/expiring TLS certificates and automate future renewals.');
  if (has(/lookalike domain/i)) out.push('Triage resolving lookalike domains: keep defensive ones, report malicious ones for takedown.');
  if (has(/abuse confidence|tor exit/i)) out.push('Investigate addresses with abuse reports; confirm they are expected and remediate compromised hosts.');
  if (has(/unauthenticated|database exposed|remote access|admin panel/i)) out.push('Restrict or authenticate exposed admin, database and remote-access services.');
  if (A.subdomains.length) out.push('Review the in-scope hostname list in Assets → Subdomains and confirm every host is expected and owned.');
  else out.push('If no subdomains were found, add API keys or start the CORS proxy in Setup, then re-run.');
  const errs = SOURCES.filter(s => state.enabled[s.id] !== false && ['err'].includes(state.srcState[s.id]));
  if (errs.length) out.push(`${errs.length} enabled source${errs.length === 1 ? '' : 's'} failed on the last run — check the activity log or filter the log to “Warnings + errors”.`);
  return uniq(out).slice(0, 8);
}

/* ── inspector summary sentence ────────────────────────────────────────── */
function inspectorSummary(n){
  const d = n.data || {};
  let text = '';
  if (isHostNode(n)){
    const nb = neighborsOf(n.id);
    const techs = uniq(nb.filter(x => x.node.type === 'tech').map(x => x.node.data.name || x.node.label));
    const certs = uniq(nb.filter(x => x.node.type === 'cert').map(x => x.node.label));
    const role = n.isTarget ? 'Target' : n.pivot ? 'Pivot host' : n.scope === false ? 'Out-of-scope host' : 'In-scope host';
    text = `<b>${role}</b> ${esc(n.host)}. `;
    if ((n.ips || []).length) text += `Resolves to <b>${n.ips.length}</b> address${n.ips.length === 1 ? '' : 'es'}. `;
    else if ((n.cnames || []).length) text += `Aliased via CNAME to ${esc(n.cnames.join(', '))}, but no address was observed. `;
    else text += 'No A/AAAA address observed yet. ';
    if (techs.length) text += `<b>${techs.length}</b> technolog${techs.length === 1 ? 'y' : 'ies'} (${esc(techs.slice(0, 4).join(', '))}${techs.length > 4 ? '…' : ''}). `;
    if (certs.length) text += `Certificate issuer${certs.length === 1 ? '' : 's'}: ${esc(certs.slice(0, 2).join(', '))}${certs.length > 2 ? '…' : ''}. `;
    if (d.http) text += `Last HTTP response: <b>${esc(String(d.http.status || '?'))}</b>${d.http.server ? ' · ' + esc(d.http.server) : ''}${d.registrar ? ' · registrar ' + esc(d.registrar) : ''}. `;
    else if (d.registrar) text += `Registrar: ${esc(d.registrar)}. `;
    if (n.scope === false) text += 'It is shown for context and is not part of the scoped target.';
    return `<div class="insp-summary">${text}</div>`;
  }
  if (isIpNode(n)){
    const ip = d.ip || n.label;
    const nb = neighborsOf(n.id);
    const ports = nb.filter(x => x.node.type === 'port').length;
    const asn = nb.filter(x => x.node.type === 'asn').map(x => x.node.label);
    const org = d.org || (d.shodan && d.shodan.org) || d.isp || '';
    text = `<b>${n.type === 'ip6' ? 'IPv6' : 'IPv4'} address</b> ${esc(ip)}${org ? ' operated by <b>' + esc(org) + '</b>' : ''}${asn.length ? ' (' + esc(asn.join(', ')) + ')' : ''}. `;
    if ((d.ptr || []).length) text += `Reverse DNS: ${esc(d.ptr.slice(0, 3).join(', '))}. `;
    if (ports) text += `<b>${ports}</b> open port${ports === 1 ? '' : 's'} observed. `;
    if ((d.vulns || []).length) text += `<b>${d.vulns.length}</b> CVE lead${d.vulns.length === 1 ? '' : 's'} reported by InternetDB. `;
    if ((d.cohosted || []).length) text += `${d.cohosted.length} other domain${d.cohosted.length === 1 ? '' : 's'} co-hosted here. `;
    if (d.abuseScore != null) text += `AbuseIPDB confidence score: <b>${esc(String(d.abuseScore))}%</b>. `;
    return `<div class="insp-summary">${text}</div>`;
  }
  if (n.type === 'finding'){
    const g = findingGuidance(d, n);
    return `<div class="insp-summary"><b>${esc(String(d.severity || 'info').toUpperCase())}</b> finding from ${esc(d.source || 'analysis')}${d.asset ? ' on <b>' + esc(d.asset) + '</b>' : ''}. ${esc(g.why)}</div>`;
  }
  if (n.type === 'tech') return `<div class="insp-summary">Technology <b>${esc(d.name || n.label)}</b>${d.category ? ' (' + esc(d.category) + ')' : ''} seen on <b>${(d.hosts || []).length}</b> hostname${(d.hosts || []).length === 1 ? '' : 's'}.</div>`;
  if (n.type === 'cert') return `<div class="insp-summary">Certificate authority <b>${esc(d.issuer || n.label)}</b> — <b>${fmtNum(certTotal(n))}</b> certificate${certTotal(n) === 1 ? '' : 's'} observed${certLatest(n) ? ', latest expiry ' + esc(certLatest(n)) : ''}.</div>`;
  if (n.type === 'asn') return `<div class="insp-summary">Autonomous system <b>AS${esc(String(d.asn || ''))}</b>${d.name ? ' — ' + esc(d.name) : ''}${d.country ? ' · ' + esc(d.country) : ''}.</div>`;
  if (n.type === 'netblock') return `<div class="insp-summary">Network block <b>${esc(d.cidr || n.label)}</b>${d.asn ? ' announced by ' + esc(d.asn) : ''}${d.name ? ' — ' + esc(d.name) : ''}.</div>`;
  if (n.type === 'org') return `<div class="insp-summary">Organisation <b>${esc(d.name || n.label)}</b> linked through ${esc((d.roles || []).join(', ') || 'registry records')}.</div>`;
  if (n.type === 'breach') return `<div class="insp-summary">Breach <b>${esc(d.title || d.name || n.label)}</b>${d.breachDate ? ' (' + esc(d.breachDate) + ')' : ''}${d.pwnCount ? ' affecting about ' + fmtNum(d.pwnCount) + ' accounts' : ''}.</div>`;
  if (n.type === 'record') return `<div class="insp-summary"><b>${esc(d.recordType || 'DNS')}</b> record for ${esc(d.name || '')} with value <span class="mono">${esc(trunc(d.value || '', 80))}</span>.</div>`;
  if (n.type === 'url') return `<div class="insp-summary">Archived or observed URL${d.status ? ' returning HTTP ' + esc(String(d.status)) : ''}${d.title ? ' — “' + esc(trunc(d.title, 70)) + '”' : ''}.</div>`;
  if (n.type === 'port') return `<div class="insp-summary"><b>${esc(String(d.port || ''))}/${esc(d.transport || 'tcp')}</b> on ${esc(d.ip || '')}${d.product ? ' — ' + esc([d.product, d.version].filter(Boolean).join(' ')) : ''}.</div>`;
  return '';
}

/* ── sortable tables ───────────────────────────────────────────────────── */
const ASSET_SORT = {
  subdomains: [r => r.host, r => r.scope ? 1 : 0, r => r.ips.join(','), r => r.sources.join(','), r => r.target || ''],
  hostnames:  [r => r.host, r => r.scope ? 1 : 0, r => r.ips.join(','), r => r.sources.join(','), r => r.target || ''],
  ips:        [r => r.ip, r => r.version, r => r.scope ? 1 : 0, r => r.ptr.join(','), r => [r.asn, r.org, r.isp].filter(Boolean).join(' '), r => r.portList.length, r => r.target || ''],
  netblocks:  [r => r.netblock, r => r.asn, r => [r.name, r.desc].join(' '), r => r.scope ? 1 : 0, r => r.sources.join(','), r => r.target || ''],
  dns:        [r => r.host, r => r.type, r => r.value, r => r.source, r => r.target || ''],
  urls:       [r => r.url, r => r.status, r => r.host, r => r.source, r => r.target || ''],
  tech:       [r => r.name, r => r.category, r => r.hosts.length, r => r.sources.join(','), r => r.target || ''],
  certs:      [r => r.issuer, r => r.total, r => r.latest, r => r.samples.join(','), r => r.sources.join(',')],
  breaches:   [r => r.title, r => r.domain, r => r.breachDate, r => r.pwnCount, r => r.dataClasses.join(',')],
  findings:   [r => ({ high: 0, medium: 1, low: 2, info: 3 }[r.severity] ?? 9), r => r.title, r => r.asset || '', r => r.source || '', r => r.target || ''],
};
function sortAssetRows(tab, rows){
  const sort = state.assetUI.sort;
  const spec = ASSET_SORT[tab];
  if (!sort || sort.col == null || !spec || !spec[sort.col]) return rows;
  const get = spec[sort.col];
  const dir = sort.dir === 'desc' ? -1 : 1;
  return rows.slice().sort((a, b) => {
    const x = get(a), y = get(b);
    if (typeof x === 'number' && typeof y === 'number') return (x - y) * dir;
    return String(x ?? '').localeCompare(String(y ?? ''), undefined, { numeric: true, sensitivity: 'base' }) * dir;
  });
}

/* ── overview / insights tab ───────────────────────────────────────────── */
function _sevCount(A){
  const c = { high: 0, medium: 0, low: 0, info: 0 };
  for (const f of A.findings) c[f.severity] = (c[f.severity] || 0) + 1;
  return c;
}
function _topPorts(A){
  const m = new Map();
  for (const ip of A.ips) for (const p of ip.portList){
    const k = `${p.port}/${p.transport}`;
    const e = m.get(k) || { key: k, n: 0, svc: '' };
    e.n++; if (!e.svc && p.product) e.svc = p.product;
    m.set(k, e);
  }
  return Array.from(m.values()).sort((a, b) => b.n - a.n || a.key.localeCompare(b.key, undefined, { numeric: true })).slice(0, 10);
}
function _overviewCoverage(){
  const statuses = { done: 0, partial: 0, err: 0, skip: 0, off: 0, run: 0, ready: 0 };
  const tags = [];
  for (const src of SOURCES){
    const off = state.enabled[src.id] === false;
    const st = sourceStatus(src);
    let cls = 'ov-tag', label = '';
    if (off){ statuses.off++; cls += ' off'; label = 'off'; }
    else if (st === 'done'){ statuses.done++; cls += ' hit'; label = 'ran'; }
    else if (st === 'partial'){ statuses.partial++; cls += ' wait'; label = 'partial'; }
    else if (st === 'err'){ statuses.err++; cls += ' err'; label = 'failed'; }
    else if (st === 'run'){ statuses.run++; cls += ' wait'; label = 'running'; }
    else if (st === 'needs-key'){ statuses.skip++; cls += ' off'; label = 'needs key'; }
    else if (st === 'needs-proxy'){ statuses.skip++; cls += ' off'; label = 'needs proxy'; }
    else { statuses.ready++; label = 'ready'; }
    const stt = state.srcStats[src.id];
    const counts = stt && (stt.ok || stt.err) ? ` · ${stt.ok || 0} ok${stt.err ? ', ' + stt.err + ' failed' : ''}` : '';
    const tip = `${src.name}: ${label}${counts} — ${src.desc}`;
    tags.push(`<span class="${cls}" title="${esc(tip)}">${esc(src.name)} <b>· ${esc(label)}</b></span>`);
  }
  return { statuses, tags };
}
function overviewHtml(A){
  A = A || collectAssets();
  const s = computeStats();
  const sc = _sevCount(A);
  const targetLabel = A.targets.map(t => t.label).join(', ') || 'no target yet';
  const riskCls = sc.high ? 'bad' : sc.medium ? 'warn' : '';
  const riskBig = sc.high ? `${sc.high} high-priority` : sc.medium ? `${sc.medium} medium-priority` : sc.low ? `${sc.low} low-priority` : sc.findings ? `${sc.info} informational` : 'No findings yet';
  const riskSub = sc.high || sc.medium || sc.low || sc.info ? 'triage first' : (state.nodes.size ? 'nothing flagged' : 'run a target');
  const readyCount = SOURCES.filter(src => state.enabled[src.id] !== false && baseSourceStatus(src) === 'ready').length;
  const enabledCount = SOURCES.filter(src => state.enabled[src.id] !== false).length;
  const elapsed = state.elapsedMs ? ` · last run ${(state.elapsedMs / 1000).toFixed(1)}s` : '';
  const card = (tab, k, v, sub, cls = '') => `<button type="button" class="ov-card ${cls}"${tab ? ` data-open-tab="${tab}"` : ''} title="${tab ? 'Open ' + esc(k) + ' table' : esc(k)}"><span class="ov-k">${esc(k)}</span><span class="ov-v">${fmtNum(v)}</span><span class="ov-sub">${esc(sub)}</span></button>`;

  const inScopeHosts = A.hosts.filter(h => h.scope).length;
  const outScopeHosts = A.hosts.length - inScopeHosts;
  const cards = [
    card('subdomains', 'Subdomains', s.subdomains, `${fmtNum(A.subdomains.length)} rows in the subdomain table`),
    card('hostnames', 'Hostnames', A.hosts.length, `${fmtNum(inScopeHosts)} in scope · ${fmtNum(outScopeHosts)} out of scope`),
    card('ips', 'IP addresses', s.ips, `${s.netblocks} netblocks · ${s.asns} ASNs`, 'good'),
    card('findings', 'Findings', s.findings, `${sc.high} high · ${sc.medium} medium · ${sc.low} low`, sc.high ? 'bad' : sc.medium ? 'warn' : ''),
    card('tech', 'Technologies', s.tech, `${s.ports} open ports observed`, 'cyan'),
    card(null, 'Source readiness', readyCount, `${enabledCount} enabled · ${SOURCES.length - enabledCount} off`, readyCount ? '' : 'warn'),
    card(null, 'DNS records', s.dns, `${s.urls} archived URLs · ${s.certs} cert issuers`),
  ].join('');

  const sevKeys = ['all', 'high', 'medium', 'low', 'info'];
  const curSev = state.assetUI.ovSev || 'all';
  const sevChips = sevKeys.map(k => {
    const n = k === 'all' ? A.findings.length : (sc[k] || 0);
    const lbl = k === 'all' ? 'All' : k[0].toUpperCase() + k.slice(1);
    return `<button type="button" class="sevchip${curSev === k ? ' active' : ''}" data-ovsev="${k}">${lbl} <span class="mono">${fmtNum(n)}</span></button>`;
  }).join('');
  const sevOrder = { high: 0, medium: 1, low: 2, info: 3 };
  const fsorted = A.findings.slice().sort((a, b) => (sevOrder[a.severity] ?? 9) - (sevOrder[b.severity] ?? 9)).
    filter(f => curSev === 'all' || f.severity === curSev);
  const fcards = fsorted.slice(0, 80).map(f => {
    const g = findingGuidance(f);
    const node = f.nodeId ? state.nodes.get(f.nodeId) : null;
    return `<article class="fcard ${esc(f.severity)}">
      <div class="fcard-top">
        <span class="sev ${esc(f.severity)}">${esc(f.severity)}</span>
        <b>${esc(f.title)}</b>
        ${f.asset ? `<span class="fcard-asset">${esc(f.asset)}</span>` : ''}
      </div>
      <p class="fcard-detail">${esc(f.detail || '')}</p>
      <div class="fcard-guide">
        <div><h5>Why it matters</h5><p>${esc(g.why)}</p></div>
        <div class="fix"><h5>Recommended action</h5><p>${esc(g.fix)}</p></div>
      </div>
      <div class="fcard-foot">
        <span class="src">source: ${esc(f.source || 'analysis')}${f.target ? ' · target ' + esc(f.target) : ''}</span>
        <span class="grow"></span>
        ${node ? `<button type="button" data-goto-node="${esc(f.nodeId)}" title="Show this finding on the graph">Show on graph</button>` : ''}
        ${f.asset ? `<button type="button" data-copy-text="${esc(f.asset)}" title="Copy asset value">Copy asset</button>` : ''}
      </div>
    </article>`;
  }).join('');
  const findingsHtml = fsorted.length
    ? `<div class="fcards">${fcards}${fsorted.length > 80 ? `<div class="trunc-note">Showing the first 80 of ${fmtNum(fsorted.length)} findings in this view — see the Findings tab for the full list.</div>` : ''}</div>`
    : `<div class="ov-empty">${A.findings.length ? 'No findings at this severity.' : (state.nodes.size ? 'No findings were raised in this run — check the asset tables for context.' : 'No findings yet. Enter a target and press “Run recon”.')}</div>`;

  /* attack surface summary */
  const subSample = A.subdomains.slice(0, 8);
  const topTech = A.tech.slice(0, 10);
  const ports = _topPorts(A);
  const asns = A.asns.slice(0, 6);
  const orgs = A.orgs.slice(0, 6);
  const asnList = asns.length ? asns.map(a => `<span class="ov-tag">${esc(a.asn)}${a.name ? ' · ' + esc(a.name) : ''}</span>`).join('') : '<span class="dim">No ASN attributed yet.</span>';
  const orgList = orgs.length ? orgs.map(o => `<span class="ov-tag">${esc(o.name)}</span>`).join('') : '<span class="dim">No organisations recorded.</span>';
  const techList = topTech.length ? topTech.map(t => `<span class="ov-tag">${esc(t.name)}</span>`).join('') : '<span class="dim">No technologies fingerprinted yet.</span>';
  const portList = ports.length ? ports.map(p => `<span class="ov-tag">${esc(p.key)}${p.svc ? ' · ' + esc(p.svc) : ''}${p.n > 1 ? ' ×' + p.n : ''}</span>`).join('') : '<span class="dim">No open ports observed.</span>';
  const hostList = subSample.length ? subSample.map(h => `<div class="row"><span class="mono">${esc(h.host)}</span><span class="grow"></span><span class="dim">${h.ips.length ? esc(h.ips.slice(0, 2).join(', ')) : 'unresolved'}</span></div>`).join('')
    : `<div class="ov-empty">${state.nodes.size ? 'No in-scope subdomains discovered.' : 'No hostnames yet.'}</div>`;

  /* source coverage */
  const cov = _overviewCoverage();
  const totalOn = Math.max(1, cov.statuses.done + cov.statuses.partial + cov.statuses.err + cov.statuses.skip + cov.statuses.run + cov.statuses.ready);
  const pct = n => Math.round(n / totalOn * 1000) / 10;
  const covBar = `<div class="ov-covbar" title="done / partial / failed / skipped">
    <i class="d" style="width:${pct(cov.statuses.done)}%"></i><i class="part" style="width:${pct(cov.statuses.partial + cov.statuses.ready)}%"></i><i class="fail" style="width:${pct(cov.statuses.err)}%"></i><i class="skip" style="width:${pct(cov.statuses.skip)}%"></i>
  </div>`;
  const legend = `<div class="ov-covlegend"><span><i class="d"></i>returned data (${cov.statuses.done})</span><span><i class="part"></i>partial / ready (${cov.statuses.partial + cov.statuses.ready})</span><span><i class="fail"></i>failed (${cov.statuses.err})</span><span><i class="skip"></i>skipped — needs key/proxy (${cov.statuses.skip})</span>${cov.statuses.off ? `<span><i class="off"></i>off (${cov.statuses.off})</span>` : ''}</div>`;

  const steps = nextSteps(A);
  const stepsHtml = steps.map(x => `<div class="row"><span class="mono" style="color:var(--accent)">→</span><span>${esc(x)}</span></div>`).join('');

  return `<div class="ov">
    <section class="ov-hero">
      <div>
        <h3>What the recon found</h3>
        <p><b>${esc(targetLabel)}</b> · ${fmtNum(state.nodes.size)} graph node${state.nodes.size === 1 ? '' : 's'}${elapsed}${state.running ? ' · run in progress…' : ''}<br>${s.findings ? 'Findings are ordered by severity; each card explains the risk and the next step.' : (state.nodes.size ? 'No findings were flagged — use the cards below to explore what was collected.' : 'Nothing collected yet. Enter a target above and press Run recon.')}</p>
      </div>
      <div class="ov-risk ${riskCls}"><small>priority</small>${esc(riskBig)}<br><small>${esc(riskSub)}</small></div>
    </section>
    <div class="ov-cards">${cards}</div>
    <section class="ov-sec">
      <div class="ov-sec-h">
        <h4>Findings (${fmtNum(A.findings.length)})</h4>
        <div class="sevchips">${sevChips}</div>
      </div>
      <div class="ov-sec-b">${findingsHtml}</div>
    </section>
    <div class="ov-two">
      <section class="ov-sec">
        <div class="ov-sec-h"><h4>Attack surface at a glance</h4><span class="ov-hint">${fmtNum(inScopeHosts)} in scope · ${fmtNum(A.subdomains.length)} subdomain${A.subdomains.length === 1 ? '' : 's'}</span></div>
        <div class="ov-sec-b" style="display:flex;flex-direction:column;gap:13px">
          <div><div class="ov-subh">In-scope subdomains</div><div class="ov-list">${hostList}</div></div>
          <div><div class="ov-subh">Technologies</div><div class="ov-tags">${techList}</div></div>
          <div><div class="ov-subh">Most common open ports</div><div class="ov-tags">${portList}</div></div>
          <div><div class="ov-subh">Network ownership</div><div class="ov-tags">${asnList}${orgList}</div></div>
        </div>
      </section>
      <section class="ov-sec">
        <div class="ov-sec-h"><h4>Source coverage</h4><span class="ov-hint">${readyCount} ready now</span></div>
        <div class="ov-sec-b ov-coverage">
          ${covBar}
          ${legend}
          <div class="ov-tags">${cov.tags.join('')}</div>
          <p class="hint" style="margin:2px 0 0">Hover a source to see what it does. Sources that need a key or proxy are skipped until configured under Sources / Keys / Setup in the top bar.</p>
        </div>
      </section>
    </div>
    <section class="ov-sec">
      <div class="ov-sec-h"><h4>Suggested next steps</h4><span class="ov-hint">generated from this run</span></div>
      <div class="ov-sec-b"><div class="ov-list">${stepsHtml}</div></div>
    </section>
  </div>`;
}

/* ── quick-find palette ────────────────────────────────────────────────── */
let _paletteEntries = [];
let _paletteFiltered = [];
let _paletteSel = 0;
const PAL_TYPE_PRIO = { target: 0, finding: 1, domain: 2, subdomain: 3, ip: 4, ip6: 5, asn: 6, netblock: 7, tech: 8, port: 9, cert: 10, breach: 11, url: 12, org: 13, ns: 14, mx: 15, email: 16, record: 17 };

function buildPaletteEntries(){
  const entries = [
    { group: 'Actions', label: 'Open Overview (Insights)', kind: 'action', color: 'var(--accent)', search: 'overview insights summary findings explain', run: () => openModal('overview') },
    { group: 'Actions', label: 'Browse assets', kind: 'action', color: 'var(--accent)', search: 'assets subdomains hostnames ips dns urls table browse', run: () => (typeof openAssetsBrowser === 'function' ? openAssetsBrowser() : openModal('subdomains')) },
    { group: 'Actions', label: 'Browse subdomains', kind: 'action', color: 'var(--accent)', search: 'subdomains hostnames discovered subdomain table', run: () => openModal('subdomains') },
    { group: 'Actions', label: 'Copy for AI', kind: 'action', color: 'var(--accent)', search: 'copy ai markdown summary', run: () => copyAiSummary() },
    { group: 'Actions', label: 'Download JSON report', kind: 'action', color: 'var(--accent)', search: 'download json report export', run: () => downloadJsonReport() },
    { group: 'Actions', label: 'Download graph PNG', kind: 'action', color: 'var(--accent)', search: 'download png graph image screenshot export', run: () => exportGraphPng() },
    { group: 'Actions', label: 'Fit graph to view', kind: 'action', color: 'var(--accent)', search: 'fit center graph zoom', run: () => Graph.fit(true) },
    { group: 'Actions', label: 'Toggle layout pause', kind: 'action', color: 'var(--accent)', search: 'pause resume layout physics', run: () => { const b = $('#btn-pause'); if (b) b.click(); } },
    { group: 'Actions', label: 'Open sources settings', kind: 'action', color: 'var(--accent)', search: 'sources settings enable disable providers', run: () => switchRailTab('sources') },
    { group: 'Actions', label: 'Open API keys', kind: 'action', color: 'var(--accent)', search: 'api keys tokens providers', run: () => switchRailTab('keys') },
    { group: 'Actions', label: 'Open setup / proxy', kind: 'action', color: 'var(--accent)', search: 'setup proxy cors options accent', run: () => switchRailTab('setup') },
    { group: 'Actions', label: 'Show help & shortcuts', kind: 'action', color: 'var(--accent)', search: 'help shortcuts keyboard guide', run: () => openHelp() },
    { group: 'Actions', label: 'Clear graph, logs and cache', kind: 'action', color: 'var(--red)', search: 'clear reset wipe delete', run: () => clearAll() },
  ];
  const nodes = Array.from(state.nodes.values()).sort((a, b) =>
    (PAL_TYPE_PRIO[a.type] ?? 99) - (PAL_TYPE_PRIO[b.type] ?? 99) || String(a.label).localeCompare(String(b.label))
  );
  for (const n of nodes){
    if (n.type === 'finding'){
      const d = n.data || {};
      const g = (typeof findingGuidance === 'function') ? findingGuidance(d) : null;
      entries.push({ group: 'Findings', label: `[${String(d.severity || 'info').toUpperCase()}] ${d.title || n.label}`, kind: d.asset || 'finding', color: 'var(--red)', search: `${d.title || ''} ${d.asset || ''} ${d.source || ''} ${d.detail || ''} ${g ? g.why + ' ' + g.fix : ''}`.toLowerCase(), run: () => { selectNode(n.id); Graph.focus(n); } });
    } else {
      const meta = TYPES[n.type] || TYPES.record;
      const extra = [n.host || '', isIpNode(n) ? (n.data.ip || '') : '', n.sources ? n.sources.join(' ') : ''].join(' ');
      entries.push({ group: 'Assets', label: n.label, kind: meta.label, color: meta.color, search: `${n.label} ${n.type} ${extra}`.toLowerCase(), run: () => { selectNode(n.id); Graph.focus(n); } });
    }
  }
  return entries;
}
function renderPaletteResults(){
  const box = $('#palette-results'); if (!box) return;
  const q = ($('#palette-q') || {}).value || '';
  const toks = _tokens(q);
  _paletteFiltered = _paletteEntries.filter(e => {
    const hay = `${e.label} ${e.kind} ${e.search || ''}`.toLowerCase();
    return toks.every(t => hay.includes(t));
  });
  if (_paletteFiltered.length > 80) _paletteFiltered = _paletteFiltered.slice(0, 80);
  if (_paletteSel >= _paletteFiltered.length) _paletteSel = Math.max(0, _paletteFiltered.length - 1);
  if (!_paletteFiltered.length){
    box.innerHTML = `<div class="pal-empty">${state.nodes.size ? 'Nothing matches that search.' : 'No assets yet — run a target first, or type an action like “help”.'}</div>`;
  } else {
    let html = '', lastGroup = '';
    _paletteFiltered.forEach((e, i) => {
      if (e.group !== lastGroup){ html += `<div class="pal-group">${esc(e.group)}</div>`; lastGroup = e.group; }
      html += `<button type="button" class="pal-item${i === _paletteSel ? ' sel' : ''}" data-pal-idx="${i}" role="option" aria-selected="${i === _paletteSel ? 'true' : 'false'}"><span class="pal-dot" style="background:${e.color};color:${e.color}"></span><span class="pal-label">${esc(e.label)}</span><span class="pal-kind">${esc(e.kind)}</span><span class="pal-arrow">↵</span></button>`;
    });
    box.innerHTML = html;
  }
  const cnt = $('#palette-count');
  if (cnt) cnt.textContent = `${_paletteFiltered.length} result${_paletteFiltered.length === 1 ? '' : 's'}${_paletteEntries.length > _paletteFiltered.length ? ` of ${_paletteEntries.length}` : ''}`;
  const sel = box.querySelector('.pal-item.sel');
  if (sel && sel.scrollIntoView) sel.scrollIntoView({ block: 'nearest' });
}
function openPalette(){
  const el = $('#palette'); if (!el) return;
  _paletteEntries = buildPaletteEntries();
  _paletteSel = 0;
  el.hidden = false;
  const inp = $('#palette-q');
  if (inp){ inp.value = ''; setTimeout(() => inp.focus(), 20); }
  renderPaletteResults();
}
function closePalette(){
  const el = $('#palette'); if (el) el.hidden = true;
}
function paletteMove(delta){
  if (!_paletteFiltered.length) return;
  _paletteSel = (_paletteSel + delta + _paletteFiltered.length) % _paletteFiltered.length;
  renderPaletteResults();
}
function paletteRun(i){
  const e = _paletteFiltered[i];
  if (!e) return;
  closePalette();
  try { e.run(); } catch (err){ toast('Action failed: ' + String(err && err.message || err), true); }
}

/* ── help sheet ────────────────────────────────────────────────────────── */
function openHelp(){
  const el = $('#help'); if (!el) return;
  el.hidden = false;
  const ok = $('#help-ok'); if (ok) ok.focus();
}
function closeHelp(){
  const el = $('#help'); if (el) el.hidden = true;
}

/* ── enhanced event bindings ───────────────────────────────────────────── */
function initEnhancements(){
  applyAccent();

  /* rail tabs + links + presets + accent swatches + quick targets */
  document.addEventListener('click', ev => {
    const rt = ev.target.closest('[data-railtab]');
    if (rt){ switchRailTab(rt.dataset.railtab); return; }
    const gr = ev.target.closest('[data-goto-rail]');
    if (gr){
      const want = gr.dataset.gotoRail;
      if (gr.closest('#topbar') && want !== 'scan' && (state.options.uiTab || 'scan') === want) switchRailTab('scan');
      else switchRailTab(want);
      return;
    }
    const hud = ev.target.closest('[data-hud-tab]');
    if (hud){ openModal(hud.dataset.hudTab); return; }
    const op = ev.target.closest('[data-open-palette]');
    if (op){ openPalette(); return; }
    const pre = ev.target.closest('[data-preset]');
    if (pre){ applyPreset(pre.dataset.preset); return; }
    const ac = ev.target.closest('[data-accent-pick]');
    if (ac){
      state.options.accent = ac.dataset.accentPick;
      applyAccent(); renderAccentPicker(); saveStore();
      return;
    }
    const rm = ev.target.closest('[data-remove-token]');
    if (rm){ removeTargetToken(rm.dataset.removeToken); return; }
  });

  /* target preview */
  const ta = $('#targets');
  if (ta) ta.addEventListener('input', renderTargetChips);

  /* configuration drawer close controls */
  const drawerClose = $('#drawer-close'); if (drawerClose) drawerClose.addEventListener('click', () => switchRailTab('scan'));
  const drawerScrim = $('#drawer-scrim'); if (drawerScrim) drawerScrim.addEventListener('click', () => switchRailTab('scan'));

  /* log level filter */
  const lf = $('#log-filter');
  if (lf) lf.addEventListener('change', applyLogFilter);

  /* modal body delegation: overview chips, row actions, sorting */
  const ab = $('#asset-body');
  if (ab) ab.addEventListener('click', ev => {
    const tabBtn = ev.target.closest('[data-open-tab]');
    if (tabBtn){ switchAssetTab(tabBtn.dataset.openTab); return; }
    const sev = ev.target.closest('[data-ovsev]');
    if (sev){ state.assetUI.ovSev = sev.dataset.ovsev; renderAssetBody(); return; }
    const gotoNode = ev.target.closest('[data-goto-node]');
    if (gotoNode){
      const n = state.nodes.get(gotoNode.dataset.gotoNode);
      closeModal();
      if (n){ selectNode(n.id); Graph.focus(n); }
      else toast('That node is no longer in the graph', true);
      return;
    }
    const cp = ev.target.closest('[data-copy-text]');
    if (cp){ ev.preventDefault(); ev.stopPropagation(); copyWithToast(cp.dataset.copyText || '', 'Copied to clipboard'); return; }
    const th = ev.target.closest('th[data-sortcol]');
    if (th){
      const col = Number(th.dataset.sortcol);
      const cur = state.assetUI.sort;
      if (cur && cur.col === col) cur.dir = cur.dir === 'asc' ? 'desc' : 'asc';
      else state.assetUI.sort = { col, dir: 'asc' };
      renderAssetBody();
    }
  });

  /* quick-find */
  const pbtn = $('#btn-palette'); if (pbtn) pbtn.addEventListener('click', openPalette);
  const pal = $('#palette');
  if (pal) pal.addEventListener('mousedown', ev => { if (ev.target === pal) closePalette(); });
  const pq = $('#palette-q');
  if (pq){
    pq.addEventListener('input', () => { _paletteSel = 0; renderPaletteResults(); });
    pq.addEventListener('keydown', ev => {
      if (ev.key === 'ArrowDown'){ ev.preventDefault(); paletteMove(1); }
      else if (ev.key === 'ArrowUp'){ ev.preventDefault(); paletteMove(-1); }
      else if (ev.key === 'Enter'){ ev.preventDefault(); paletteRun(_paletteSel); }
      else if (ev.key === 'Escape'){ ev.preventDefault(); closePalette(); }
    });
  }
  const pres = $('#palette-results');
  if (pres){
    pres.addEventListener('click', ev => {
      const item = ev.target.closest('[data-pal-idx]');
      if (item) paletteRun(Number(item.dataset.palIdx));
    });
    pres.addEventListener('mousemove', ev => {
      const item = ev.target.closest('[data-pal-idx]');
      if (!item) return;
      const i = Number(item.dataset.palIdx);
      if (i !== _paletteSel){ _paletteSel = i; for (const it of pres.querySelectorAll('.pal-item')){ const on = Number(it.dataset.palIdx) === i; it.classList.toggle('sel', on); it.setAttribute('aria-selected', on ? 'true' : 'false'); } }
    });
  }

  /* insights + help buttons */
  const ib = $('#btn-insights'); if (ib) ib.addEventListener('click', () => openModal('overview'));
  const hb = $('#btn-help'); if (hb) hb.addEventListener('click', openHelp);
  const hb2 = $('#btn-help2'); if (hb2) hb2.addEventListener('click', openHelp);
  const hc = $('#help-close'); if (hc) hc.addEventListener('click', closeHelp);
  const ho = $('#help-ok'); if (ho) ho.addEventListener('click', closeHelp);
  const help = $('#help');
  if (help) help.addEventListener('mousedown', ev => { if (ev.target === help) closeHelp(); });

  /* keyboard (capture so palette/help own Escape) */
  window.addEventListener('keydown', ev => {
    const tag = (ev.target && ev.target.tagName || '').toLowerCase();
    const typing = tag === 'input' || tag === 'textarea' || tag === 'select' || (ev.target && ev.target.isContentEditable);
    if ((ev.ctrlKey || ev.metaKey) && !ev.altKey && ev.key.toLowerCase() === 'k'){
      ev.preventDefault(); ev.stopPropagation();
      const p = $('#palette');
      if (p && !p.hidden) closePalette(); else openPalette();
      return;
    }
    if (ev.key === 'Escape'){
      const p = $('#palette'); if (p && !p.hidden){ ev.preventDefault(); ev.stopPropagation(); closePalette(); return; }
      const h = $('#help'); if (h && !h.hidden){ ev.preventDefault(); ev.stopPropagation(); closeHelp(); return; }
      const d = $('#setup-drawer'); if (d && !d.hidden){ ev.preventDefault(); ev.stopPropagation(); switchRailTab('scan'); return; }
      return;
    }
    if (ev.altKey && !ev.ctrlKey && !ev.metaKey && ['1', '2', '3', '4'].includes(ev.key)){
      ev.preventDefault();
      switchRailTab(RAIL_TAB_IDS[Number(ev.key) - 1]);
      return;
    }
    if (!typing && ev.key === '?'){
      ev.preventDefault();
      openHelp();
    }
  }, true);

  renderAccentPicker();
  renderTargetChips();
  switchRailTab('scan');
  updateRailTabs();
  applyLogFilter();
}
