'use strict';
/* ============================================================================
   ScopeRecon — 20 · sources
   Every passive source: keyless first, keyed / proxied where needed.
   Each srcX(ctx) merges its findings into the graph and throws on real failure.
   ctx = { kind, host, apex, isApex, target, root, label, signal, token, pivot }
   ============================================================================ */

function cleanErr(err){
  return String((err && err.message) || err || 'error').replace(/([?&](?:key|apikey)=)[^&\s]+/gi, '$1***').slice(0, 200);
}

/* ── HackerTarget helpers ───────────────────────────────────────────────── */
function htUrl(path, q){
  let u = 'https://api.hackertarget.com/' + path + '/?q=' + encodeURIComponent(q);
  const k = providerKey('hackertarget');
  if (k) u += '&apikey=' + encodeURIComponent(k);
  return u;
}
async function htGet(path, q, signal, timeout = 25000){
  const txt = await getText(htUrl(path, q), { lane: 'ht', timeout, signal }, 'HackerTarget');
  const t = txt.trim();
  if (/API count exceeded/i.test(t)) throw new Error('HackerTarget daily quota exceeded — add a HackerTarget key or try later');
  if (/^error\b/i.test(t)) throw new Error('HackerTarget: ' + trunc(t.split('\n')[0], 120));
  return t;
}
function htNoRecords(txt){ return /^no records? found|^no results|^not found|^no data/i.test(String(txt || '').trim()); }

/* ── ASN + PTR helpers ──────────────────────────────────────────────────── */
function ensureAsn(parent, asnNum, name, country, source){
  asnNum = String(asnNum || '').replace(/^AS/i, '').trim();
  if (!parent || !/^\d+$/.test(asnNum)) return null;
  const label = 'AS' + asnNum + (name ? ' · ' + trunc(name, 42) : '');
  return getOrCreateNode({
    id: 'asn:' + asnNum, type: 'asn', label, scope: parent.scope, parent, rel: 'ASN', source,
    data: { asn: asnNum, name: name || '', country: country || '' },
  });
}
function ptrName(ip){
  if (isIPv4(ip)) return ip.split('.').reverse().join('.') + '.in-addr.arpa';
  const parts = ip.includes('::')
    ? (() => { const [l, r] = ip.split('::'); const left = l ? l.split(':') : []; const right = r ? r.split(':') : []; return [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right]; })()
    : ip.split(':');
  return parts.map(p => p.padStart(4, '0')).join('').split('').reverse().join('.') + '.ip6.arpa';
}
function ensureNetblock(parent, raw, opts = {}){
  let cidr = String(raw || '').trim(); if (!parent || !cidr) return null;
  cidr = cidr.replace(/\s+/g, ' ');
  const id = 'netblock:' + cidr.toLowerCase();
  const label = opts.label || cidr;
  return getOrCreateNode({
    id, type: 'netblock', label, scope: parent.scope, parent, rel: opts.rel || 'in prefix', source: opts.source || null,
    data: {
      cidr, name: opts.name || '', desc: opts.desc || '', asn: opts.asn || '', country: opts.country || '',
      start: opts.start || '', end: opts.end || '', type: opts.type || '', announced: opts.announced,
    },
  });
}
function ensurePort(parent, ip, port, opts = {}){
  if (!parent || !isIp(ip)) return null;
  const p = Number(port); if (!p) return null;
  return getOrCreateNode({
    id: 'port:' + ip + ':' + p, type: 'port', label: String(p), scope: parent.scope, parent, rel: opts.rel || 'port', source: opts.source || null,
    data: {
      port: p, ip, transport: opts.transport || 'tcp', product: opts.product || '', version: opts.version || '', cpe: opts.cpe || '',
    },
  });
}
function cpeName(cpe){
  const p = String(cpe || '').replace(/^cpe:(?:2\.3:)?[\/:]?[aoh]?:?/i, '').split(':').filter(Boolean);
  if (!p.length) return '';
  const tidy = s => String(s || '').replace(/[-_]+/g, ' ').replace(/\s+/g, ' ').trim().replace(/\b[a-z]/g, c => c.toUpperCase());
  const vendor = tidy(p[0]), product = tidy(p[1] || ''), ver = p[2] || '';
  let name = vendor;
  if (product){
    const vl = vendor.toLowerCase(), pl = product.toLowerCase();
    if (pl === vl || vl.includes(pl) || pl.split(' ')[0] === vl.split(' ')[0]) name = product;
    else name = `${vendor} ${product}`;
  }
  return name + (ver && /^[\d.]+$/.test(ver) ? ' ' + ver : '');
}

/* ── TXT detection (SPF providers, site verifications) ──────────────────── */
const SPF_PROVIDERS = [
  [/_spf\.google\.com/, 'Google Workspace'],
  [/spf\.protection\.outlook\.com/, 'Microsoft 365'],
  [/mailgun\.org/, 'Mailgun'], [/sendgrid\.net/, 'SendGrid'], [/amazonses\.com/, 'Amazon SES'],
  [/zendesk\.com/, 'Zendesk'], [/freshdesk\.com|freshemail\.io/, 'Freshdesk'], [/mandrillapp\.com/, 'Mailchimp / Mandrill'],
  [/postmarkapp\.com/, 'Postmark'], [/hubspot\.com/, 'HubSpot'], [/salesforce\.com|pardot/, 'Salesforce'],
  [/mxroute\.com/, 'MXroute'], [/spf\.mailjet\.com/, 'Mailjet'], [/constantcontact\.com/, 'Constant Contact'],
  [/secureserver\.net/, 'GoDaddy Mail'], [/spf\.aol\.com/, 'AOL Mail'], [/spf\.yahoo\.com|yahoodns\.net/, 'Yahoo Mail'],
  [/spf\.microsoft\.com/, 'Microsoft'], [/spf\.icloud\.com/, 'iCloud Mail'], [/spf\.pphosted\.com|ppe-hosted\.com/, 'Proofpoint'],
  [/spf\.mimecast\.com/, 'Mimecast'], [/spf\.barracudanetworks\.com/, 'Barracuda'],
  [/mktomail\.com|marketo/, 'Marketo'], [/spf\.mail\.intercom\.io|intercom/, 'Intercom'],
  [/klaviyo/, 'Klaviyo'], [/brevo|sendinblue/, 'Brevo'], [/sparkpost/, 'SparkPost'],
  [/twilio/, 'Twilio'], [/mailchimp|mcsv\.net/, 'Mailchimp'],
];
const TXT_VERIFICATIONS = [
  [/google-site-verification=/, 'Google Search Console', 'search'],
  [/^(?:ms=ms\d+|ms-domain-verification=)/i, 'Microsoft 365 (verification)', 'identity'],
  [/atlassian-(?:domain|sending)-verification=|atlassian-domain-verification=/, 'Atlassian', 'saas'],
  [/facebook-domain-verification=/, 'Meta Business', 'marketing'],
  [/apple-domain-verification=/, 'Apple Business', 'saas'],
  [/^docusign=/, 'DocuSign', 'saas'],
  [/dropbox-domain-verification=/, 'Dropbox', 'saas'],
  [/zoom[-_](?:domain[-_])?verif(?:ication)?|_verify_|^ZOOM_verify/i, 'Zoom', 'saas'],
  [/shopify-verification=|shopify-site-verification=/, 'Shopify', 'ecommerce'],
  [/stripe-verification=/, 'Stripe', 'payments'],
  [/slack-domain-verification=/, 'Slack', 'saas'],
  [/^notion-domain-verification=/, 'Notion', 'saas'],
  [/^adobe-idp-site-verification=|adobe-sign-verification=/, 'Adobe', 'saas'],
  [/cisco-ci-domain-verification=/, 'Cisco Webex', 'saas'],
  [/canva-site-verification=/, 'Canva', 'saas'],
  [/monday-com-verification=/, 'monday.com', 'saas'],
  [/^miro-domain-verification=/, 'Miro', 'saas'],
  [/^asana-domain-verification=/, 'Asana', 'saas'],
  [/openai-domain-verification=/, 'OpenAI', 'saas'],
  [/onetrust-domain-verification=/, 'OneTrust', 'privacy'],
  [/zapier-domain-verification/, 'Zapier', 'automation'],
  [/citrix-verification/, 'Citrix', 'saas'],
  [/protonmail-verification=/, 'Proton Mail', 'email'],
  [/jetbrains-domain-verification=/, 'JetBrains', 'devtools'],
  [/box-domain-verification=/, 'Box', 'saas'],
  [/wework-site-verification=/, 'WeWork', 'saas'],
  [/anthropic-domain-verification/, 'Anthropic', 'ai'],
  [/cursor-domain-verification/, 'Cursor', 'devtools'],
  [/^drift-domain-verification/, 'Drift', 'marketing'],
  [/^yandex-verification:/, 'Yandex', 'search'],
  [/knowbe4/i, 'KnowBe4', 'security training'],
  [/(?:sophos|crowdstrike|sentinelone)/i, 'Endpoint security', 'security'],
  [/okta(?:-verification)?/i, 'Okta', 'identity'],
  [/duosecurity|duo-verification/i, 'Duo', 'identity'],
  [/mongodb|atlas-site-verification/i, 'MongoDB Atlas', 'database'],
  [/segment\.(?:com|io)/i, 'Segment', 'analytics'],
  [/calendly/i, 'Calendly', 'saas'],
  [/greenhouse|lever\.co|workable/i, 'Recruiting ATS', 'hr'],
  [/qualtrics/i, 'Qualtrics', 'survey'],
];
function detectTxt(hostNode, value, source){
  const v = String(value || '').trim();
  if (!v || !hostNode) return;
  if (/^v=spf1\b/i.test(v)){
    for (const [re, name] of SPF_PROVIDERS){
      if (re.test(v)) addTech(name, hostNode, { cat: 'mail', source: source || 'dns', host: hostNode.host });
    }
    return;
  }
  for (const [re, name, cat] of TXT_VERIFICATIONS){
    if (re.test(v)) addTech(name, hostNode, { cat: cat || 'verification', source: source || 'dns', host: hostNode.host });
  }
}

/* ── DoH answer ingestion (shared by dns, resolver, brute) ─────────────── */
function addCname(hostNode, target, source){
  target = String(target || '').toLowerCase().replace(/\.$/, '');
  if (!hostNode || !normalizeHost(target) || target === hostNode.host) return null;
  if (!Array.isArray(hostNode.cnames)) hostNode.cnames = [];
  addUnique(hostNode.cnames, target);
  addRecord(hostNode.host, 'CNAME', target, { source });
  const hn = ensureHost(target, { source, parent: hostNode, rel: 'CNAME', scope: inScopeHost(target) });
  addHostTech(hostNode, target, source);
  return hn;
}
function ingestDoh(hostNode, host, type, j, source){
  const out = { count: 0, addrs: 0, cnames: [] };
  if (!hostNode) return out;
  if (!Array.isArray(hostNode.ips)) hostNode.ips = [];
  if (!Array.isArray(hostNode.cnames)) hostNode.cnames = [];
  if (!j || !Array.isArray(j.Answer)) return out;
  host = String(host).toLowerCase();
  for (const a of j.Answer){
    const t = Number(a.type); const data = String(a.data ?? '').trim(); const ttl = a.TTL != null ? Number(a.TTL) : null;
    if (!data) continue;
    if (type === 'A' && t === 1 && isIPv4(data)){
      const ip = data.toLowerCase();
      const ipn = ensureIp(ip, { parent: hostNode, rel: 'A', source, scope: hostNode.scope });
      if (ipn){ addUnique(hostNode.ips, ip); addRecord(host, 'A', ip, { source, ttl }); hostNode.resolved = true; out.count++; out.addrs++; }
    } else if (type === 'AAAA' && t === 28 && isIPv6(data)){
      const ip = data.toLowerCase();
      const ipn = ensureIp(ip, { parent: hostNode, rel: 'AAAA', source, scope: hostNode.scope });
      if (ipn){ addUnique(hostNode.ips, ip); addRecord(host, 'AAAA', ip, { source, ttl }); hostNode.resolved = true; out.count++; out.addrs++; }
    } else if (t === 5 && (type === 'CNAME' || type === 'A' || type === 'AAAA')){
      const target = data.toLowerCase().replace(/\.$/, '');
      if (target !== host && normalizeHost(target)){ addCname(hostNode, target, source); out.cnames.push(target); out.count++; }
    } else if (type === 'MX' && t === 15){
      const m = data.match(/^(\d+)\s+(\S+?)\.?$/);
      if (m){
        const mx = normalizeHost(m[2]);
        if (mx){
          ensureMx(hostNode, mx, m[1], source);
          addRecord(host, 'MX', data, { source, ttl });
          const fp = mxFingerprint(mx);
          if (fp) addTech(fp.name, hostNode, { cat: fp.cat, source, host: hostNode.host || host });
          out.count++;
        }
      }
    } else if (type === 'NS' && t === 2){
      const ns = normalizeHost(data);
      if (ns){
        ensureNs(hostNode, ns, source);
        addRecord(host, 'NS', ns, { source, ttl });
        addHostTech(hostNode, ns, source);
        out.count++;
      }
    } else if (type === 'TXT' && t === 16){
      const v = txtValue(data);
      if (v){ addRecord(host, 'TXT', v, { source, ttl }); ensureRr(hostNode, host, 'TXT', v, source, 'TXT'); detectTxt(hostNode, v, source); out.count++; }
    } else if (type === 'SOA' && t === 6){
      addRecord(host, 'SOA', data, { source, ttl }); ensureRr(hostNode, host, 'SOA', data, source, 'SOA'); out.count++;
    } else if (type === 'CAA' && t === 257){
      addRecord(host, 'CAA', data, { source, ttl }); ensureRr(hostNode, host, 'CAA', data, source, 'CAA'); out.count++;
    } else if (type === 'SRV' && t === 33){
      addRecord(host, 'SRV', data, { source, ttl }); ensureRr(hostNode, host, 'SRV', data, source, 'SRV'); out.count++;
    } else if (type === 'DS' && t === 43){
      addRecord(host, 'DS', data, { source, ttl }); ensureRr(hostNode, host, 'DS', data, source, 'DS'); out.count++;
    }
  }
  out.cnames = uniq(out.cnames);
  return out;
}

/* Fast DoH resolver used for enrichment: one A query (DoH includes CNAME
   chain answers), one hop of CNAME follow-up if no address came back. */
async function resolveHostWithDoh(hn, signal){
  const host = hn.host;
  let addrs = 0, okAny = false, cnames = [];
  try {
    const j = await doh(host, 'A', signal);
    okAny = true;
    const x = ingestDoh(hn, host, 'A', j, 'dns');
    addrs += x.addrs; cnames.push(...x.cnames);
  } catch (e){ if (isAbortError(e)) throw e; return { addrs, cnames, okAny }; }
  if (!addrs && cnames.length){
    for (const cn of uniq(cnames).slice(0, 2)){
      if (signal && signal.aborted) break;
      try {
        const j2 = await doh(cn, 'A', signal);
        const y = ingestDoh(hn, host, 'A', j2, 'dns');
        addrs += y.addrs; cnames.push(...y.cnames);
      } catch (e){ if (isAbortError(e)) throw e; }
    }
  }
  cnames = uniq(cnames);
  if (hostIps(hn).length) hn.resolved = true;
  return { addrs, cnames, okAny };
}

/* rank unresolved hostnames: internal-sounding labels first, deep names next,
   common static/CDN aliases last */
const JUICY_LABEL = /^(?:dev|stag|staging|test|uat|qa|preprod|demo|sandbox|internal|intranet|corp|admin|adm|manage|portal|vpn|remote|citrix|rdp|ssh|jump|bastion|git|gitlab|jenkins|ci|build|beta|jira|confluence|wiki|nexus|artifact|sonar|grafana|kibana|elastic|prometheus|docker|registry|k8s|kubernetes|db|database|mysql|postgres|mongo|redis|backup|old|legacy|api|app|auth|sso|login|mail|webmail|owa|exchange|autodiscover|ftp|sftp|files|upload|stage\d*|web\d*|host\d*|node\d*)$/i;
function subScore(host){
  const label = String(host || '').split('.')[0];
  let s = 0;
  if (JUICY_LABEL.test(label)) s += 100;
  if (String(host).split('.').length > 3) s += 12;
  s += Math.max(0, 24 - label.length);
  if (/^(?:www|m|cdn|static|assets|img|images|media)$/i.test(label)) s -= 40;
  return s;
}
/* hosts confirmed by a name-specific source outrank bulk-dataset names
   (subdomain.center returns hundreds of unverified labels) */
function enrichRank(n){
  const srcs = Array.isArray(n.sources) ? n.sources : [];
  const trusted = srcs.some(s => s !== 'subdomaincenter' && s !== 'lookalike' && s !== 'otx');
  return subScore(n.host) + (trusted ? 40 : -60);
}
async function enrichHosts(ctx){
  const host = ctx.host; if (!host) return;
  const ENRICH_LIMIT = 60;
  const candidates = [];
  for (const n of state.nodes.values()){
    if (!isHostNode(n) || n === ctx.root) continue;
    if (!(n.host === host || n.host.endsWith('.' + host))) continue;
    if (!inScopeHost(n.host) || n.scope === false) continue;
    if (isHostResolved(n) || n.data._tried) continue;
    candidates.push(n);
  }
  candidates.sort((a, b) => enrichRank(b) - enrichRank(a) || a.host.localeCompare(b.host));
  const list = candidates.slice(0, ENRICH_LIMIT);
  if (!list.length) return;
  const tried = new Set();
  let ok = 0, resolved = 0, newIps = 0, dangling = 0;
  const probeOne = async n => {
    if (tried.has(n.id)) return; tried.add(n.id);
    n.data._tried = true;
    try {
      const r = await resolveHostWithDoh(n, ctx.signal);
      if (r.okAny) ok++;
      if (r.addrs || hostIps(n).length){ resolved++; newIps += r.addrs; return; }
      if (r.cnames.length){
        const cn = r.cnames[0];
        const svc = takeoverService(cn);
        dangling++;
        if (svc){
          addFinding({
            severity: 'high',
            title: `Possible subdomain takeover: ${n.host}`,
            detail: `CNAME points to ${cn} (${svc}) but no A/AAAA address is returned. Verify the target is unclaimed before reporting.`,
            asset: n.host, parentNode: n, source: 'dns', key: 'takeover|' + n.host,
          });
        } else {
          addFinding({
            severity: 'low', title: 'Dangling CNAME',
            detail: `${n.host} → ${cn} does not resolve.`,
            asset: n.host, parentNode: n, source: 'dns', key: 'dangling|' + n.host,
          });
        }
      }
    } catch (e){ if (isAbortError(e)) throw e; }
  };
  for (let i = 0; i < list.length; i += 12){
    if (ctx.signal.aborted) return;
    await Promise.allSettled(list.slice(i, i + 12).map(probeOne));
  }
  if (ctx.signal.aborted) return;
  if (resolved || dangling){
    log(resolved ? 'hit' : 'warn', 'dns', `resolved ${resolved}/${list.length} hostname${list.length === 1 ? '' : 's'} (${newIps} address record${newIps === 1 ? '' : 's'})${dangling ? ` · ${dangling} dangling CNAME${dangling === 1 ? '' : 's'}` : ''}`);
  } else if (ok){
    log('info', 'dns', `probed ${list.length} hostname${list.length === 1 ? '' : 's'} — none resolved to an address`);
  }
}

function collectTargetIps(ctx, limit = 8, ipv4Only = false){
  const set = [];
  const push = ip => {
    ip = String(ip || '').toLowerCase();
    if (!isIp(ip) || (ipv4Only && ip.includes(':')) || set.includes(ip)) return;
    set.push(ip);
  };
  if (ctx.kind === 'ip'){ push(ctx.target.ip); return set.slice(0, limit); }
  for (const ip of hostIps(ctx.root)) push(ip);
  for (const n of state.nodes.values()){
    if (!isHostNode(n) || n === ctx.root || !inScopeHost(n.host)) continue;
    if (!(n.host === ctx.host || n.host.endsWith('.' + ctx.host))) continue;
    for (const ip of hostIps(n)) push(ip);
  }
  return set.slice(0, limit);
}

/* ════════════════════════════ SOURCES ════════════════════════════════════ */

/* ── DNS records (dns.google DoH) ───────────────────────────────────────── */
async function srcDns(ctx){
  if (ctx.kind !== 'host') return;
  const host = ctx.host, root = ctx.root;
  const types = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA', 'CAA', 'DS'];
  const results = await Promise.all(types.map(async ty => {
    try { return { ty, j: await doh(host, ty, ctx.signal) }; }
    catch (e){ if (isAbortError(e)) throw e; return { ty, err: e }; }
  }));
  const errs = results.filter(r => r.err);
  if (errs.length === results.length) throw errs[0].err;
  let count = 0; const seen = new Set();
  let hasDs = false;
  for (const r of results){
    if (!r.j) continue;
    const x = ingestDoh(root, host, r.ty, r.j, 'dns');
    count += x.count; if (x.count) seen.add(r.ty);
    if (r.ty === 'DS' && x.count) hasDs = true;
  }
  root.data.dnssec = hasDs;
  if (errs.length) log('warn', 'dns', `${host} — ${errs.length} lookup(s) failed (${trunc(cleanErr(errs[0].err), 70)})`);
  if (count) log('hit', 'dns', `${host} — ${count} record${count === 1 ? '' : 's'} across ${seen.size} type${seen.size === 1 ? '' : 's'}`);
  else if (!errs.length) log('info', 'dns', `${host} — no DNS records returned`);

  if (ctx.isApex){
    if (!hasDs && !errs.some(r => r.ty === 'DS')){
      addFinding({ severity: 'info', title: 'DNSSEC not signed', detail: 'No DS record is published at the parent zone.', asset: host, parentNode: root, source: 'dns', key: 'dnssec|' + host });
    }
    /* wildcard check: a random label that resolves means brute forcing is noisy */
    if (!root.data.wildcard){
      const rnd = 'rr' + Math.random().toString(36).slice(2, 10) + '.' + host;
      try {
        const j = await doh(rnd, 'A', ctx.signal);
        if (j && Array.isArray(j.Answer) && j.Answer.some(a => a.type === 1 || a.type === 5)){
          root.data.wildcard = true;
          addFinding({ severity: 'info', title: 'Wildcard DNS', detail: 'Any name under this domain resolves, so guessed hostnames are not reliable.', asset: host, parentNode: root, source: 'dns', key: 'wildcard|' + host });
        }
      } catch (e){ if (isAbortError(e)) throw e; }
    }
  }
}

/* ── RDAP registry ──────────────────────────────────────────────────────── */
async function srcRdap(ctx){
  if (ctx.kind !== 'host' || !ctx.isApex) return;
  const host = ctx.host;
  let base = '';
  try { base = await getRdapBase(host.split('.').pop(), ctx.signal); } catch (e){ if (isAbortError(e)) throw e; }
  const candidates = [];
  if (base) candidates.push(base.replace(/\/+$/, '') + '/domain/' + encodeURIComponent(host));
  candidates.push('https://rdap.org/domain/' + encodeURIComponent(host));
  let j = null, lastErr = null;
  for (const url of candidates){
    try {
      const data = await getJSON(url, { lane: 'api', timeout: 15000, signal: ctx.signal }, 'RDAP');
      if (data && (data.ldhName || data.handle || data.events || data.entities)){ j = data; break; }
    } catch (e){ if (isAbortError(e)) throw e; lastErr = e; }
  }
  if (!j) throw lastErr || new Error('no RDAP record found');

  const contacts = rdapContacts(j);
  const info = {};
  if (j.handle) info.rdapHandle = j.handle;
  if (contacts.registrar){ info.registrar = contacts.registrar; ensureOrg(ctx.root, contacts.registrar, 'registrar', 'rdap'); }
  if (contacts.registrant && contacts.registrant.toLowerCase() !== (contacts.registrar || '').toLowerCase()){
    info.registrant = contacts.registrant; ensureOrg(ctx.root, contacts.registrant, 'registrant', 'rdap');
  }
  const reg = rdapEventDate(j, 'registration'); if (reg) info.registered = reg;
  const exp = rdapEventDate(j, 'expiration'); if (exp) info.expires = exp;
  const upd = rdapEventDate(j, 'last changed'); if (upd) info.updated = upd;
  if (Array.isArray(j.status) && j.status.length) info.registryStatus = j.status.join(', ');
  if (contacts.abuseEmail){ info.abuseEmail = contacts.abuseEmail; ensureEmail(ctx.root, contacts.abuseEmail, 'abuse', 'rdap'); }
  for (const em of contacts.emails.filter(e => e !== contacts.abuseEmail).slice(0, 3)) ensureEmail(ctx.root, em, 'contact', 'rdap');
  if (Array.isArray(j.nameservers)){
    for (const ns of j.nameservers.slice(0, 8)){
      const h = normalizeHost(ns && (ns.ldhName || ns.unicodeName) || '');
      if (h){ ensureNs(ctx.root, h, 'rdap'); addHostTech(ctx.root, h, 'rdap'); addRecord(host, 'NS', h, { source: 'rdap' }); }
    }
  }
  Object.assign(ctx.root.data, info);

  const expDays = daysUntil(info.expires);
  if (expDays != null && expDays >= 0 && expDays <= 30){
    addFinding({ severity: 'medium', title: `Domain expires in ${expDays} day${expDays === 1 ? '' : 's'}`, detail: `${host} expires ${info.expires} per RDAP.`, asset: host, parentNode: ctx.root, source: 'rdap', key: 'expiry|' + host });
  } else if (expDays != null && expDays < 0){
    addFinding({ severity: 'low', title: 'RDAP expiry date has passed', detail: `${host} RDAP expiry ${info.expires}; registry grace periods vary.`, asset: host, parentNode: ctx.root, source: 'rdap', key: 'expiry|' + host });
  }
  const bad = (j.status || []).find(s => /pending delete|redemption period|client hold|server hold/i.test(String(s)));
  if (bad) addFinding({ severity: 'high', title: `Registry status: ${bad}`, detail: `RDAP lists ${host} with status “${bad}”.`, asset: host, parentNode: ctx.root, source: 'rdap', key: 'status|' + host });
  if (info.registryStatus && !/transfer\s*prohibited/i.test(info.registryStatus)){
    addFinding({ severity: 'low', title: 'No registrar transfer lock', detail: `Registry status: ${info.registryStatus}`, asset: host, parentNode: ctx.root, source: 'rdap', key: 'transferlock|' + host });
  }

  const bits = [contacts.registrar && 'via ' + contacts.registrar, info.registered && 'registered ' + info.registered, info.expires && 'expires ' + info.expires].filter(Boolean);
  log('hit', 'rdap', `${host} — ${bits.join(', ') || 'registry record found'}`);
}

/* ── Whois (HackerTarget) ───────────────────────────────────────────────── */
async function srcWhois(ctx){
  if (ctx.kind !== 'host' || !ctx.isApex) return;
  const host = ctx.host;
  const txt = await htGet('whois', host, ctx.signal);
  if (/^(no match|not found|no records? found|no data)/i.test(txt.trim()) || /no match for/i.test(txt)){ log('info', 'whois', `${host} — no whois data`); return; }
  const w = parseWhoisText(txt);
  const raw = trunc(txt.replace(/\r/g, ''), 1400);
  ctx.root.data.whois = { registrar: w.registrar, registrant: w.registrant, created: w.created, expires: w.expires, updated: w.updated, nameservers: w.nameservers, statuses: w.statuses, emails: w.emails, raw };
  if (w.registrar && !ctx.root.data.registrar){ ctx.root.data.registrar = w.registrar; }
  if (w.created && !ctx.root.data.registered) ctx.root.data.registered = w.created;
  if (w.expires && !ctx.root.data.expires) ctx.root.data.expires = String(w.expires).slice(0, 24);
  if (w.registrar) ensureOrg(ctx.root, w.registrar, 'registrar', 'whois');
  if (w.registrant && w.registrant.toLowerCase() !== w.registrar.toLowerCase()) ensureOrg(ctx.root, w.registrant, 'registrant', 'whois');
  for (const ns of w.nameservers.slice(0, 8)){ ensureNs(ctx.root, ns, 'whois'); addHostTech(ctx.root, ns, 'whois'); addRecord(host, 'NS', ns, { source: 'whois' }); }
  for (const em of w.emails.slice(0, 4)) ensureEmail(ctx.root, em, /abuse/i.test(em) ? 'abuse' : 'contact', 'whois');
  const expDays = daysUntil(w.expires);
  if (expDays != null && expDays >= 0 && expDays <= 30 && !state.findingKeys.has('expiry|' + host)){
    addFinding({ severity: 'medium', title: `Domain expires in ${expDays} day${expDays === 1 ? '' : 's'}`, detail: `${host} expires ${w.expires} per whois.`, asset: host, parentNode: ctx.root, source: 'whois', key: 'expiry|' + host });
  }
  const bits = [w.registrar && 'registrar ' + w.registrar, w.expires && 'expires ' + trunc(String(w.expires), 24), w.nameservers.length && w.nameservers.length + ' NS'].filter(Boolean);
  log('hit', 'whois', `${host} — ${bits.join(', ') || 'raw record stored'}`);
}

/* ── Certificate Transparency ───────────────────────────────────────────── */
function ctIssuerLabel(issuer, issuerFull){
  let s = String(issuer || issuerFull || '').trim();
  if (!s) return '';
  if (/[A-Za-z]+=/.test(s)){
    const o = s.match(/(?:^|,\s*)O=([^,]+)/i), cn = s.match(/(?:^|,\s*)CN=([^,]+)/i);
    if (o) return o[1].trim();
    if (cn) return cn[1].trim();
  }
  return s;
}
function ingestCtEntries(host, root, entries, source, signal){
  const names = new Map(); const issuers = new Map(); let certs = 0;
  for (const e of entries){
    if (signal && signal.aborted) break;
    certs++;
    for (const raw of (e.names || [])){
      const name = String(raw || '').trim().toLowerCase().replace(/^\*\./, '').replace(/^\./, '').replace(/\.$/, '');
      if (!name || !isValidHost(name)) continue;
      if (!(name === host || name.endsWith('.' + host))) continue; // stay inside the queried subtree
      names.set(name, (names.get(name) || 0) + 1);
    }
    const label = ctIssuerLabel(e.issuer, e.issuerFull);
    if (label){
      const iz = issuers.get(label) || { count: 0, latest: '', full: '' };
      iz.count++;
      if (e.notAfter && String(e.notAfter) > iz.latest) iz.latest = String(e.notAfter);
      if (!iz.full) iz.full = e.issuerFull || e.issuer || label;
      issuers.set(label, iz);
    }
  }
  let newHosts = 0;
  for (const name of names.keys()){
    if (newHosts >= 200) break;
    if (!(name === host || name.endsWith('.' + host))) continue;
    if (!inScopeHost(name)) continue;
    const existed = state.nodes.has('host:' + name);
    ensureHost(name, { source, parent: root, rel: 'CT', scope: true });
    if (!existed) newHosts++;
  }
  for (const [label, iz] of issuers){
    ensureCertIssuer(root, label, iz.full, source, {
      count: iz.count, latest: iz.latest ? iz.latest.slice(0, 10) : '', samples: Array.from(names.keys()).slice(0, 5),
    });
  }
  return { newHosts, totalNames: names.size, certs, issuers: Array.from(issuers.keys()) };
}
async function srcCt(ctx){
  if (ctx.kind !== 'host') return;
  const host = ctx.host; const key = providerKey('certspotter');
  const url = 'https://api.certspotter.com/v1/issuances?domain=' + encodeURIComponent(host) + '&include_subdomains=true&expand=dns_names&expand=issuer';
  const res = await fetchRaw(url, { headers: key ? { Authorization: 'Bearer ' + key } : {}, lane: 'api', timeout: 30000, signal: ctx.signal });
  if (res.status === 429) throw new Error('CertSpotter rate limit reached (10/hour without a key) — add a CertSpotter key');
  if (!res.ok) throw new Error('CertSpotter returned HTTP ' + res.status);
  let arr; try { arr = JSON.parse(res.text); } catch (e){ throw new Error('CertSpotter returned non-JSON'); }
  if (!Array.isArray(arr)) throw new Error('unexpected CertSpotter response');
  if (!arr.length){ log('info', 'ct', `${host} — no certificates found`); return; }
  const entries = arr.slice(0, 400).map(e => ({
    names: Array.isArray(e.dns_names) ? e.dns_names : [],
    issuer: (e.issuer && (e.issuer.friendly_name || e.issuer.name)) || '',
    issuerFull: (e.issuer && e.issuer.name) || '',
    notBefore: e.not_before || '', notAfter: e.not_after || '',
  }));
  const r = ingestCtEntries(host, ctx.root, entries, 'ct', ctx.signal);
  log('hit', 'ct', `${host} — ${arr.length} certificate${arr.length === 1 ? '' : 's'}, ${r.newHosts} new hostname${r.newHosts === 1 ? '' : 's'}${r.issuers.length ? ' · ' + r.issuers.slice(0, 3).join(', ') : ''}${res.remaining ? ' · ' + res.remaining + ' CT calls left' : ''}`);
}
async function srcCrtSh(ctx){
  if (ctx.kind !== 'host') return;
  const host = ctx.host;
  const url = 'https://crt.sh/?q=' + encodeURIComponent('%.' + host) + '&output=json&exclude=expired';
  // crt.sh sends no CORS headers and is often overloaded — always go through the local proxy
  const res = await fetchRaw(url, { useProxy: true, lane: 'proxy', timeout: 40000, signal: ctx.signal });
  if (res.status === 404){ log('info', 'crtsh', `${host} — no certificates found`); return; }
  if (!res.ok) throw new Error('crt.sh returned HTTP ' + res.status);
  let arr; try { arr = JSON.parse(res.text); } catch (e){ throw new Error('crt.sh returned non-JSON (often overloaded — try again later)'); }
  if (!Array.isArray(arr)) throw new Error('unexpected crt.sh response');
  if (!arr.length){ log('info', 'crtsh', `${host} — no certificates found`); return; }
  const entries = arr.slice(0, 500).map(e => ({
    names: String(e.name_value || '').split(/\n+/),
    issuer: e.issuer_name || '', issuerFull: e.issuer_name || '',
    notBefore: e.not_before || '', notAfter: e.not_after || '',
  }));
  const r = ingestCtEntries(host, ctx.root, entries, 'crtsh', ctx.signal);
  log('hit', 'crtsh', `${host} — ${arr.length} certificate row${arr.length === 1 ? '' : 's'}, ${r.newHosts} new hostname${r.newHosts === 1 ? '' : 's'}${r.issuers.length ? ' · ' + r.issuers.slice(0, 3).join(', ') : ''}`);
}

/* ── HackerTarget host search ───────────────────────────────────────────── */
async function srcHostsearch(ctx){
  if (ctx.kind !== 'host') return;
  const host = ctx.host;
  const txt = await htGet('hostsearch', host, ctx.signal);
  if (htNoRecords(txt)){ log('info', 'hostsearch', `${host} — no host records found`); return; }
  let rows = 0, newHosts = 0, ips = 0;
  for (const line of txt.split(/\r?\n/)){
    if (ctx.signal.aborted) return;
    const parts = line.trim().split(',');
    if (parts.length < 2) continue;
    const h = normalizeHost(parts[0]); const ip = parts[1].trim().toLowerCase();
    if (!h || !isIp(ip)) continue;
    if (!(h === host || h.endsWith('.' + host))) continue;
    if (!inScopeHost(h)) continue;
    const existed = state.nodes.has('host:' + h);
    const hn = ensureHost(h, { source: 'hostsearch', parent: ctx.root, rel: 'host', scope: true });
    if (!existed) newHosts++;
    const ipn = ensureIp(ip, { parent: hn, rel: 'A', source: 'hostsearch', scope: hn.scope });
    if (ipn){ addUnique(hn.ips, ip); hn.resolved = true; addRecord(h, 'A', ip, { source: 'hostsearch' }); ips++; }
    rows++;
    if (rows >= 250) break;
  }
  log(rows ? 'hit' : 'info', 'hostsearch', `${host} — ${rows} host/IP pair${rows === 1 ? '' : 's'} (${newHosts} new host${newHosts === 1 ? '' : 's'}${ips ? ', ' + ips + ' address records' : ''})`);
}

/* ── Mail & service DNS ─────────────────────────────────────────────────── */
const DKIM_SELECTORS = {
  default: '', google: 'Google Workspace', selector1: 'Microsoft 365', selector2: 'Microsoft 365',
  k1: 'Mailchimp or Mandrill', k2: 'Mailchimp', s1: 'SendGrid or Zoho', s2: 'SendGrid or Zoho',
  mandrill: 'Mandrill', sendgrid: 'SendGrid', mailjet: 'Mailjet', zoho: 'Zoho Mail',
  dkim: '', mail: '', smtp: '', protonmail: 'Proton Mail', sig1: 'Amazon SES', pic: 'Proofpoint',
  scph0819: 'SparkPost', everlytickey1: 'Everlytic', hs1: 'HubSpot', mxvault: 'MXGuarddog',
  fd: 'Freshdesk', pm: 'Postmark', cm: 'Campaign Monitor',
};
const SRV_SERVICES = {
  '_autodiscover._tcp': 'Exchange autodiscover', '_sip._tcp': 'SIP', '_sip._tls': 'SIP / Teams',
  '_sipfederationtls._tcp': 'Skype/Teams federation', '_ldap._tcp': 'LDAP (Active Directory)',
  '_kerberos._tcp': 'Kerberos (Active Directory)', '_caldav._tcp': 'CalDAV',
  '_xmpp-client._tcp': 'XMPP', '_imaps._tcp': 'IMAPS', '_submission._tcp': 'SMTP submission',
  '_vlmcs._tcp': 'KMS activation', '_minecraft._tcp': 'Minecraft',
};
async function srcMail(ctx){
  if (ctx.kind !== 'host') return;
  const host = ctx.host, root = ctx.root;
  const queries = [
    { name: host, type: 'TXT', kind: 'spf' },
    { name: '_dmarc.' + host, type: 'TXT', kind: 'dmarc' },
    { name: '_mta-sts.' + host, type: 'TXT', kind: 'mta-sts' },
    { name: 'default._bimi.' + host, type: 'TXT', kind: 'bimi' },
    { name: '_smtp._tls.' + host, type: 'TXT', kind: 'tlsrpt' },
  ];
  for (const sel of Object.keys(DKIM_SELECTORS)) queries.push({ name: sel + '._domainkey.' + host, type: 'TXT', kind: 'dkim', sel });
  for (const [prefix, label] of Object.entries(SRV_SERVICES)) queries.push({ name: prefix + '.' + host, type: 'SRV', kind: 'srv', srvLabel: label });

  const results = await Promise.all(queries.map(async q => {
    try { return { ...q, j: await doh(q.name, q.type, ctx.signal) }; }
    catch (e){ if (isAbortError(e)) throw e; return { ...q, err: e }; }
  }));
  if (results.every(r => r.err)) throw results[0].err;

  const found = { dmarc: '', spf: '', dkim: 0, mtaSts: 0, bimi: 0, srv: 0 };
  const erroredKinds = new Set(results.filter(r => r.err).map(r => r.kind));
  let count = 0;
  for (const r of results){
    if (!r.j || !Array.isArray(r.j.Answer)) continue;
    for (const a of r.j.Answer){
      const data = String(a.data ?? '').trim(); if (!data) continue;
      if (a.type === 16){
        const v = txtValue(data);
        if (r.kind === 'spf'){
          if (/^v=spf1\b/i.test(v)){
            found.spf = v; addRecord(host, 'TXT', v, { source: 'mail' }); detectTxt(root, v, 'mail'); count++;
          } else if (v){ detectTxt(root, v, 'mail'); }
          continue;
        }
        if (r.kind === 'dmarc' && /^v=DMARC1/i.test(v)){
          const pol = (v.match(/p=([a-z]+)/i) || [])[1] || '';
          found.dmarc = v; ensureRr(root, r.name, 'TXT', v, 'mail', 'DMARC', 'DMARC' + (pol ? ' p=' + pol.toLowerCase() : '')); addRecord(r.name, 'TXT', v, { source: 'mail' }); count++;
          if (pol.toLowerCase() === 'none') addFinding({ severity: 'info', title: 'DMARC policy is p=none', detail: `${host} publishes DMARC with p=none (monitor only).`, asset: host, parentNode: root, source: 'mail', key: 'dmarc-none|' + host });
          continue;
        }
        if (r.kind === 'mta-sts' && /^v=STSv1/i.test(v)){ found.mtaSts++; ensureRr(root, r.name, 'TXT', v, 'mail', 'mail', 'MTA-STS'); addRecord(r.name, 'TXT', v, { source: 'mail' }); count++; continue; }
        if (r.kind === 'bimi' && /^v=BIMI1/i.test(v)){ found.bimi++; ensureRr(root, r.name, 'TXT', v, 'mail', 'mail', 'BIMI'); addRecord(r.name, 'TXT', v, { source: 'mail' }); count++; continue; }
        if (r.kind === 'tlsrpt' && /^v=TLSRPTv1/i.test(v)){ ensureRr(root, r.name, 'TXT', v, 'mail', 'mail', 'TLS-RPT'); addRecord(r.name, 'TXT', v, { source: 'mail' }); count++; continue; }
        if (r.kind === 'dkim' && /(?:^|[;\s])p=[A-Za-z0-9+/]{16,}/i.test(v)){
          found.dkim++;
          ensureRr(root, r.name, 'TXT', v, 'mail', 'DKIM', 'DKIM · ' + r.sel); addRecord(r.name, 'TXT', v, { source: 'mail' }); count++;
          const vendor = DKIM_SELECTORS[r.sel];
          if (vendor) addTech(vendor, root, { cat: 'email', source: 'mail', host });
          continue;
        }
      } else if (a.type === 33 && r.kind === 'srv'){
        found.srv++;
        const parts = data.split(/\s+/); const port = parts[2] || ''; const target = normalizeHost(parts[3] || '');
        ensureRr(root, r.name, 'SRV', data, 'mail', 'SRV', 'SRV · ' + (r.srvLabel || r.name.split('.')[0])); addRecord(r.name, 'SRV', data, { source: 'mail' }); count++;
        if (target){
          ensureHost(target, { source: 'mail', parent: root, rel: 'SRV', scope: inScopeHost(target) });
          addHostTech(root, target, 'mail');
        }
        if (r.srvLabel && /Active Directory|Exchange/i.test(r.srvLabel)){
          addFinding({
            severity: 'low', title: `${r.srvLabel} published in DNS`,
            detail: `${r.name} points at ${parts[3] || '?'}${port ? ':' + port : ''}. On-premises infrastructure is reachable from public DNS.`,
            asset: host, parentNode: root, source: 'mail', key: 'srv-ad|' + host + '|' + r.name,
          });
        }
      }
    }
  }
  if (ctx.isApex){
    if (!found.dmarc && !erroredKinds.has('dmarc')) addFinding({ severity: 'low', title: 'No DMARC record', detail: `${host} has no DMARC TXT record at _dmarc.${host}.`, asset: host, parentNode: root, source: 'mail', key: 'nodmarc|' + host });
    if (!found.spf && !erroredKinds.has('spf')) addFinding({ severity: 'info', title: 'No SPF record', detail: `${host} publishes no v=spf1 TXT record.`, asset: host, parentNode: root, source: 'mail', key: 'nospf|' + host });
  }
  const bits = [];
  if (found.dmarc) bits.push('DMARC p=' + ((found.dmarc.match(/p=([a-z]+)/i) || [])[1] || '?').toLowerCase());
  if (found.spf) bits.push('SPF'); if (found.dkim) bits.push('DKIM ×' + found.dkim);
  if (found.mtaSts) bits.push('MTA-STS'); if (found.bimi) bits.push('BIMI'); if (found.srv) bits.push('SRV ×' + found.srv);
  if (count || bits.length) log('hit', 'mail', `${host} — ${bits.join(', ') || count + ' record(s)'}`);
  else log('info', 'mail', `${host} — no mail/service records found`);
}

/* ── Have I Been Pwned (domain breaches) ────────────────────────────────── */
async function srcHibp(ctx){
  if (ctx.kind !== 'host' || !ctx.isApex) return;
  const host = ctx.host;
  const j = await getJSON('https://haveibeenpwned.com/api/v3/breaches?domain=' + encodeURIComponent(host), { lane: 'api', timeout: 15000, signal: ctx.signal }, 'HIBP');
  if (!Array.isArray(j)) throw new Error('unexpected HIBP response');
  if (!j.length){ log('info', 'hibp', `${host} — no breaches naming this domain`); return; }
  let accounts = 0, worst = false;
  for (const b of j.slice(0, 30)){
    const name = String(b.Name || b.Title || 'Breach');
    const id = 'breach:' + name.toLowerCase().replace(/[^a-z0-9]+/g, '-');
    getOrCreateNode({
      id, type: 'breach', label: name, scope: ctx.root.scope, parent: ctx.root, rel: 'breach', source: 'hibp',
      data: {
        name, title: String(b.Title || name), domain: b.Domain || '', breachDate: String(b.BreachDate || ''),
        addedDate: String(b.AddedDate || ''), pwnCount: Number(b.PwnCount || 0),
        dataClasses: Array.isArray(b.DataClasses) ? b.DataClasses : [], description: trunc(stripHtml(b.Description || ''), 500),
        verified: !!b.IsVerified,
      },
    });
    accounts += Number(b.PwnCount || 0);
    if ((b.DataClasses || []).some(d => /password/i.test(String(d)))) worst = true;
  }
  addFinding({
    severity: worst ? 'medium' : 'low', title: `${j.length} known breach${j.length > 1 ? 'es' : ''}`,
    detail: `${fmtNum(accounts)} accounts exposed in total${worst ? ', including passwords' : ''}. Credential stuffing against this domain is realistic.`,
    asset: host, parentNode: ctx.root, source: 'hibp', key: 'hibp|' + host,
  });
  log('hit', 'hibp', `${host} — ${j.length} breach${j.length === 1 ? '' : 'es'} naming the domain (${fmtNum(accounts)} accounts)`);
}

/* ── Name guessing (common hostnames over DoH) ──────────────────────────── */
const BRUTE_WORDS = `www mail remote blog webmail server ns1 ns2 smtp secure vpn admin portal api dev staging test
qa uat prod preprod demo sandbox internal intranet corp beta app apps mobile m shop store support help
docs doc wiki status monitor stats grafana kibana elastic prometheus jenkins ci cd build git gitlab
bitbucket jira confluence nexus artifactory sonar vault consul k8s kubernetes rancher docker registry
db database mysql postgres mongo redis backup bak old legacy archive files file ftp sftp s3 storage
cdn static assets img images media video download uploads auth sso login signin idp oauth identity
account accounts user users customer client partner vendor crm erp hr payroll finance billing pay
payment checkout cart order invoice email exchange owa autodiscover lync teams sip voip pbx phone
print printer cam camera iot sensor gw gateway router switch fw firewall proxy lb edge origin new
old2 v1 v2 api1 api2 apiv1 apiv2 graphql rest soap ws socket mq kafka rabbit queue worker cron batch
report reports analytics data warehouse dw lake ml ai labs research sales marketing events training
learn academy careers jobs press news investor legal privacy security secops soc noc it helpdesk
servicedesk ticket crm2 stage1 stage2 web web1 web2 host1 host2 node1 node2 cluster master slave`.split(/\s+/);
async function srcBrute(ctx){
  if (ctx.kind !== 'host') return;
  const host = ctx.host, root = ctx.root;
  if (root.data.wildcard){ log('warn', 'brute', `${host} — skipped, wildcard DNS makes every guess look alive`); return; }
  const words = uniq(BRUTE_WORDS);
  let hits = 0, newHosts = 0, ips = 0, known = 0;
  const probe = async w => {
    const name = w + '.' + host;
    if (state.nodes.has('host:' + name)){ known++; return; }
    try {
      const j = await doh(name, 'A', ctx.signal);
      const ans = (j && Array.isArray(j.Answer) ? j.Answer : []).filter(a => a.type === 1 || a.type === 5 || a.type === 28);
      if (!ans.length) return;
      const existed = state.nodes.has('host:' + name);
      const hn = ensureHost(name, { source: 'brute', parent: root, rel: 'brute', scope: true });
      const r = ingestDoh(hn, name, 'A', j, 'brute');
      if (!existed) newHosts++;
      hits++; ips += r.addrs;
    } catch (e){ if (isAbortError(e)) throw e; }
  };
  for (let i = 0; i < words.length; i += 24){
    if (ctx.signal.aborted) return;
    await Promise.allSettled(words.slice(i, i + 24).map(probe));
  }
  if (ctx.signal.aborted) return;
  log(hits ? 'hit' : 'info', 'brute', `${host} — ${hits} guessed hostname${hits === 1 ? '' : 's'} resolved (${newHosts} new of ${words.length - known} guesses${known ? ', ' + known + ' already known' : ''}${ips ? ', ' + ips + ' address record' + (ips === 1 ? '' : 's') : ''})`);
}

/* ── Wayback CDX (needs proxy) ──────────────────────────────────────────── */
async function srcWayback(ctx){
  if (ctx.kind !== 'host') return;
  const host = ctx.host;
  const url = 'https://web.archive.org/cdx/search/cdx?url=' + encodeURIComponent('*.' + host) + '&output=json&collapse=urlkey&fl=original,timestamp,statuscode,mimetype&filter=statuscode:200&limit=80';
  const res = await fetchRaw(url, { useProxy: true, lane: 'proxy', timeout: 22000, signal: ctx.signal });
  if (res.status === 429) throw new Error('Wayback rate limit (HTTP 429)');
  if (!res.ok) throw new Error('Wayback returned HTTP ' + res.status);
  const text = res.text.trim();
  if (!text){ log('info', 'wayback', `${host} — no archived URLs returned`); return; }
  if (text.startsWith('<')) throw new Error('Wayback is temporarily unavailable (returned HTML)');
  let rows; try { rows = JSON.parse(text); } catch (e){ throw new Error('Wayback returned non-JSON'); }
  if (!Array.isArray(rows) || rows.length <= 1){ log('info', 'wayback', `${host} — no archived URLs returned`); return; }
  const seenHosts = new Set(); let urls = 0;
  for (const row of rows.slice(1)){
    if (ctx.signal.aborted) return;
    if (urls >= 50) break;
    const [original, timestamp, status, mime] = row;
    let u; try { u = new URL(original); } catch (e){ continue; }
    const h = normalizeHost(u.hostname); if (!h) continue;
    if (!(h === host || h.endsWith('.' + host)) || !inScopeHost(h)) continue;
    const hn = ensureHost(h, { source: 'wayback', parent: ctx.root, rel: 'archive', scope: true });
    seenHosts.add(h);
    if (ensureUrl(hn, original, { source: 'wayback', status, timestamp, mime })) urls++;
  }
  log(urls ? 'hit' : 'info', 'wayback', `${host} — ${urls} archived URL${urls === 1 ? '' : 's'} across ${seenHosts.size} hostname${seenHosts.size === 1 ? '' : 's'}`);
}

/* ── urlscan.io search (needs proxy) ────────────────────────────────────── */
async function srcUrlscan(ctx){
  if (ctx.kind !== 'host') return;
  const host = ctx.host; const key = providerKey('urlscan');
  const url = 'https://urlscan.io/api/v1/search/?q=' + encodeURIComponent('domain:' + host) + '&size=100';
  const res = await fetchRaw(url, { headers: key ? { 'API-Key': key } : {}, useProxy: true, lane: 'proxy', timeout: 25000, signal: ctx.signal });
  if (res.status === 429) throw new Error('urlscan rate limit (HTTP 429) — add a urlscan API key');
  if (!res.ok) throw new Error('urlscan returned HTTP ' + res.status);
  let j; try { j = JSON.parse(res.text); } catch (e){ throw new Error('urlscan returned non-JSON'); }
  const results = Array.isArray(j.results) ? j.results : [];
  if (!results.length){ log('info', 'urlscan', `${host} — no urlscan observations`); return; }
  let obs = 0, newHosts = 0, urls = 0; const ips = new Set(); const seenHosts = new Set();
  for (const r of results.slice(0, 100)){
    if (ctx.signal.aborted) return;
    const page = r.page || {}, task = r.task || {};
    const dom = normalizeHost(page.domain || '');
    if (!dom || !(dom === host || dom.endsWith('.' + host)) || !inScopeHost(dom)) continue;
    const existed = state.nodes.has('host:' + dom);
    const hn = ensureHost(dom, { source: 'urlscan', parent: ctx.root, rel: 'observed', scope: true });
    if (!existed) newHosts++;
    if (!seenHosts.has(dom)){ seenHosts.add(dom); obs++; }
    let ipn = null;
    if (isIp(page.ip)){
      ipn = ensureIp(page.ip, { parent: hn, rel: 'observed', source: 'urlscan', scope: hn.scope });
      if (ipn){
        addUnique(hn.ips, String(page.ip).toLowerCase());
        addUnique(hn.observedIps || (hn.observedIps = []), String(page.ip).toLowerCase());
        ips.add(String(page.ip).toLowerCase());
      }
    }
    const asnNum = String(page.asn || '').replace(/^AS/i, '');
    if (ipn && /^\d+$/.test(asnNum)) ensureAsn(ipn, asnNum, page.asnname || '', page.country || '', 'urlscan');
    if (page.server) addTech(String(page.server), hn, { cat: 'Web server', source: 'urlscan', host: dom });
    if (task.url && urls < 50){
      if (ensureUrl(hn, task.url, { source: 'urlscan', status: page.status != null ? page.status : '', timestamp: task.time || '', mime: page.mimeType || '', title: page.title || '' })) urls++;
    }
  }
  log(obs ? 'hit' : 'info', 'urlscan', `${host} — ${obs} hostname${obs === 1 ? '' : 's'} across ${results.length} observation${results.length === 1 ? '' : 's'}, ${ips.size} IP${ips.size === 1 ? '' : 's'}, ${urls} URL${urls === 1 ? '' : 's'}${newHosts ? ' (' + newHosts + ' new)' : ''}`);
}

/* ── VirusTotal v3 (needs key + proxy) ──────────────────────────────────── */
async function srcVirusTotal(ctx){
  if (ctx.kind !== 'host') return;
  const host = ctx.host; const key = providerKey('virustotal');
  if (!key) throw new Error('needs VirusTotal key');
  const headers = { 'x-apikey': key };
  const res = await fetchRaw('https://www.virustotal.com/api/v3/domains/' + encodeURIComponent(host) + '/subdomains?limit=40', { headers, useProxy: true, lane: 'proxy', timeout: 30000, signal: ctx.signal });
  if (res.status === 401 || res.status === 403) throw new Error('VirusTotal rejected the API key');
  if (res.status === 429) throw new Error('VirusTotal rate limit (HTTP 429)');
  if (res.status === 404){ log('info', 'virustotal', `${host} — no VirusTotal record`); return; }
  if (!res.ok) throw new Error('VirusTotal returned HTTP ' + res.status);
  let j; try { j = JSON.parse(res.text); } catch (e){ throw new Error('VirusTotal returned non-JSON'); }
  let subs = 0, newHosts = 0;
  for (const item of (j.data || [])){
    const id = String((item && item.id) || '');
    const name = normalizeHost(id.split('/').pop() || '');
    if (!name || !(name === host || name.endsWith('.' + host)) || !inScopeHost(name)) continue;
    const existed = state.nodes.has('host:' + name);
    ensureHost(name, { source: 'virustotal', parent: ctx.root, rel: 'subdomain', scope: true });
    if (!existed) newHosts++;
    subs++;
  }
  let histIps = 0;
  try {
    const res2 = await fetchRaw('https://www.virustotal.com/api/v3/domains/' + encodeURIComponent(host) + '/resolutions?limit=40', { headers, useProxy: true, lane: 'proxy', timeout: 30000, signal: ctx.signal });
    if (res2.ok){
      const j2 = JSON.parse(res2.text);
      for (const item of (j2.data || [])){
        const a = item.attributes || {}; const ip = String(a.ip_address || '').toLowerCase();
        if (!isIp(ip)) continue;
        const name = normalizeHost(a.host_name || host) || host;
        if (!(name === host || name.endsWith('.' + host)) || !inScopeHost(name)) continue;
        const hn = ensureHost(name, { source: 'virustotal', parent: ctx.root, rel: 'history', scope: true });
        const ipn = ensureIp(ip, { parent: hn, rel: 'resolution', source: 'virustotal', scope: hn.scope });
        if (ipn){
          addUnique(hn.ips, ip);
          addUnique(hn.data.historicalIps || (hn.data.historicalIps = []), ip);
          addRecord(name, 'A', ip, { source: 'virustotal' });
          histIps++;
        }
      }
    }
  } catch (e){ if (isAbortError(e)) throw e; }
  log(subs || histIps ? 'hit' : 'info', 'virustotal', `${host} — ${subs} subdomain${subs === 1 ? '' : 's'} (${newHosts} new), ${histIps} historical resolution${histIps === 1 ? '' : 's'}`);
}

/* ── SecurityTrails (needs key + proxy) ─────────────────────────────────── */
async function srcSecurityTrails(ctx){
  if (ctx.kind !== 'host') return;
  const host = ctx.host; const key = providerKey('securitytrails');
  if (!key) throw new Error('needs SecurityTrails key');
  const res = await fetchRaw('https://api.securitytrails.com/v1/domain/' + encodeURIComponent(host) + '/subdomains?children_only=false&include_inactive=true', { headers: { APIKEY: key }, useProxy: true, lane: 'proxy', timeout: 30000, signal: ctx.signal });
  if (res.status === 401 || res.status === 403) throw new Error('SecurityTrails rejected the API key');
  if (res.status === 429) throw new Error('SecurityTrails rate limit (HTTP 429)');
  if (res.status === 404){ log('info', 'securitytrails', `${host} — no SecurityTrails record`); return; }
  if (!res.ok) throw new Error('SecurityTrails returned HTTP ' + res.status);
  let j; try { j = JSON.parse(res.text); } catch (e){ throw new Error('SecurityTrails returned non-JSON'); }
  const subs = Array.isArray(j.subdomains) ? j.subdomains : [];
  let added = 0;
  for (const sub of subs.slice(0, 100)){
    const name = normalizeHost(sub + '.' + host);
    if (!name || !(name === host || name.endsWith('.' + host)) || !inScopeHost(name)) continue;
    const existed = state.nodes.has('host:' + name);
    ensureHost(name, { source: 'securitytrails', parent: ctx.root, rel: 'subdomain', scope: true });
    if (!existed) added++;
  }
  log(subs.length ? 'hit' : 'info', 'securitytrails', `${host} — ${subs.length} subdomain${subs.length === 1 ? '' : 's'} (${added} new${j.subdomain_count != null ? ', provider count ' + j.subdomain_count : ''})`);
}

/* ── HTTP headers & tech fingerprint (HackerTarget) ─────────────────────── */
const HEADER_PRIORITY = ['www','api','app','admin','dev','staging','stage','portal','vpn','mail','login','auth','beta','test','m','dashboard','status'];
function collectProbeHosts(ctx, limit = 4){
  const out = [ctx.root]; const seen = new Set([ctx.root.host]);
  const list = [];
  for (const n of state.nodes.values()){
    if (!isHostNode(n) || seen.has(n.host) || !inScopeHost(n.host) || !isHostResolved(n)) continue;
    if (!(n.host === ctx.host || (ctx.host && n.host.endsWith('.' + ctx.host)))) continue;
    list.push(n);
  }
  const rank = n => { const l = n.host.split('.')[0]; const i = HEADER_PRIORITY.indexOf(l); return (i < 0 ? 100 : i) * 1000 + n.host.length; };
  list.sort((a, b) => rank(a) - rank(b));
  for (const n of list){ if (out.length >= limit) break; if (!seen.has(n.host)){ seen.add(n.host); out.push(n); } }
  return out;
}
async function probeOneHeader(hostNode, signal){
  const host = hostNode.host; let lastErr = null;
  for (const scheme of ['https', 'http']){
    try {
      const txt = await htGet('httpheaders', scheme + '://' + host, signal, 12000);
      const first = (txt.split('\n')[0] || '').trim();
      if (/^(no response|error|timed? ?out|unable to connect|connection refused|failed|host not found)/i.test(first)){ lastErr = new Error(first || 'no response'); continue; }
      return { txt, url: scheme + '://' + host, via: 'hackertarget' };
    } catch (e){ if (isAbortError(e)) throw e; lastErr = e; }
  }
  throw lastErr || new Error('no HTTP response');
}
/* Fallback header probe through our local proxy's &probe=1 mode (returns
   status + response headers as JSON). Works when HackerTarget quota is out. */
async function proxyHeaderProbe(hostNode, signal){
  if (!proxyConfigured()) return null;
  const host = hostNode.host;
  for (const scheme of ['https', 'http']){
    const target = scheme + '://' + host + '/';
    const u = proxyProbeUrl(target); if (!u) return null;
    let res;
    try { res = await fetchRaw(u, { lane: 'api', timeout: 12000, signal }); }
    catch (e){ if (isAbortError(e)) throw e; continue; }
    if (!res.ok) continue;
    let j; try { j = JSON.parse(res.text); } catch (e){ continue; }
    if (!j || !j.headers || !j.status) continue;
    const lines = [`HTTP/1.1 ${j.status} ${j.statusText || ''}`.trim()];
    for (const [k, v] of Object.entries(j.headers)) lines.push(`${k}: ${v}`);
    return { txt: lines.join('\n'), url: target, via: 'proxy' };
  }
  return null;
}
const SECURITY_HEADERS = {
  'strict-transport-security': 'HSTS',
  'content-security-policy': 'CSP',
  'x-frame-options': 'X-Frame-Options',
  'x-content-type-options': 'X-Content-Type-Options',
  'referrer-policy': 'Referrer-Policy',
  'permissions-policy': 'Permissions-Policy',
};
async function srcHeaders(ctx){
  if (ctx.kind !== 'host') return;
  const hosts = collectProbeHosts(ctx, 3);
  let done = 0; let lastErr = null; const errHosts = [];
  for (const hn of hosts){
    if (ctx.signal.aborted) return;
    let got = null;
    try {
      got = await probeOneHeader(hn, ctx.signal);
    } catch (e){
      if (isAbortError(e)) throw e;
      lastErr = e;
      try { got = await proxyHeaderProbe(hn, ctx.signal); }
      catch (e2){ if (isAbortError(e2)) throw e2; }
      if (!got){ errHosts.push(hn.host); continue; }
    }
    try {
      const { txt, url } = got;
      const parsed = parseHttpHeaders(txt);
      if (!parsed.statusLine) throw new Error((txt.split('\n')[0] || 'unparseable response').slice(0, 80));
      const techs = detectTechFromHeaders(txt);
      for (const t of techs) addTech(t.name, hn, { cat: t.cat, source: 'headers', host: hn.host });
      const present = [], missing = [];
      for (const [hdr, label] of Object.entries(SECURITY_HEADERS)){
        if (parsed.headers[hdr] && parsed.headers[hdr].length) present.push(label); else missing.push(label);
      }
      hn.data.secHeaders = present;
      hn.data.http = {
        url, status: parsed.status, server: parsed.server, poweredBy: parsed.poweredBy, cdn: parsed.summary.cdn,
        contentType: parsed.summary.contentType, secHeaders: present, raw: trunc(txt, 4000), via: got.via || '',
      };
      if (hn.host === ctx.host && missing.length){
        addFinding({
          severity: missing.length > 3 ? 'low' : 'info', title: 'Missing security headers',
          detail: missing.join(', '), asset: hn.host, parentNode: hn, source: 'headers', key: 'sec-headers|' + hn.host,
        });
      }
      /* CSP headers often leak third-party SaaS vendors */
      const csp = (parsed.headers['content-security-policy'] || []).join('; ');
      if (csp){
        for (const d of uniq(csp.match(/[a-z0-9-]+(?:\.[a-z0-9-]+)+\.[a-z]{2,}/gi) || []).slice(0, 40)){
          const fp = hostFingerprint(d);
          if (fp) addTech(fp.name, hn, { cat: fp.cat, source: 'headers', host: hn.host });
        }
      }
      done++;
      if (techs.length || missing.length){
        log('hit', 'headers', `${hn.host} — HTTP ${parsed.status}${parsed.server ? ' · ' + parsed.server : ''}${techs.length ? ' · ' + techs.slice(0, 4).map(t => t.name).join(', ') : ''}${missing.length ? ` · ${missing.length} security header${missing.length === 1 ? '' : 's'} missing` : ''}`);
      }
    } catch (e){ if (isAbortError(e)) throw e; lastErr = e; errHosts.push(hn.host); }
  }
  if (!done) throw lastErr || new Error('no hosts answered');
  if (errHosts.length) log('warn', 'headers', `no headers from ${errHosts.slice(0, 3).join(', ')}${errHosts.length > 3 ? ' +' + (errHosts.length - 3) + ' more' : ''}`);
}

/* ── Reverse IP (HackerTarget) ──────────────────────────────────────────── */
async function srcReverseip(ctx){
  const ips = collectTargetIps(ctx, 2, true);
  if (!ips.length) return;
  let any = false, lastErr = null;
  for (const ip of ips){
    if (ctx.signal.aborted) return;
    try {
      const txt = await htGet('reverseiplookup', ip, ctx.signal);
      if (htNoRecords(txt)){ any = true; log('info', 'reverseip', `${ip} — no co-hosted domains found`); continue; }
      const ipn = ensureIp(ip, { scope: true }); if (!ipn) continue;
      ipn.data.cohosted = ipn.data.cohosted || [];
      const seen = new Set(); let added = 0;
      for (const line of txt.split(/\r?\n/)){
        if (added >= 40) break;
        const h = normalizeHost(String(line).trim().split(/\s+/)[0] || '');
        if (!h || seen.has(h) || inScopeHost(h)) continue;
        seen.add(h);
        const existed = state.nodes.has('host:' + h);
        const hn = ensureHost(h, { source: 'reverseip', parent: ipn, rel: 'co-hosted', scope: false });
        if (hn){ if (!existed) added++; addUnique(hn.data.relatedIps || (hn.data.relatedIps = []), ip); addUnique(ipn.data.cohosted, h); }
      }
      any = true;
      log(added ? 'hit' : 'info', 'reverseip', `${ip} — ${added} co-hosted domain${added === 1 ? '' : 's'}`);
    } catch (e){ if (isAbortError(e)) throw e; lastErr = e; }
  }
  if (!any && lastErr) throw lastErr;
}

/* ── Reverse DNS ────────────────────────────────────────────────────────── */
async function srcPtr(ctx){
  const ips = collectTargetIps(ctx, 8, false);
  if (!ips.length) return;
  let found = 0;
  await Promise.all(ips.map(async ip => {
    try {
      const j = await doh(ptrName(ip), 'PTR', ctx.signal);
      const ans = (j && Array.isArray(j.Answer) ? j.Answer : []).filter(a => a.type === 12);
      const ipn = ensureIp(ip, { scope: true }); if (!ipn) return;
      ipn.data.ptr = ipn.data.ptr || [];
      for (const a of ans){
        const target = String(a.data || '').toLowerCase().replace(/\.$/, '');
        if (!normalizeHost(target)) continue;
        addUnique(ipn.data.ptr, target);
        ensureHost(target, { source: 'ptr', parent: ipn, rel: 'PTR', scope: inScopeHost(target) });
        found++;
      }
    } catch (e){ if (isAbortError(e)) throw e; }
  }));
  log(found ? 'hit' : 'info', 'ptr', found ? `${found} PTR name${found === 1 ? '' : 's'} across ${ips.length} address${ips.length === 1 ? '' : 'es'}` : `no PTR records across ${ips.length} address${ips.length === 1 ? '' : 'es'}`);
}

/* ── Shodan (needs key) ─────────────────────────────────────────────────── */
async function srcShodan(ctx){
  const key = providerKey('shodan');
  if (!key) throw new Error('needs Shodan key');
  const api = async path => {
    const url = 'https://api.shodan.io' + path + (path.includes('?') ? '&' : '?') + 'key=' + encodeURIComponent(key);
    const res = await fetchRaw(url, { lane: 'api', timeout: 25000, signal: ctx.signal });
    if (res.status === 401 || res.status === 403) throw new Error('Shodan rejected the API key');
    if (res.status === 429) throw new Error('Shodan rate limit (HTTP 429)');
    if (res.status === 404) return null;
    if (!res.ok) throw new Error('Shodan returned HTTP ' + res.status);
    try { return JSON.parse(res.text); } catch (e){ throw new Error('Shodan returned non-JSON'); }
  };
  if (ctx.kind === 'host' && ctx.isApex){
    const j = await api('/dns/domain/' + encodeURIComponent(ctx.host));
    let subCount = 0, newSubs = 0;
    for (const sub of (j && Array.isArray(j.subdomains) ? j.subdomains : []).slice(0, 120)){
      const name = normalizeHost(sub + '.' + ctx.host);
      if (!name || !inScopeHost(name)) continue;
      const existed = state.nodes.has('host:' + name);
      ensureHost(name, { source: 'shodan', parent: ctx.root, rel: 'shodan', scope: true });
      if (!existed) newSubs++;
      subCount++;
    }
    if (subCount) log('hit', 'shodan', `${ctx.host} — ${subCount} subdomain${subCount === 1 ? '' : 's'} indexed by Shodan (${newSubs} new)`);
  }
  const ips = ctx.kind === 'ip' ? [ctx.target.ip] : collectTargetIps(ctx, 2, true);
  for (const ip of ips){
    if (ctx.signal.aborted) return;
    const j = await api('/shodan/host/' + encodeURIComponent(ip));
    if (!j){ log('info', 'shodan', `${ip} — no Shodan record`); continue; }
    const ipn = ensureIp(ip, { scope: true }); if (!ipn) continue;
    ipn.data.shodan = {
      org: j.org || '', isp: j.isp || '', asn: j.asn || '', os: j.os || '', country: j.country_name || '', city: j.city || '',
      hostnames: (j.hostnames || []).slice(0, 12), domains: (j.domains || []).slice(0, 12), lastUpdate: j.last_update || '',
    };
    if (j.org) ipn.data.org = ipn.data.org || j.org;
    if (j.isp) ipn.data.isp = ipn.data.isp || j.isp;
    if (j.country_name) ipn.data.country = ipn.data.country || j.country_name;
    if (j.asn) ensureAsn(ipn, String(j.asn), j.org || j.isp || '', j.country_name || '', 'shodan');
    if (j.org) ensureOrg(ipn, j.org, 'org', 'shodan');
    if (j.isp && j.isp !== j.org) ensureOrg(ipn, j.isp, 'isp', 'shodan');
    for (const raw of (j.hostnames || []).slice(0, 12)){
      const h = normalizeHost(raw); if (h && inScopeHost(h)) ensureHost(h, { source: 'shodan', parent: ipn, rel: 'seen on IP', scope: true });
    }
    const dataByPort = new Map();
    for (const d of (j.data || [])){ if (d && d.port != null){ if (!dataByPort.has(d.port)) dataByPort.set(d.port, []); dataByPort.get(d.port).push(d); } }
    const portList = Array.isArray(j.ports) ? j.ports.slice(0, 12) : [];
    for (const p of portList){
      const infos = dataByPort.get(p) || []; const main = infos.find(x => x.product || x.version) || infos[0] || {};
      const pn = getOrCreateNode({
        id: 'port:' + ip + ':' + p, type: 'port', label: String(p), scope: ipn.scope, parent: ipn, rel: 'port', source: 'shodan',
        data: { port: Number(p), ip, transport: main.transport || 'tcp', product: main.product || '', version: main.version || '', cpe: main.cpe23 || main.cpe || '' },
      });
      if (main.product) addTech(main.version ? `${main.product} ${main.version}` : main.product, pn, { cat: 'service', source: 'shodan', host: ip, rel: 'service' });
    }
    const cves = j.vulns ? Object.keys(j.vulns) : [];
    if (cves.length){
      ipn.data.vulns = cves.slice(0, 30);
      addFinding({
        severity: 'medium', title: `Shodan reports ${cves.length} CVE${cves.length === 1 ? '' : 's'} on ${ip}`,
        detail: 'Version-derived matches, not confirmed exploitable: ' + cves.slice(0, 10).join(', ') + (cves.length > 10 ? ` (+${cves.length - 10} more)` : ''),
        asset: ip, parentNode: ipn, source: 'shodan', key: 'shodan-cves|' + ip,
      });
    }
    log('hit', 'shodan', `${ip} — ${portList.length} port${portList.length === 1 ? '' : 's'}${j.org ? ' · ' + j.org : ''}${cves.length ? ` · ${cves.length} CVE${cves.length === 1 ? '' : 's'}` : ''}`);
  }
}


/* ════════════════════════ KEYLESS PARITY SOURCES ═════════════════════════ */

/* ── Host profile: InternetDB ports/CPEs/CVEs, ipwho.is geo + ASN, RIPEstat
      netblock, RDAP IP ownership and PTR — all keyless ───────────────────── */
async function profileIp(ip, ctx){
  const ipn = ensureIp(ip, { scope: true }); if (!ipn) return;
  const jobs = [];

  /* Shodan InternetDB — keyless ports, CPEs, hostnames, CVEs */
  jobs.push(fetchRaw('https://internetdb.shodan.io/' + encodeURIComponent(ip), { lane: 'api', timeout: 12000, signal: ctx.signal })
    .then(res => {
      if (!res.ok) return;
      let j; try { j = JSON.parse(res.text); } catch (e){ return; }
      for (const p of (j.ports || []).slice(0, 100)) ensurePort(ipn, ip, p, { source: 'hostprofile' });
      for (const cpe of (j.cpes || []).slice(0, 20)){
        const nm = cpeName(cpe); if (nm) addTech(nm, ipn, { cat: 'software', source: 'hostprofile', host: ip });
      }
      for (const raw of (j.hostnames || []).slice(0, 25)){
        const h = normalizeHost(raw); if (!h || !inScopeHost(h)) continue;
        const hn = ensureHost(h, { source: 'hostprofile', parent: ipn, rel: 'seen on IP', scope: true });
        if (hn){ addUnique(hn.ips, ip); hn.resolved = true; addUnique(ipn.data.hostnames || (ipn.data.hostnames = []), h); }
      }
      ipn.data.tags = Array.isArray(j.tags) ? j.tags.slice(0, 20) : [];
      ipn.data.ports = (j.ports || []).slice(0, 100);
      const vulns = Array.isArray(j.vulns) ? j.vulns.slice(0, 30) : [];
      if (vulns.length){
        ipn.data.vulns = uniq([...(ipn.data.vulns || []), ...vulns]);
        for (const v of vulns.slice(0, 10)){
          addFinding({ severity: 'high', title: v, detail: 'Reported against this host by Shodan InternetDB.', asset: ip, parentNode: ipn, source: 'hostprofile', key: 'internetdb-cve|' + ip + '|' + v });
        }
        log('warn', 'hostprofile', `InternetDB reports ${vulns.length} CVE${vulns.length === 1 ? '' : 's'} on ${ip}`);
      }
    }).catch(() => null));

  /* ipwho.is — ASN, operator, geo */
  jobs.push(fetchRaw('https://ipwho.is/' + encodeURIComponent(ip), { lane: 'api', timeout: 12000, signal: ctx.signal })
    .then(res => {
      if (!res.ok) return;
      let j; try { j = JSON.parse(res.text); } catch (e){ return; }
      if (j.success === false) return;
      const c = j.connection || {};
      const asn = c.asn ? String(c.asn).replace(/^AS/i, '') : '';
      const holder = c.org || c.isp || '';
      if (asn){ ipn.data.asn = ipn.data.asn || ('AS' + asn); ensureAsn(ipn, asn, holder, j.country_code || j.country || '', 'hostprofile'); }
      if (holder) ensureOrg(ipn, holder, 'Network operator', 'hostprofile');
      if (j.country) ipn.data.country = ipn.data.country || j.country;
      if (j.city) ipn.data.city = ipn.data.city || j.city;
      if (holder) ipn.data.org = ipn.data.org || holder;
      if (c.isp) ipn.data.isp = ipn.data.isp || c.isp;
    }).catch(() => null));

  /* RIPEstat prefix overview — netblock + originating ASNs */
  jobs.push(fetchRaw('https://stat.ripe.net/data/prefix-overview/data.json?resource=' + encodeURIComponent(ip) + '&sourceapp=scoperecon', { lane: 'api', timeout: 15000, signal: ctx.signal })
    .then(res => {
      if (!res.ok) return;
      let j; try { j = JSON.parse(res.text); } catch (e){ return; }
      const d = j.data || {}; if (!d.resource) return;
      const nb = ensureNetblock(ipn, d.resource, { source: 'hostprofile', rel: 'in prefix', desc: (d.block && d.block.desc) || '', announced: d.announced });
      for (const a of (Array.isArray(d.asns) ? d.asns : []).slice(0, 4)){
        if (!a || !a.asn) continue;
        if (!ipn.data.asn) ipn.data.asn = 'AS' + String(a.asn);
        if (!ipn.data.org && a.holder) ipn.data.org = a.holder;
        ensureAsn(nb || ipn, String(a.asn), a.holder || '', '', 'hostprofile');
      }
    }).catch(() => null));

  /* RDAP for the address — netname, range and owning organisations
     (rdap.org first; ARIN direct as a fallback when the redirector rate-limits) */
  jobs.push((async () => {
    let j = null;
    for (const u of ['https://rdap.org/ip/' + encodeURIComponent(ip), 'https://rdap.arin.net/registry/ip/' + encodeURIComponent(ip)]){
      try {
        const res = await fetchRaw(u, { headers: { Accept: 'application/rdap+json' }, lane: 'api', timeout: 12000, signal: ctx.signal });
        if (!res.ok) continue;
        const data = JSON.parse(res.text);
        if (data && (data.startAddress || data.entities || data.handle)){ j = data; break; }
      } catch (e){ if (isAbortError(e)) throw e; }
    }
    if (!j) return;
    if (j.startAddress && j.endAddress){
      const range = j.handle || `${j.startAddress} – ${j.endAddress}`;
      const nb = ensureNetblock(ipn, range, {
        source: 'hostprofile', rel: 'assigned from', name: j.name || '', country: j.country || '',
        type: j.type || '', start: j.startAddress, end: j.endAddress,
      });
      const c = rdapContacts(j);
      for (const o of (c.orgs || []).slice(0, 6)){
        if (!o.name) continue;
        if (/^ORG-[A-Z0-9]+-(?:RIPE|ARIN|APNIC|LACNIC|AFRINIC)$/i.test(o.name)) continue;
        ensureOrg(nb, o.name, o.role || 'network contact', 'hostprofile');
      }
      if (c.abuseEmail) ensureEmail(nb, c.abuseEmail, 'abuse', 'hostprofile');
      for (const em of (c.emails || []).filter(x => x !== c.abuseEmail).slice(0, 3)) ensureEmail(nb, em, 'network contact', 'hostprofile');
    }
  })().catch(() => null));

  /* PTR */
  jobs.push(doh(ptrName(ip), 'PTR', ctx.signal).then(j => {
    for (const a of (j && Array.isArray(j.Answer) ? j.Answer : [])){
      if (a.type !== 12) continue;
      const target = normalizeHost(a.data || ''); if (!target) continue;
      addUnique(ipn.data.ptr || (ipn.data.ptr = []), target);
      ensureHost(target, { source: 'hostprofile', parent: ipn, rel: 'PTR', scope: inScopeHost(target) });
      addHostTech(ipn, target, 'hostprofile');
    }
  }).catch(() => null));

  await Promise.allSettled(jobs);
}
async function srcHostProfile(ctx){
  let ips = [];
  if (ctx.kind === 'ip') ips = [ctx.target.ip];
  else {
    ips = collectTargetIps(ctx, 12, true);
    if (!ips.length && ctx.host){
      try {
        const j = await doh(ctx.host, 'A', ctx.signal);
        for (const a of (j && Array.isArray(j.Answer) ? j.Answer : [])){
          if (a.type === 1 && isIPv4(a.data)){
            const ipn = ensureIp(a.data, { parent: ctx.root, rel: 'A', source: 'hostprofile', scope: true });
            if (ipn){ addUnique(ctx.root.ips || (ctx.root.ips = []), a.data); ctx.root.resolved = true; ips.push(a.data); }
          }
        }
      } catch (e){ if (isAbortError(e)) throw e; }
    }
  }
  ips = uniq(ips).filter(isIPv4).slice(0, 12);
  if (!ips.length){ log('info', 'hostprofile', 'no addresses to profile yet'); return; }
  await Promise.allSettled(ips.map(ip => profileIp(ip, ctx)));
  if (ctx.signal.aborted) return;
  log('hit', 'hostprofile', `profiled ${ips.length} address${ips.length === 1 ? '' : 'es'} (ports, ASN, netblock, geo)`);
}

/* ── AlienVault OTX passive DNS (direct, proxy fallback) ─────────────────── */
async function srcOtx(ctx){
  if (ctx.kind === 'host' && !ctx.isApex) return;
  const isIpTarget = ctx.kind === 'ip';
  if (!isIpTarget && ctx.kind !== 'host') return;
  const kind = isIpTarget ? 'IPv4' : 'domain';
  const value = isIpTarget ? ctx.target.ip : ctx.apex;
  const j = await smartJSON(`https://otx.alienvault.com/api/v1/indicators/${kind}/${encodeURIComponent(value)}/passive_dns`, { lane: 'api', timeout: 20000, signal: ctx.signal }, 'OTX');
  const rows = Array.isArray(j && j.passive_dns) ? j.passive_dns.slice(0, 600) : [];
  if (!rows.length){ log('info', 'otx', `${value} — no passive DNS rows`); return; }
  let names = 0, addrs = 0;
  for (const r of rows){
    if (ctx.signal.aborted) return;
    const h = normalizeHost(r.hostname || '');
    const ip = String(r.address || '').trim();
    if (isIpTarget){
      if (!isIp(ip)) continue;
      const ipn = ensureIp(ip, { scope: true }); if (!ipn) continue;
      addrs++;
      if (h) ensureHost(h, { source: 'otx', parent: ipn, rel: 'seen at', scope: inScopeHost(h) });
      continue;
    }
    if (!h || !(h === ctx.apex || h.endsWith('.' + ctx.apex))) continue;
    if (!inScopeHost(h)) continue;
    names++;
    const hn = ensureHost(h, { source: 'otx', parent: ctx.root, rel: 'passive dns', scope: true });
    if (hn && isIp(ip)){
      const ipn = ensureIp(ip, { parent: hn, rel: 'seen at', source: 'otx', scope: hn.scope });
      if (ipn){ addUnique(hn.ips, ip); hn.resolved = true; addRecord(h, 'A', ip, { source: 'otx' }); addrs++; }
    }
  }
  log(names || addrs ? 'hit' : 'info', 'otx', `${value} — ${names} name${names === 1 ? '' : 's'}, ${addrs} address row${addrs === 1 ? '' : 's'} from ${rows.length} passive DNS rows`);
}

/* ── Common Crawl index ──────────────────────────────────────────────────── */
let CC_INDEX_CACHE = null;
async function srcCommonCrawl(ctx){
  if (ctx.kind !== 'host' || !ctx.isApex) return;
  const apex = ctx.apex;
  if (!CC_INDEX_CACHE){
    const cols = await smartJSON('https://index.commoncrawl.org/collinfo.json', { lane: 'api', timeout: 20000, signal: ctx.signal }, 'Common Crawl index list');
    const first = Array.isArray(cols) && cols[0] ? cols[0] : null;
    CC_INDEX_CACHE = (first && (first['cdx-api'] || first.id)) || '';
    if (!CC_INDEX_CACHE) throw new Error('no Common Crawl index available');
  }
  const base = /^https?:\/\//i.test(CC_INDEX_CACHE) ? CC_INDEX_CACHE : ('https://index.commoncrawl.org/' + String(CC_INDEX_CACHE).replace(/^\/+/, ''));
  const url = base + (base.includes('?') ? '&' : '?') + 'url=' + encodeURIComponent('*.' + apex) + '&output=json&limit=2000';
  const res = await fetchSmart(url, { lane: 'api', timeout: 30000, signal: ctx.signal });
  if (res.status === 404){ log('info', 'commoncrawl', `${apex} — nothing in the crawl index`); return; }
  if (!res.ok) throw new Error('Common Crawl returned HTTP ' + res.status);
  const text = res.text.trim();
  if (!text){ log('info', 'commoncrawl', `${apex} — empty crawl index response`); return; }
  if (text.startsWith('<')) throw new Error('Common Crawl index returned HTML (unavailable right now)');
  const hostSet = new Set(); const interesting = [];
  for (const line of text.split('\n')){
    if (!line.trim()) continue;
    let row; try { row = JSON.parse(line); } catch (e){ continue; }
    const u = row && row.url; if (!u) continue;
    let parsed; try { parsed = new URL(u); } catch (e){ continue; }
    const h = normalizeHost(parsed.hostname); if (!h) continue;
    if ((h === apex || h.endsWith('.' + apex)) && inScopeHost(h)){
      hostSet.add(h);
      ensureHost(h, { source: 'commoncrawl', parent: ctx.root, rel: 'crawled', scope: true });
    }
    if (/\?|\.(?:json|xml|sql|bak|zip|env|log|conf|ya?ml|git|tar|gz|old|txt)(?:$|\?)/i.test(u)) interesting.push(u);
  }
  let urls = 0;
  for (const u of uniq(interesting).slice(0, 40)){
    let parsed; try { parsed = new URL(u); } catch (e){ continue; }
    const h = normalizeHost(parsed.hostname); if (!h) continue;
    const hn = ensureHost(h, { source: 'commoncrawl', parent: ctx.root, rel: 'crawled', scope: inScopeHost(h) });
    if (hn && ensureUrl(hn, u, { source: 'commoncrawl' })) urls++;
  }
  log(hostSet.size || interesting.length ? 'hit' : 'info', 'commoncrawl', `${apex} — ${hostSet.size} hostname${hostSet.size === 1 ? '' : 's'}, ${interesting.length} URL${interesting.length === 1 ? '' : 's'} worth a look`);
}

/* ── RapidDNS passive DNS table (proxy) ──────────────────────────────────── */
async function srcRapidDns(ctx){
  if (ctx.kind !== 'host') return;
  const host = ctx.host;
  const url = 'https://rapiddns.io/subdomain/' + encodeURIComponent(ctx.apex) + '?full=1';
  const res = await fetchRaw(url, { useProxy: true, lane: 'proxy', timeout: 30000, signal: ctx.signal });
  if (res.status === 429) throw new Error('RapidDNS rate limit (HTTP 429)');
  if (!res.ok) throw new Error('RapidDNS returned HTTP ' + res.status);
  if (/just a moment|cf-chl|challenge-platform/i.test(res.text.slice(0, 2500)) && !/<td>/i.test(res.text)) throw new Error('RapidDNS returned a bot challenge');
  const found = new Set();
  for (const m of res.text.matchAll(/<td>([^<\s]+)<\/td>/g)){
    const h = normalizeHost(String(m[1] || '').replace(/^\*\./, ''));
    if (!h) continue;
    if (!(h === ctx.apex || h.endsWith('.' + ctx.apex))) continue;
    if (!inScopeHost(h)) continue;
    found.add(h);
  }
  let added = 0;
  for (const h of found){
    const existed = state.nodes.has('host:' + h);
    ensureHost(h, { source: 'rapiddns', parent: ctx.root, rel: 'passive dns', scope: true });
    if (!existed) added++;
  }
  log(found.size ? 'hit' : 'info', 'rapiddns', `${host} — ${added} new of ${found.size} hostname${found.size === 1 ? '' : 's'}`);
}

/* ── subdomain.center open dataset (proxy) ───────────────────────────────── */
async function srcSubdomainCenter(ctx){
  if (ctx.kind !== 'host' || !ctx.isApex) return;
  const apex = ctx.apex;
  const res = await fetchRaw('https://api.subdomain.center/?domain=' + encodeURIComponent(apex), { useProxy: true, lane: 'proxy', timeout: 35000, signal: ctx.signal });
  if (!res.ok) throw new Error('subdomain.center returned HTTP ' + res.status);
  let arr; try { arr = JSON.parse(res.text); } catch (e){ throw new Error('subdomain.center returned non-JSON'); }
  if (!Array.isArray(arr)) throw new Error('unexpected subdomain.center response');
  let added = 0;
  const MAX_ADD = 250;
  for (const raw of arr){
    const h = normalizeHost(String(raw || '').replace(/^\*\./, ''));
    if (!h || !(h === apex || h.endsWith('.' + apex))) continue;
    if (!inScopeHost(h)) continue;
    const existed = state.nodes.has('host:' + h);
    if (!existed){
      if (added >= MAX_ADD) continue;
      added++;
    }
    ensureHost(h, { source: 'subdomaincenter', parent: ctx.root, rel: 'dataset', scope: true });
  }
  log(added ? 'hit' : 'info', 'subdomaincenter', `${apex} — ${added} new of ${arr.length} hostnames${added >= MAX_ADD ? ' (cap ' + MAX_ADD + ')' : ''}`);
}

/* ── Hudson Rock stealer-log URLs (proxy) ────────────────────────────────── */
async function srcHudsonRock(ctx){
  if (ctx.kind !== 'host' || !ctx.isApex) return;
  const apex = ctx.apex;
  const res = await fetchRaw('https://cavalier.hudsonrock.com/api/json/v2/osint-tools/urls-by-domain?domain=' + encodeURIComponent(apex), { useProxy: true, lane: 'proxy', timeout: 30000, signal: ctx.signal });
  if (!res.ok) throw new Error('Hudson Rock returned HTTP ' + res.status);
  let j; try { j = JSON.parse(res.text); } catch (e){ throw new Error('Hudson Rock returned non-JSON'); }
  const data = (j && j.data) || {};
  const emp = Array.isArray(data.employees_urls) ? data.employees_urls : [];
  const cli = Array.isArray(data.clients_urls) ? data.clients_urls : [];
  if (!emp.length && !cli.length){ log('info', 'hudsonrock', `${apex} — nothing in the stealer corpus`); return; }
  const hostSet = new Set();
  for (const row of [...emp, ...cli]){
    try {
      const h = normalizeHost(new URL(row.url).hostname);
      if (h && inScopeHost(h)){ hostSet.add(h); ensureHost(h, { source: 'hudsonrock', parent: ctx.root, rel: 'stealer log', scope: true }); }
    } catch (e){}
  }
  let urls = 0;
  for (const row of emp.slice(0, 25)){
    let u; try { u = new URL(row.url); } catch (e){ continue; }
    const h = normalizeHost(u.hostname); if (!h) continue;
    const hn = ensureHost(h, { source: 'hudsonrock', parent: ctx.root, rel: 'stealer log', scope: inScopeHost(h) });
    const n = ensureUrl(hn || ctx.root, row.url, { source: 'hudsonrock', title: 'employee login in stealer logs' });
    if (n){ n.data.occurrence = Number(row.occurrence || 0); n.data.exposure = 'employee credentials in infostealer logs'; if (row.type) n.data.kind = String(row.type); urls++; }
  }
  if (emp.length){
    const machines = emp.reduce((a, r) => a + (Number(r.occurrence) || 1), 0);
    addFinding({
      severity: 'high', title: 'Employee logins in infostealer logs',
      detail: `${emp.length} internal login URL${emp.length > 1 ? 's' : ''} appear in stealer malware logs (${machines} infected machines). Those sessions and passwords are in circulation; treat them as compromised.`,
      asset: apex, parentNode: ctx.root, source: 'hudsonrock', key: 'hudsonrock-emp|' + apex,
    });
  }
  if (cli.length){
    addFinding({
      severity: 'medium', title: 'Customer logins in infostealer logs',
      detail: `${cli.length} customer-facing login URL${cli.length > 1 ? 's' : ''} appear in stealer logs. Expect credential stuffing.`,
      asset: apex, parentNode: ctx.root, source: 'hudsonrock', key: 'hudsonrock-cli|' + apex,
    });
  }
  log('hit', 'hudsonrock', `${apex} — ${emp.length} employee and ${cli.length} customer URLs (${urls} saved), ${hostSet.size} hostname${hostSet.size === 1 ? '' : 's'}`);
}

/* ── XposedOrNot second breach dataset (direct, proxy fallback) ──────────── */
async function srcXon(ctx){
  if (ctx.kind !== 'host' || !ctx.isApex) return;
  const host = ctx.host;
  const j = await smartJSON('https://api.xposedornot.com/v1/breaches?domain=' + encodeURIComponent(host), { lane: 'api', timeout: 20000, signal: ctx.signal }, 'XposedOrNot');
  const arr = Array.isArray(j && j.exposedBreaches) ? j.exposedBreaches : [];
  if (!arr.length){ log('info', 'xon', `${host} — no breaches recorded`); return; }
  for (const b of arr.slice(0, 30)){
    const name = String(b.breachID || b.name || 'Breach');
    const id = 'breach:' + name.toLowerCase().replace(/[^a-z0-9]+/g, '-');
    getOrCreateNode({
      id, type: 'breach', label: name, scope: ctx.root.scope, parent: ctx.root, rel: 'breach', source: 'xon',
      data: {
        name, title: name, domain: b.domain || host, breachDate: String(b.breachedDate || ''), addedDate: '',
        pwnCount: Number(b.exposedRecords || 0),
        dataClasses: Array.isArray(b.exposedData) ? b.exposedData : (b.exposedData ? [String(b.exposedData)] : []),
        description: [b.industry && 'Industry: ' + b.industry, b.passwordRisk && 'Password risk: ' + b.passwordRisk].filter(Boolean).join(' · '),
        verified: !!b.verified,
      },
    });
  }
  log('hit', 'xon', `${host} — ${arr.length} breach${arr.length === 1 ? '' : 'es'} (XposedOrNot)`);
}

/* ── GitHub org, repositories and code mentions (token optional) ─────────── */
async function srcGithub(ctx){
  if (ctx.kind !== 'host' || !ctx.isApex) return;
  const apex = ctx.apex;
  const tok = providerKey('github');
  const headers = { Accept: 'application/vnd.github+json', ...(tok ? { Authorization: 'Bearer ' + tok } : {}) };
  const brand = apex.split('.')[0];
  const gh = async (url, timeout = 15000) => {
    const res = await fetchRaw(url, { headers, lane: 'api', timeout, signal: ctx.signal });
    if (res.status === 404) return { notFound: true };
    if (!res.ok) throw new Error(`GitHub returned HTTP ${res.status}${res.status === 403 ? ' (rate limit — add a GitHub token)' : ''}`);
    try { return JSON.parse(res.text); } catch (e){ throw new Error('GitHub returned non-JSON'); }
  };
  let org = null, orgErr = null;
  try { const j = await gh('https://api.github.com/orgs/' + encodeURIComponent(brand)); if (!j.notFound) org = j; }
  catch (e){ if (isAbortError(e)) throw e; orgErr = e; }
  let repos = 0;
  if (org && org.login){
    const on = ensureOrg(ctx.root, org.name || org.login, 'GitHub org', 'github');
    if (on) Object.assign(on.data, {
      login: org.login, htmlUrl: org.html_url || '', publicRepos: Number(org.public_repos || 0),
      location: org.location || '', blog: org.blog || '',
    });
    if (org.email && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(org.email)) ensureEmail(on || ctx.root, org.email.toLowerCase(), 'GitHub org', 'github');
    let list = [];
    try {
      const l = await gh('https://api.github.com/users/' + encodeURIComponent(org.login) + '/repos?per_page=100&sort=updated', 20000);
      if (Array.isArray(l)) list = l;
    } catch (e){ if (isAbortError(e)) throw e; }
    for (const r of list.slice(0, 40)){
      if (!r || !r.html_url) continue;
      const rn = ensureUrl(on || ctx.root, r.html_url, { source: 'github', title: r.full_name || r.name || '' });
      if (rn) Object.assign(rn.data, {
        kind: 'repo', description: trunc(r.description || '', 300), language: r.language || '',
        stars: Number(r.stargazers_count || 0), pushed: r.pushed_at || '',
      });
      repos++;
      if (r.homepage){
        let h = '';
        try { const u = new URL(/^https?:\/\//i.test(r.homepage) ? r.homepage : 'https://' + r.homepage); h = normalizeHost(u.hostname); } catch (e){}
        if (h && inScopeHost(h)) ensureHost(h, { source: 'github', parent: rn || on, rel: 'homepage', scope: true });
      }
    }
  }
  if (orgErr && !/HTTP 404/.test(orgErr.message)) log('warn', 'github', `org lookup: ${trunc(cleanErr(orgErr), 120)}`);
  if (tok){
    try {
      const code = await gh('https://api.github.com/search/code?q=' + encodeURIComponent(`"${apex}"`) + '&per_page=20', 25000);
      const items = code && Array.isArray(code.items) ? code.items : [];
      for (const item of items){
        const repo = item.repository && item.repository.full_name; if (!repo) continue;
        const rn = ensureUrl(ctx.root, (item.repository && item.repository.html_url) || ('https://github.com/' + repo), { source: 'github', title: repo });
        if (rn){ rn.data.kind = 'repo'; rn.data.mentions = apex; }
        if (item.html_url) ensureUrl(rn || ctx.root, item.html_url, { source: 'github', title: `${repo}/${item.path || ''}` });
      }
      if (code && code.total_count) log('hit', 'github', `${code.total_count} code result${code.total_count === 1 ? '' : 's'} mention ${apex}`);
    } catch (e){ if (isAbortError(e)) throw e; log('warn', 'github', `code search: ${trunc(cleanErr(e), 120)}`); }
  } else {
    log('info', 'github', 'add a GitHub token to search code for this domain');
  }
  log(org ? 'hit' : 'info', 'github', org ? `org ${org.login}, ${repos} repositor${repos === 1 ? 'y' : 'ies'}` : 'no GitHub org matching the domain name');
}

/* ── PeeringDB network operator + ASN prefixes via RIPEstat ──────────────── */
function collectAsns(limit = 4){
  const out = [];
  for (const n of state.nodes.values()){
    if (n.type !== 'asn') continue;
    const num = String((n.data && n.data.asn) || n.id.replace(/^asn:/, '')).replace(/^AS/i, '');
    if (/^\d+$/.test(num) && !out.some(x => x.num === num)) out.push({ num, node: n });
    if (out.length >= limit) break;
  }
  return out;
}
async function srcPeeringDb(ctx){
  const asns = collectAsns(4);
  if (!asns.length){ log('info', 'peeringdb', 'no ASNs found yet'); return; }
  let found = 0;
  for (const { num, node } of asns){
    if (ctx.signal.aborted) return;
    let j;
    try {
      const res = await fetchRaw('https://www.peeringdb.com/api/net?asn=' + encodeURIComponent(num), { lane: 'api', timeout: 15000, signal: ctx.signal });
      if (!res.ok) continue;
      j = JSON.parse(res.text);
    } catch (e){ if (isAbortError(e)) throw e; continue; }
    const net = Array.isArray(j && j.data) ? j.data[0] : null;
    if (!net) continue;
    found++;
    Object.assign(node.data, {
      network: net.name || '', aka: net.aka || '', website: net.website || '', networkType: net.info_type || '',
      traffic: net.info_traffic || '', peeringPolicy: net.policy_general || '', asSet: net.irr_as_set || '',
    });
    if (net.name){
      const on = ensureOrg(node, net.name, 'Network operator', 'peeringdb');
      if (on) Object.assign(on.data, { website: net.website || '', type: net.info_type || '' });
    }
    if (net.website){
      try {
        const h = normalizeHost(new URL(net.website).hostname.replace(/^www\./, ''));
        if (h && !inScopeHost(h)) ensureHost(h, { source: 'peeringdb', parent: node, rel: 'website', scope: false });
      } catch (e){}
    }
  }
  log(found ? 'hit' : 'info', 'peeringdb', `${found} of ${asns.length} ASN${asns.length === 1 ? '' : 's'} registered in PeeringDB`);
}
async function srcAsnPrefixes(ctx){
  const asns = collectAsns(2);
  if (!asns.length){ log('info', 'asn-prefixes', 'no ASNs found yet'); return; }
  for (const { num, node } of asns){
    if (ctx.signal.aborted) return;
    const [ov, pf] = await Promise.all([
      fetchRaw(`https://stat.ripe.net/data/as-overview/data.json?resource=AS${num}&sourceapp=scoperecon`, { lane: 'api', timeout: 15000, signal: ctx.signal })
        .then(r => r.ok ? JSON.parse(r.text) : null).catch(e => { if (isAbortError(e)) throw e; return null; }),
      fetchRaw(`https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS${num}&sourceapp=scoperecon`, { lane: 'api', timeout: 25000, signal: ctx.signal })
        .then(r => r.ok ? JSON.parse(r.text) : null).catch(e => { if (isAbortError(e)) throw e; return null; }),
    ]);
    if (ov && ov.data && ov.data.holder){
      node.data.holder = ov.data.holder;
      ensureOrg(node, ov.data.holder, 'AS holder', 'asn-prefixes');
    }
    const all = (pf && pf.data && Array.isArray(pf.data.prefixes)) ? pf.data.prefixes.map(p => p && p.prefix).filter(Boolean) : [];
    const v4 = all.filter(p => p.includes('.') && !p.includes(':'));
    node.data.prefixCount = all.length;
    for (const p of v4.slice(0, 60)) ensureNetblock(node, p, { source: 'asn-prefixes', rel: 'announces', asn: 'AS' + num });
    log(v4.length ? 'hit' : 'info', 'asn-prefixes', `AS${num} announces ${v4.length} IPv4 prefix${v4.length === 1 ? '' : 'es'} (${all.length} total)`);
  }
}

/* ── Address neighbours: PTR for ±8 addresses (out of scope) ────────────── */
async function srcNeighbours(ctx){
  const ips = collectTargetIps(ctx, 2, true);
  if (!ips.length) return;
  let found = 0;
  for (const ip of ips){
    if (ctx.signal.aborted) return;
    const ipn = ensureIp(ip, { scope: true }); if (!ipn) continue;
    const o = ip.split('.').map(Number);
    const base = ((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3];
    const addrs = [];
    for (let d = -8; d <= 8; d++){
      if (!d) continue;
      const a = base + d; if (a < 0 || a > 0xffffffff) continue;
      addrs.push([a >>> 24 & 255, a >>> 16 & 255, a >>> 8 & 255, a & 255].join('.'));
    }
    await Promise.allSettled(addrs.map(async addr => {
      let j; try { j = await doh(ptrName(addr), 'PTR', ctx.signal); }
      catch (e){ if (isAbortError(e)) throw e; return; }
      const answers = (j && Array.isArray(j.Answer) ? j.Answer : []).filter(a => a.type === 12);
      for (const a of answers){
        const target = normalizeHost(a.data || ''); if (!target) continue;
        found++;
        const nb = ensureIp(addr, { parent: ipn, rel: 'neighbour', source: 'neighbours', scope: false });
        if (nb){
          nb.data.ptr = uniq([...(nb.data.ptr || []), target]);
          nb.data.neighbourOf = ip;
        }
        ensureHost(target, { source: 'neighbours', parent: nb || ipn, rel: 'neighbour', scope: inScopeHost(target) });
      }
    }));
  }
  if (ctx.signal.aborted) return;
  log(found ? 'hit' : 'info', 'neighbours', `${found} named neighbour${found === 1 ? '' : 's'} around ${ips.length} address${ips.length === 1 ? '' : 'es'}`);
}

/* ── Lookalike domains: typo + homoglyph variants that resolve ───────────── */
const HOMOGLYPHS = { a: ['4', '@'], b: ['6'], c: ['k'], e: ['3'], g: ['q'], i: ['1', 'l'], l: ['1', 'i'], m: ['rn'], n: ['m'], o: ['0'], s: ['5', 'z'], t: ['7'], u: ['v'] };
function lookalikeVariants(label){
  const out = new Set();
  for (let i = 0; i < label.length; i++){
    out.add(label.slice(0, i) + label.slice(i + 1));
    out.add(label.slice(0, i) + label[i] + label[i] + label.slice(i + 1));
    if (i < label.length - 1) out.add(label.slice(0, i) + label[i + 1] + label[i] + label.slice(i + 2));
    if (i > 0) out.add(label.slice(0, i) + '-' + label.slice(i));
    for (const g of HOMOGLYPHS[label[i]] || []) out.add(label.slice(0, i) + g + label.slice(i + 1));
  }
  out.delete(label);
  return [...out].filter(v => v.length > 2).slice(0, 70);
}
async function srcLookalike(ctx){
  if (ctx.kind !== 'host' || !ctx.isApex) return;
  const apex = ctx.apex;
  const dot = apex.indexOf('.');
  const label = apex.slice(0, dot), tld = apex.slice(dot + 1);
  if (!label || !tld) return;
  const names = lookalikeVariants(label).map(v => v + '.' + tld);
  for (const alt of ['com', 'net', 'org', 'co', 'io', 'info', 'online', 'xyz', 'app', 'dev']) if (alt !== tld) names.push(label + '.' + alt);
  const list = uniq(names);
  let live = 0;
  const check = async h => {
    let j; try { j = await doh(h, 'A', ctx.signal); }
    catch (e){ if (isAbortError(e)) throw e; return; }
    const ans = (j && Array.isArray(j.Answer) ? j.Answer : []).filter(a => a.type === 1 || a.type === 5);
    if (!ans.length) return;
    live++;
    const n = ensureHost(h, { source: 'lookalike', parent: ctx.root, rel: 'lookalike', scope: inScopeHost(h) });
    if (!n) return;
    n.data.lookalike = apex; n.resolved = true;
    for (const a of ans) if (a.type === 1 && isIPv4(a.data)) ensureIp(a.data, { parent: n, rel: 'A', source: 'lookalike', scope: false });
    addHostTech(n, h, 'lookalike');
  };
  for (let i = 0; i < list.length; i += 12){
    if (ctx.signal.aborted) return;
    await Promise.allSettled(list.slice(i, i + 12).map(check));
  }
  if (ctx.signal.aborted) return;
  if (live) addFinding({
    severity: live > 4 ? 'medium' : 'low', title: `${live} lookalike domain${live === 1 ? '' : 's'} resolve`,
    detail: `Registered variations of ${apex} that currently resolve. Some will be defensive registrations, some will not.`,
    asset: apex, parentNode: ctx.root, source: 'lookalike', key: 'lookalike|' + apex,
  });
  log(live ? 'hit' : 'info', 'lookalike', `${live} of ${list.length} variant${list.length === 1 ? '' : 's'} resolve`);
}

/* ════════════════════════ KEYED PARITY SOURCES ══════════════════════════ */

/* ── ProjectDiscovery Chaos (free API key; proxy) ────────────────────────── */
async function srcChaos(ctx){
  if (ctx.kind !== 'host' || !ctx.isApex) return;
  const key = providerKey('chaos'); if (!key) throw new Error('needs Chaos API key');
  const apex = ctx.apex;
  const res = await fetchRaw('https://dns.projectdiscovery.io/dns/' + encodeURIComponent(apex) + '/subdomains', { headers: { Authorization: key }, useProxy: true, lane: 'proxy', timeout: 30000, signal: ctx.signal });
  if (res.status === 401 || res.status === 403) throw new Error('Chaos rejected the API key');
  if (res.status === 429) throw new Error('Chaos rate limit (HTTP 429)');
  if (res.status === 404){ log('info', 'chaos', `${apex} — no Chaos dataset`); return; }
  if (!res.ok) throw new Error('Chaos returned HTTP ' + res.status);
  let j; try { j = JSON.parse(res.text); } catch (e){ throw new Error('Chaos returned non-JSON'); }
  const subs = Array.isArray(j && j.subdomains) ? j.subdomains : [];
  let total = 0, added = 0; const seen = new Set();
  for (const sRaw of subs){
    const s = String(sRaw || '').trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
    if (!s) continue;
    const h = (s === apex || s.endsWith('.' + apex)) ? s : (s + '.' + apex);
    if (!(h === apex || h.endsWith('.' + apex)) || !inScopeHost(h) || seen.has(h)) continue;
    seen.add(h); total++;
    if (added >= 300) continue;
    const existed = state.nodes.has('host:' + h);
    ensureHost(h, { source: 'chaos', parent: ctx.root, rel: 'dataset', scope: true });
    if (!existed) added++;
  }
  log(total ? 'hit' : 'info', 'chaos', `${apex} — ${added} new of ${total} subdomain${total === 1 ? '' : 's'} (${subs.length} returned)`);
}

/* ── FullHunt (API key; proxy) ───────────────────────────────────────────── */
async function srcFullhunt(ctx){
  if (ctx.kind !== 'host' || !ctx.isApex) return;
  const key = providerKey('fullhunt'); if (!key) throw new Error('needs FullHunt API key');
  const apex = ctx.apex;
  const res = await fetchRaw('https://fullhunt.io/api/v1/domain/' + encodeURIComponent(apex) + '/subdomains', { headers: { 'X-API-KEY': key, Accept: 'application/json' }, useProxy: true, lane: 'proxy', timeout: 30000, signal: ctx.signal });
  if (res.status === 401 || res.status === 403) throw new Error('FullHunt rejected the API key');
  if (res.status === 429) throw new Error('FullHunt rate limit (HTTP 429)');
  if (res.status === 404){ log('info', 'fullhunt', `${apex} — no FullHunt dataset`); return; }
  if (!res.ok) throw new Error('FullHunt returned HTTP ' + res.status);
  let j; try { j = JSON.parse(res.text); } catch (e){ throw new Error('FullHunt returned non-JSON'); }
  const hosts = Array.isArray(j && j.hosts) ? j.hosts : [];
  let total = 0, added = 0; const seen = new Set();
  for (const raw of hosts){
    const h = normalizeHost(String(raw || '').replace(/^\*\./, '')); if (!h) continue;
    if (!(h === apex || h.endsWith('.' + apex)) || !inScopeHost(h) || seen.has(h)) continue;
    seen.add(h); total++;
    if (added >= 300) continue;
    const existed = state.nodes.has('host:' + h);
    ensureHost(h, { source: 'fullhunt', parent: ctx.root, rel: 'dataset', scope: true });
    if (!existed) added++;
  }
  log(total ? 'hit' : 'info', 'fullhunt', `${apex} — ${added} new of ${total} subdomain${total === 1 ? '' : 's'} (${hosts.length} returned)`);
}

/* ── Censys Platform API v3 (free token; proxy) ──────────────────────────── */
async function censysGet(path, ctx, timeout = 25000){
  const key = providerKey('censys'); if (!key) throw new Error('needs Censys API token');
  const res = await fetchRaw('https://api.platform.censys.io/v3/global' + path, { headers: { Authorization: 'Bearer ' + key, Accept: 'application/json' }, useProxy: true, lane: 'proxy', timeout, signal: ctx.signal });
  if (res.status === 401 || res.status === 403){
    let detail = '';
    try { const j = JSON.parse(res.text); detail = j && j.error && j.error.message ? ' — ' + trunc(j.error.message, 140) : ''; } catch (e){}
    throw new Error('Censys rejected the API token' + detail);
  }
  if (res.status === 429) throw new Error('Censys rate limit (HTTP 429)');
  if (res.status === 404 || res.status === 422) return null;
  if (!res.ok) throw new Error('Censys returned HTTP ' + res.status);
  let j; try { j = JSON.parse(res.text); } catch (e){ throw new Error('Censys returned non-JSON'); }
  return j;
}
const CENSYS_LABELS = {
  WEAK_KEY_EXCHANGE: ['low', 'Weak TLS key exchange'], SELF_SIGNED: ['low', 'Self-signed certificate'],
  EXPIRED: ['medium', 'Expired certificate'], MISSING_HSTS: ['info', 'No HSTS'],
  WEAK_CIPHER: ['low', 'Weak TLS cipher'], DEPRECATED_TLS: ['low', 'Deprecated TLS version'],
  LOGIN_PAGE: ['info', 'Login page'], REMOTE_ACCESS: ['medium', 'Remote access service'],
  DATABASE: ['medium', 'Database exposed'], FILE_SHARING: ['medium', 'File sharing service'],
  UNAUTHENTICATED: ['high', 'Unauthenticated service'], ADMIN_PANEL: ['medium', 'Admin panel'],
  IOT: ['low', 'IoT device'], NETWORK_ADMINISTRATION: ['medium', 'Network administration interface'],
};
const ACRONYM_RE = /\b(waf|cdn|api|dns|tls|ssl|ssh|http|https|ftp|smtp|imap|vpn|iot|os|ui|db|sql|php|aws|gcp|ip)\b/gi;
function titleish(v){
  return String(v || '').replace(/(^|\s)([a-z])/g, (_, a, b) => a + b.toUpperCase()).replace(ACRONYM_RE, m => m.toUpperCase());
}
function swName(sw){
  sw = sw || {};
  const one = x => Array.isArray(x) ? x[0] : x;
  const vendor = String(one(sw.vendor) || '').replace(/_/g, ' ').trim();
  const product = String(one(sw.product) || '').replace(/_/g, ' ').trim();
  if (!product) return titleish(vendor);
  if (/^(waf|cdn|load balancer|web server|proxy|firewall|server|framework)$/i.test(product)) return titleish((vendor ? vendor + ' ' : '') + product);
  return titleish(product);
}
function censysLabel(v){
  const k = String(v || '').toUpperCase();
  if (CENSYS_LABELS[k]) return CENSYS_LABELS[k];
  return ['info', titleish(k.toLowerCase().replace(/_/g, ' '))];
}
async function srcCensysHost(ctx){
  const ips = collectTargetIps(ctx, 8, false);
  if (!ips.length){ log('info', 'censys-host', 'no addresses to look up yet'); return; }
  let services = 0, found = 0; let lastErr = null;
  for (const ip of ips){
    if (ctx.signal.aborted) return;
    let j;
    try { j = await censysGet('/asset/host/' + encodeURIComponent(ip), ctx); }
    catch (e){ if (isAbortError(e)) throw e; lastErr = e; if (/rejected|rate limit/.test(e.message)) throw e; continue; }
    const r = j && j.result && j.result.resource; if (!r) continue;
    found++;
    const ipn = ensureIp(ip, { scope: true }); if (!ipn) continue;
    const as = r.autonomous_system || {};
    if (as.asn){
      const num = String(as.asn).replace(/^AS/i, '');
      const name = as.name || as.description || '';
      ensureAsn(ipn, num, name, as.country_code || '', 'censys-host');
      ipn.data.asn = ipn.data.asn || ('AS' + num);
      if (name && !ipn.data.org) ipn.data.org = name;
      if (as.bgp_prefix) ensureNetblock(ipn, as.bgp_prefix, { rel: 'in prefix', asn: 'AS' + num, source: 'censys-host' });
    }
    const loc = r.location || {};
    if (loc.city && !ipn.data.city) ipn.data.city = loc.city;
    if (loc.country && !ipn.data.country) ipn.data.country = loc.country;
    if (r.service_count != null) ipn.data.censysServices = Number(r.service_count) || 0;
    const seenSvc = new Set();
    for (const svc of (r.services || [])){
      if (!svc || svc.port == null) continue;
      const tr = svc.transport_protocol || 'tcp';
      const k = svc.port + '/' + tr; if (seenSvc.has(k)) continue; seenSvc.add(k);
      services++;
      const pn = ensurePort(ipn, ip, svc.port, { transport: tr, source: 'censys-host', rel: svc.protocol || tr });
      if (pn){
        Object.assign(pn.data, { protocol: svc.protocol || '', service: svc.extended_service_name || svc.service_name || '', banner: trunc(svc.banner || '', 300) });
        for (const sw of (svc.software || [])){
          const nm = typeof sw === 'string' ? titleish(sw) : swName(sw);
          const typ = sw && typeof sw === 'object' ? (Array.isArray(sw.type) ? sw.type[0] : sw.type) : '';
          if (nm) addTech(nm, pn, { cat: String(typ || 'service').toLowerCase(), source: 'censys-host', host: ip, rel: 'service' });
        }
      }
    }
    for (const nmRaw of ((r.dns && r.dns.reverse_dns && r.dns.reverse_dns.names) || []).slice(0, 10)){
      const nm = normalizeHost(nmRaw); if (!nm) continue;
      addUnique(ipn.data.ptr || (ipn.data.ptr = []), nm);
      ensureHost(nm, { source: 'censys-host', parent: ipn, rel: 'PTR', scope: inScopeHost(nm) });
      addHostTech(ipn, nm, 'censys-host');
    }
    let kept = 0;
    for (const nmRaw of (r.dns && r.dns.names) || []){
      const nm = normalizeHost(nmRaw); if (!nm || !inScopeHost(nm) || kept >= 50) continue;
      kept++;
      const hn = ensureHost(nm, { source: 'censys-host', parent: ipn, rel: 'resolves here', scope: true });
      if (hn){ addUnique(hn.ips, ip); hn.resolved = true; }
    }
  }
  if (!found && lastErr) throw lastErr;
  log(found ? 'hit' : 'info', 'censys-host', found ? `${services} service${services === 1 ? '' : 's'} across ${found} address${found === 1 ? '' : 'es'}` : 'no Censys host records');
}
async function srcCensysWeb(ctx){
  if (ctx.kind !== 'host') return;
  const hosts = []; const seen = new Set();
  const push = n => { if (n && n.host && !seen.has(n.host)){ seen.add(n.host); hosts.push(n); } };
  push(ctx.root);
  const resolved = [];
  for (const n of state.nodes.values()){
    if (!isHostNode(n) || n === ctx.root) continue;
    if (!inScopeHost(n.host) || n.scope === false || !isHostResolved(n)) continue;
    if (!(n.host === ctx.host || n.host.endsWith('.' + ctx.host))) continue;
    resolved.push(n);
  }
  resolved.sort((a, b) => enrichRank(b) - enrichRank(a) || a.host.localeCompare(b.host));
  for (const n of resolved){ if (hosts.length >= 8) break; push(n); }
  let found = 0, newNames = 0; let lastErr = null;
  for (const hn of hosts.slice(0, 8)){
    if (ctx.signal.aborted) return;
    let j;
    try { j = await censysGet('/asset/webproperty/' + encodeURIComponent(hn.host) + ':443', ctx); }
    catch (e){ if (isAbortError(e)) throw e; lastErr = e; if (/rejected|rate limit/.test(e.message)) throw e; continue; }
    const r = j && j.result && j.result.resource; if (!r) continue;
    found++;
    for (const sw of (r.software || [])){
      const nm = typeof sw === 'string' ? titleish(sw) : swName(sw);
      const typ = sw && typeof sw === 'object' ? (Array.isArray(sw.type) ? sw.type[0] : sw.type) : '';
      if (nm) addTech(nm, hn, { cat: String(typ || 'web').toLowerCase(), source: 'censys-web', host: hn.host });
    }
    const cert = r.cert || {};
    for (const nmRaw of (cert.names || []).slice(0, 50)){
      const clean = normalizeHost(String(nmRaw || '').replace(/^\*\./, '')); if (!clean) continue;
      if (!inScopeHost(clean)) continue;
      if (clean !== hn.host && clean !== ctx.root.host && !state.nodes.has('host:' + clean)) newNames++;
      if (clean !== hn.host) ensureHost(clean, { source: 'censys-web', parent: hn, rel: 'TLS name', scope: true });
    }
    const parsed = cert.parsed || {};
    const issuer = (parsed.issuer && ((parsed.issuer.organization && parsed.issuer.organization[0]) || (parsed.issuer.common_name && parsed.issuer.common_name[0]))) || '';
    const notAfter = parsed.validity_period && parsed.validity_period.not_after;
    if (issuer){
      ensureCertIssuer(hn, issuer, issuer, 'censys-web', { count: 1, latest: notAfter ? String(notAfter).slice(0, 10) : '', samples: [hn.host] });
      if (notAfter){
        const days = (new Date(notAfter).getTime() - Date.now()) / 86400000;
        if (isFinite(days) && days < 21 && days > -3650){
          addFinding({
            severity: days < 0 ? 'medium' : 'low',
            title: days < 0 ? 'TLS certificate has expired' : `TLS certificate expires in ${Math.max(0, Math.round(days))} days`,
            detail: `${hn.host} — certificate valid until ${String(notAfter).slice(0, 10)} per Censys.`,
            asset: hn.host, parentNode: hn, source: 'censys-web', key: 'censys-cert|' + hn.host,
          });
        }
      }
    }
    const ep = (r.endpoints || [])[0];
    if (ep && ep.http){
      if (ep.http.html_title) hn.data.title = hn.data.title || ep.http.html_title;
      if (ep.http.status_code) hn.data.httpStatus = hn.data.httpStatus || Number(ep.http.status_code);
    }
    for (const lab of (r.labels || [])){
      const raw = lab && typeof lab === 'object' ? (lab.value != null ? lab.value : '') : lab;
      if (!raw) continue;
      const [sev, text] = censysLabel(raw);
      if (sev === 'info' && !/login|admin/i.test(text)) continue;
      addFinding({ severity: sev, title: text, detail: `Censys observed this on ${hn.host}:443.`, asset: hn.host, parentNode: hn, source: 'censys-web', key: 'censys-label|' + hn.host + '|' + raw });
    }
  }
  if (!found && lastErr) throw lastErr;
  log(found ? 'hit' : 'info', 'censys-web', found ? `${found} web propert${found === 1 ? 'y' : 'ies'} found, ${newNames} new TLS name${newNames === 1 ? '' : 's'}` : 'nothing indexed for these hostnames');
}

/* ── AbuseIPDB (free API key; proxy) ─────────────────────────────────────── */
async function srcAbuseIpdb(ctx){
  const key = providerKey('abuseipdb'); if (!key) throw new Error('needs AbuseIPDB API key');
  const ips = collectTargetIps(ctx, 8, false);
  if (!ips.length){ log('info', 'abuseipdb', 'no addresses to check yet'); return; }
  let done = 0, flagged = 0; let lastErr = null;
  for (const ip of ips){
    if (ctx.signal.aborted) return;
    let res;
    try {
      res = await fetchRaw('https://api.abuseipdb.com/api/v2/check?ipAddress=' + encodeURIComponent(ip) + '&maxAgeInDays=90', { headers: { Key: key, Accept: 'application/json' }, useProxy: true, lane: 'proxy', timeout: 15000, signal: ctx.signal });
    } catch (e){ if (isAbortError(e)) throw e; lastErr = e; continue; }
    if (res.status === 401 || res.status === 403) throw new Error('AbuseIPDB rejected the API key');
    if (res.status === 429) throw new Error('AbuseIPDB rate limit (HTTP 429)');
    if (!res.ok){ lastErr = new Error('AbuseIPDB returned HTTP ' + res.status); continue; }
    let j; try { j = JSON.parse(res.text); } catch (e){ lastErr = new Error('AbuseIPDB returned non-JSON'); continue; }
    const d = j && j.data; if (!d) continue;
    done++;
    const ipn = ensureIp(ip, { scope: true }); if (!ipn) continue;
    const score = Number(d.abuseConfidenceScore || 0), reports = Number(d.totalReports || 0);
    const distinct = Number(d.numDistinctUsers || 0);
    Object.assign(ipn.data, {
      abuse: { score, reports, distinctUsers: distinct, lastReportedAt: d.lastReportedAt || '', usageType: d.usageType || '', isp: d.isp || '', domain: d.domain || '', countryCode: d.countryCode || '', isTor: !!d.isTor, isWhitelisted: !!d.isWhitelisted },
    });
    if (d.isp && !ipn.data.isp) ipn.data.isp = d.isp;
    if (d.domain && !ipn.data.org) ipn.data.org = d.domain;
    if (d.countryCode && !ipn.data.country) ipn.data.country = d.countryCode;
    for (const hRaw of (d.hostnames || []).slice(0, 10)){
      const h = normalizeHost(hRaw); if (!h) continue;
      const sc = inScopeHost(h);
      ensureHost(h, { source: 'abuseipdb', parent: ipn, rel: 'hostname', scope: sc, type: sc ? undefined : 'domain' });
    }
    if (score > 0){
      flagged++;
      const sev = score >= 75 ? 'high' : score >= 25 ? 'medium' : 'low';
      addFinding({
        severity: sev, title: `AbuseIPDB: ${ip} has a ${score}% abuse confidence score`,
        detail: `${fmtNum(reports)} report${reports === 1 ? '' : 's'} from ${fmtNum(distinct)} user${distinct === 1 ? '' : 's'} in the last 90 days${d.usageType ? ' · ' + d.usageType : ''}${d.lastReportedAt ? ' · last reported ' + String(d.lastReportedAt).slice(0, 10) : ''}.`,
        asset: ip, parentNode: ipn, source: 'abuseipdb', key: 'abuseipdb|' + ip,
      });
    }
    if (d.isTor) addFinding({ severity: 'low', title: 'Tor exit node', detail: `AbuseIPDB lists ${ip} as a Tor exit node.`, asset: ip, parentNode: ipn, source: 'abuseipdb', key: 'abuseipdb-tor|' + ip });
  }
  if (!done && lastErr) throw lastErr;
  log(done ? 'hit' : 'info', 'abuseipdb', done ? `${done} address${done === 1 ? '' : 'es'} checked${flagged ? `, ${flagged} flagged` : ''}` : 'no AbuseIPDB results');
}

/* ── SecurityTrails DNS snapshot and whois + associated domains ──────────── */
async function stGet(path, ctx, timeout = 25000){
  const key = providerKey('securitytrails'); if (!key) throw new Error('needs SecurityTrails API key');
  const res = await fetchRaw('https://api.securitytrails.com/v1' + path, { headers: { APIKEY: key, Accept: 'application/json' }, useProxy: true, lane: 'proxy', timeout, signal: ctx.signal });
  if (res.status === 401 || res.status === 403) throw new Error('SecurityTrails rejected the API key');
  if (res.status === 429) throw new Error('SecurityTrails rate limit (HTTP 429)');
  if (res.status === 404) return null;
  if (!res.ok) throw new Error('SecurityTrails returned HTTP ' + res.status);
  try { return JSON.parse(res.text); } catch (e){ throw new Error('SecurityTrails returned non-JSON'); }
}
async function srcStDns(ctx){
  if (ctx.kind !== 'host' || !ctx.isApex) return;
  const apex = ctx.apex, root = ctx.root;
  const j = await stGet('/domain/' + encodeURIComponent(apex), ctx);
  if (!j){ log('info', 'st-dns', `${apex} — no SecurityTrails record`); return; }
  const d = j.current_dns || {};
  let records = 0;
  for (const v of (d.a && d.a.values) || []){
    if (!isIp(v.ip)) continue;
    const ip = String(v.ip).toLowerCase();
    const ipn = ensureIp(ip, { parent: root, rel: 'A', source: 'st-dns', scope: root.scope });
    if (ipn){
      addUnique(root.ips || (root.ips = []), ip); root.resolved = true;
      addRecord(apex, 'A', ip, { source: 'st-dns' }); records++;
      if (v.ip_organization) ensureOrg(ipn, v.ip_organization, 'Host', 'st-dns');
    }
  }
  for (const v of (d.aaaa && d.aaaa.values) || []){
    if (!isIp(v.ipv6)) continue;
    const ip = String(v.ipv6).toLowerCase();
    const ipn = ensureIp(ip, { parent: root, rel: 'AAAA', source: 'st-dns', scope: root.scope });
    if (ipn){ addUnique(root.ips || (root.ips = []), ip); root.resolved = true; addRecord(apex, 'AAAA', ip, { source: 'st-dns' }); records++; }
  }
  for (const v of (d.mx && d.mx.values) || []){
    const mx = normalizeHost(v.hostname); if (!mx) continue;
    ensureMx(root, mx, v.priority, 'st-dns');
    addRecord(apex, 'MX', `${v.priority != null ? v.priority + ' ' : ''}${mx}`, { source: 'st-dns' }); records++;
    const fp = mxFingerprint(mx); if (fp) addTech(fp.name, root, { cat: fp.cat, source: 'st-dns', host: apex });
  }
  for (const v of (d.ns && d.ns.values) || []){
    const ns = normalizeHost(v.nameserver); if (!ns) continue;
    ensureNs(root, ns, 'st-dns'); addHostTech(root, ns, 'st-dns');
    addRecord(apex, 'NS', ns, { source: 'st-dns' }); records++;
  }
  for (const v of (d.txt && d.txt.values) || []){
    const val = String(v.value || '').trim(); if (!val) continue;
    addRecord(apex, 'TXT', val, { source: 'st-dns' }); ensureRr(root, apex, 'TXT', val, 'st-dns', 'TXT');
    detectTxt(root, val, 'st-dns'); records++;
  }
  if (j.alexa_rank) root.data.alexaRank = j.alexa_rank;
  log(records ? 'hit' : 'info', 'st-dns', `${apex} — current DNS snapshot (${records} record${records === 1 ? '' : 's'})`);
}
async function srcStWhois(ctx){
  if (ctx.kind !== 'host' || !ctx.isApex) return;
  const apex = ctx.apex, root = ctx.root;
  let w = null, a = null;
  try { w = await stGet('/domain/' + encodeURIComponent(apex) + '/whois', ctx); }
  catch (e){ if (isAbortError(e) || /rejected the API key|rate limit/.test(e.message)) throw e; }
  try { a = await stGet('/domain/' + encodeURIComponent(apex) + '/associated', ctx); }
  catch (e){ if (isAbortError(e) || /rejected the API key/.test(e.message)) throw e; }
  if (!w && !a){ log('info', 'st-whois', `${apex} — no SecurityTrails whois/associated data`); return; }
  let orgs = 0;
  if (w){
    if (w.registrarName && !root.data.registrar) root.data.registrar = w.registrarName;
    if (w.createdDate && !root.data.registered) root.data.registered = String(w.createdDate).slice(0, 10);
    if (w.expiresDate && !root.data.expires) root.data.expires = String(w.expiresDate).slice(0, 10);
    if (w.registrarName){ ensureOrg(root, w.registrarName, 'registrar', 'st-whois'); orgs++; }
    for (const ct of (w.contacts || []).slice(0, 12)){
      const org = String(ct.organization || '').trim();
      if (org && !/redacted|privacy|proxy|whoisguard|domains by proxy/i.test(org)){ ensureOrg(root, org, ct.type || 'contact', 'st-whois'); orgs++; }
      const em = String(ct.email || '').trim().toLowerCase();
      if (em && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(em)) ensureEmail(root, em, ct.type || 'whois', 'st-whois');
    }
  }
  let n = 0;
  for (const r of ((a && a.records) || []).slice(0, 120)){
    const hn = normalizeHost(r && r.hostname); if (!hn || hn === apex) continue;
    if (inScopeHost(hn)) ensureHost(hn, { source: 'st-whois', parent: root, rel: 'same owner', scope: true });
    else {
      const node = ensureHost(hn, { source: 'st-whois', parent: root, rel: 'same owner', scope: false, type: 'domain' });
      if (node) node.data.related = 'same registrant';
    }
    n++;
  }
  log('hit', 'st-whois', `${apex} — ${w ? 'whois loaded' : 'no whois'}, ${n} associated domain${n === 1 ? '' : 's'}${orgs ? `, ${orgs} organisation${orgs === 1 ? '' : 's'}` : ''}`);
}
