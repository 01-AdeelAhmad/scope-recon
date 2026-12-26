'use strict';
/* ============================================================================
   ScopeRecon — 10 · network
   Concurrency lanes, CORS-aware fetch with caching, DNS-over-HTTPS, RDAP
   bootstrap, header fingerprint rules and small parsers shared by sources.
   ============================================================================ */

/* ── rate-limited lanes ─────────────────────────────────────────────────── */
const LANES = {
  doh:   { concurrency: 6, gap: 0   },
  ht:    { concurrency: 1, gap: 620 },   // HackerTarget free tier is tiny; stay polite
  api:   { concurrency: 4, gap: 0   },
  proxy: { concurrency: 4, gap: 60  },
};
const laneState = {};

function laneRun(name, fn){
  const conf = LANES[name] || LANES.api;
  const st = laneState[name] || (laneState[name] = { active: 0, queue: [], nextAt: 0, timer: null });
  return new Promise((resolve, reject) => {
    st.queue.push({ fn, resolve, reject });
    pumpLane(name);
  });
}
function pumpLane(name){
  const conf = LANES[name] || LANES.api;
  const st = laneState[name];
  if (!st || st.timer) return;
  while (st.active < conf.concurrency && st.queue.length){
    const now = Date.now();
    if (st.nextAt > now){
      st.timer = setTimeout(() => { st.timer = null; pumpLane(name); }, st.nextAt - now);
      return;
    }
    const job = st.queue.shift();
    st.active++;
    st.nextAt = Date.now() + (conf.gap || 0);
    Promise.resolve().then(job.fn).then(job.resolve, job.reject).finally(() => { st.active--; pumpLane(name); });
    if (conf.gap && st.queue.length){
      st.timer = setTimeout(() => { st.timer = null; pumpLane(name); }, conf.gap);
      return;
    }
  }
}

/* ── fetch plumbing ─────────────────────────────────────────────────────── */
function proxiedUrl(url){
  const p = String(state.options.proxy || '').trim();
  if (!p) return url;
  if (p.includes('{url}')) return p.replace(/\{url\}/g, encodeURIComponent(url));
  try {
    const u = new URL(p);
    u.searchParams.set('url', url);
    return u.toString();
  } catch (e){
    return p + (p.includes('?') ? '&' : '?') + 'url=' + encodeURIComponent(url);
  }
}
/* Our bundled proxy (cors-proxy.mjs) supports &probe=1: it returns status +
   response headers as JSON instead of only the body. Used as a fallback for
   HTTP header inspection when HackerTarget's free quota is exhausted. */
function proxyProbeUrl(target){
  const p = String(state.options.proxy || '').trim();
  if (!p) return '';
  try {
    if (p.includes('{url}')){
      const base = p.replace(/\{url\}/g, encodeURIComponent(target));
      return base + (base.includes('?') ? '&' : '?') + 'probe=1';
    }
    const u = new URL(p);
    u.searchParams.set('url', target);
    u.searchParams.set('probe', '1');
    return u.toString();
  } catch (e){ return ''; }
}
/* Direct fetch first; if the provider blocks the browser (CORS / 403 /
   5xx) and a proxy is configured, retry the same request through it. */
async function fetchSmart(url, opts = {}){
  const base = { method: opts.method || 'GET', headers: opts.headers || {}, timeout: opts.timeout || 25000, lane: opts.lane, signal: opts.signal };
  if (!proxyConfigured()) return fetchRaw(url, base);
  try {
    const direct = await fetchRaw(url, base);
    if (direct.ok || ![403, 429, 451, 500, 502, 503].includes(direct.status)) return direct;
    try {
      const via = await fetchRaw(url, { ...base, useProxy: true });
      return via.ok ? via : direct;
    } catch (e){ if (isAbortError(e)) throw e; return direct; }
  } catch (e){
    if (isAbortError(e)) throw e;
    try { return await fetchRaw(url, { ...base, useProxy: true }); }
    catch (e2){ if (isAbortError(e2)) throw e2; throw e; }
  }
}
async function smartText(url, opts = {}, label = ''){
  const res = await fetchSmart(url, opts);
  if (!res.ok) throw new Error(`${label || 'Request'} returned HTTP ${res.status}`);
  return res.text;
}
async function smartJSON(url, opts = {}, label = ''){
  const res = await fetchSmart(url, opts);
  if (!res.ok) throw new Error(`${label || 'Source'} returned HTTP ${res.status}`);
  try { return JSON.parse(res.text); }
  catch (e){ throw new Error(`${label || 'Source'} returned non-JSON (rate-limited, offline, or blocked)`); }
}
function friendlyNetErr(err){
  const msg = String((err && err.message) || err || '');
  if (/failed to fetch|networkerror|load failed|importing a module script failed/i.test(msg)) return 'network error, CORS block, or source unreachable';
  return msg;
}
async function fetchRaw(url, opts = {}){
  const method = opts.method || 'GET';
  const headers = opts.headers || {};
  const timeout = opts.timeout || 25000;
  const useProxy = !!opts.useProxy;
  const lane = opts.lane === undefined ? 'api' : opts.lane;
  const runSignal = opts.signal || (state.run && state.run.signal) || null;
  const finalUrl = useProxy ? proxiedUrl(url) : url;
  const cacheKey = method + ' ' + url + ' ' + JSON.stringify(headers) + (useProxy ? ' [proxy]' : '');
  if (state.cache.has(cacheKey)) return state.cache.get(cacheKey);

  const task = async () => {
    if (state.cache.has(cacheKey)) return state.cache.get(cacheKey);
    const ac = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; try { ac.abort(); } catch (e) {} }, timeout);
    const onAbort = () => { try { ac.abort(); } catch (e) {} };
    if (runSignal){
      if (runSignal.aborted) ac.abort();
      else runSignal.addEventListener('abort', onAbort, { once: true });
    }
    try {
      const res = await fetch(finalUrl, {
        method, headers, signal: ac.signal, mode: 'cors', credentials: 'omit',
        cache: 'no-store', redirect: 'follow', referrerPolicy: 'no-referrer',
      });
      const text = await res.text();
      const out = {
        ok: res.ok, status: res.status, text,
        contentType: res.headers.get('content-type') || '',
        remaining: res.headers.get('x-ratelimit-remaining') || res.headers.get('x-rate-limit-remaining') || res.headers.get('ratelimit-remaining') || '',
      };
      if (res.ok && state.cache.size < 1500) state.cache.set(cacheKey, out);
      return out;
    } catch (err){
      if (timedOut) throw new Error('timed out after ' + Math.round(timeout / 1000) + 's');
      if ((err && err.name === 'AbortError') || (runSignal && runSignal.aborted)){
        const e = new Error('stopped'); e.aborted = true; throw e;
      }
      throw new Error(friendlyNetErr(err));
    } finally {
      clearTimeout(timer);
      if (runSignal) runSignal.removeEventListener('abort', onAbort);
    }
  };
  return lane === null ? task() : laneRun(lane, task);
}
async function getText(url, opts = {}, label = ''){
  const res = await fetchRaw(url, opts);
  if (!res.ok) throw new Error(`${label || 'Request'} returned HTTP ${res.status}`);
  return res.text;
}
async function getJSON(url, opts = {}, label = ''){
  const res = await fetchRaw(url, opts);
  if (!res.ok) throw new Error(`${label || 'Source'} returned HTTP ${res.status}`);
  try { return JSON.parse(res.text); }
  catch (e){ throw new Error(`${label || 'Source'} returned non-JSON (rate-limited, offline, or blocked)`); }
}
function isAbortError(err){
  return !!(err && (err.aborted || err.name === 'AbortError' || /^stopped$/.test(String(err.message || ''))));
}

/* ── DNS-over-HTTPS (dns.google, CORS-enabled) ──────────────────────────── */
const DOH_TYPE_NUM = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, SRV: 33, DS: 43, CAA: 257 };
async function doh(name, type, signal){
  const qtype = DOH_TYPE_NUM[type] || type;
  const url = 'https://dns.google/resolve?name=' + encodeURIComponent(name) + '&type=' + encodeURIComponent(qtype);
  const j = await getJSON(url, { lane: 'doh', timeout: 12000, signal }, 'DNS ' + type + ' ' + name);
  if (!j || typeof j !== 'object' || j.Status === undefined) throw new Error('unexpected DNS response');
  return j;
}
async function dohSafe(name, type, signal){
  try { return await doh(name, type, signal); }
  catch (e){ if (isAbortError(e)) throw e; return null; }
}
function txtValue(data){
  const s = String(data ?? '').trim();
  if (s.startsWith('"')){
    const parts = []; const re = /"((?:[^"\\]|\\.)*)"/g; let m;
    while ((m = re.exec(s))) parts.push(m[1].replace(/\\(.)/g, '$1'));
    if (parts.length) return parts.join('');
  }
  return s.replace(/^"|"$/g, '');
}

/* ── RDAP bootstrap ─────────────────────────────────────────────────────── */
async function getRdapBase(tld, signal){
  if (!state._rdapBootstrap){
    state._rdapBootstrap = (async () => {
      const j = await getJSON('https://data.iana.org/rdap/dns.json', { lane: 'api', timeout: 12000, signal }, 'IANA RDAP bootstrap');
      const map = {};
      for (const svc of (j && j.services) || []){
        const tlds = svc[0] || [], urls = svc[1] || [];
        if (!urls.length) continue;
        const base = urls.find(u => String(u).startsWith('https://')) || urls[0];
        for (const t of tlds) map[String(t).toLowerCase()] = base;
      }
      return map;
    })().catch(err => { state._rdapBootstrap = null; throw err; });
  }
  const map = await state._rdapBootstrap;
  return map[String(tld || '').toLowerCase()] || '';
}

/* ── header → technology fingerprints ───────────────────────────────────── */
const TECH_RULES = [
  [/cf-ray:/, 'Cloudflare', 'CDN / WAF'],
  [/server:\s*cloudflare\b/, 'Cloudflare', 'CDN / WAF'],
  [/set-cookie:[^\n]*__cf_bm|set-cookie:[^\n]*cf_clearance/, 'Cloudflare Bot Management', 'WAF'],
  [/x-amz-cf-id:/, 'Amazon CloudFront', 'CDN'],
  [/x-amz-[a-z0-9-]+:/, 'Amazon Web Services', 'Cloud'],
  [/x-vercel-id:/, 'Vercel', 'Hosting'],
  [/x-nf-request-id:/, 'Netlify', 'Hosting'],
  [/x-github-request-id:/, 'GitHub Pages', 'Hosting'],
  [/x-sucuri-id:/, 'Sucuri', 'WAF'],
  [/x-iinfo:|x-cdn:\s*incapsula/, 'Imperva', 'WAF'],
  [/set-cookie:[^\n]*incap_ses/, 'Imperva', 'WAF'],
  [/x-akamai-|akamai-/, 'Akamai', 'CDN'],
  [/x-fastly|fastly-/, 'Fastly', 'CDN'],
  [/x-envoy-/, 'Envoy', 'Proxy'],
  [/x-kong-/, 'Kong', 'Gateway'],
  [/via:[^\n]*varnish/, 'Varnish', 'Cache'],
  [/server:[^\n]*\bnginx\b/, 'Nginx', 'Web server'],
  [/server:[^\n]*openresty/, 'OpenResty', 'Web server'],
  [/server:[^\n]*apache\b/, 'Apache', 'Web server'],
  [/server:[^\n]*(microsoft-iis|\biis\b)/, 'Microsoft IIS', 'Web server'],
  [/server:[^\n]*litespeed/, 'LiteSpeed', 'Web server'],
  [/server:[^\n]*\bcaddy\b/, 'Caddy', 'Web server'],
  [/server:[^\n]*gunicorn/, 'Gunicorn', 'App server'],
  [/server:[^\n]*uvicorn/, 'Uvicorn', 'App server'],
  [/server:[^\n]*kestrel/, 'Kestrel', 'App server'],
  [/server:[^\n]*(tomcat|apache-coyote)/, 'Apache Tomcat', 'App server'],
  [/server:[^\n]*jetty/, 'Jetty', 'App server'],
  [/server:[^\n]*haproxy/, 'HAProxy', 'Proxy'],
  [/server:[^\n]*gws\b/, 'Google Web Server', 'Web server'],
  [/server:[^\n]*amazons3/, 'Amazon S3', 'Storage'],
  [/server:[^\n]*awselb/, 'AWS ELB', 'Load balancer'],
  [/x-powered-by:[^\n]*php/, 'PHP', 'Runtime'],
  [/set-cookie:[^\n]*phpsessid/, 'PHP', 'Runtime'],
  [/x-powered-by:[^\n]*asp\.net/, 'ASP.NET', 'Runtime'],
  [/set-cookie:[^\n]*asp\.net_sessionid|set-cookie:[^\n]*\.aspxauth/, 'ASP.NET', 'Runtime'],
  [/x-powered-by:[^\n]*express/, 'Express.js', 'Framework'],
  [/x-powered-by:[^\n]*next\.js|x-nextjs|__nextjs/, 'Next.js', 'Framework'],
  [/x-powered-by:[^\n]*servlet/, 'Java Servlet', 'Runtime'],
  [/set-cookie:[^\n]*jsessionid/, 'Java', 'Runtime'],
  [/x-powered-by:[^\n]*django|set-cookie:[^\n]*csrftoken|set-cookie:[^\n]*django/, 'Django', 'Framework'],
  [/x-powered-by:[^\n]*flask/, 'Flask', 'Framework'],
  [/set-cookie:[^\n]*laravel_session|set-cookie:[^\n]*xsrf-token/, 'Laravel', 'Framework'],
  [/set-cookie:[^\n]*_rails|set-cookie:[^\n]*rack\.session/, 'Ruby on Rails', 'Framework'],
  [/x-runtime:/, 'Ruby on Rails', 'Framework'],
  [/x-drupal/, 'Drupal', 'CMS'],
  [/x-wix-request-id|server:[^\n]*\bwix\b/, 'Wix', 'CMS'],
  [/x-shopify-stage|server:[^\n]*shopify|set-cookie:[^\n]*_shopify/, 'Shopify', 'E-commerce'],
  [/x-magento/, 'Magento', 'E-commerce'],
  [/x-pingback:|set-cookie:[^\n]*wp-settings|set-cookie:[^\n]*wordpress/, 'WordPress', 'CMS'],
  [/set-cookie:[^\n]*awsalb|set-cookie:[^\n]*awselb/, 'AWS ELB', 'Load balancer'],
  [/x-generator:[^\n]*drupal/, 'Drupal', 'CMS'],
  [/x-aspnet-version:/, 'ASP.NET', 'Runtime'],
  [/x-rack-cache:|set-cookie:[^\n]*_rails|set-cookie:[^\n]*rack\.session/, 'Ruby on Rails', 'Framework'],
  [/x-nextjs|__nextjs/, 'Next.js', 'Framework'],
  [/x-redirect-by:[^\n]*wordpress/, 'WordPress', 'CMS'],
  [/x-turbo-charged-by:/, 'Turbo', 'Framework'],
  [/x-litespeed/, 'LiteSpeed', 'Web server'],
];
function detectTechFromHeaders(text){
  const low = String(text || '').toLowerCase();
  const out = []; const seen = new Set();
  for (const [re, name, cat] of TECH_RULES){
    if (seen.has(name)) continue;
    if (re.test(low)){ seen.add(name); out.push({ name, cat }); }
  }
  return out;
}
function parseHttpHeaders(text){
  const lines = String(text || '').replace(/\r/g, '').split('\n');
  const out = { statusLine: '', status: '', headers: {} };
  for (const line of lines){
    if (!line.trim()) continue;
    if (!out.statusLine && /^HTTP\/\d(\.\d)?\s+\d{3}/i.test(line.trim())){
      out.statusLine = line.trim();
      const m = out.statusLine.match(/\s(\d{3})\b/);
      if (m) out.status = m[1];
      continue;
    }
    const m = line.match(/^([A-Za-z0-9!#$%&'*+.^_`|~-]+):\s*(.*)$/);
    if (m){
      const k = m[1].toLowerCase();
      if (!out.headers[k]) out.headers[k] = [];
      out.headers[k].push(m[2].trim());
    }
  }
  const first = k => (out.headers[k] && out.headers[k][0]) || '';
  out.server = first('server');
  out.poweredBy = first('x-powered-by');
  out.summary = {
    status: out.status, server: out.server, poweredBy: out.poweredBy,
    cdn: first('cf-ray') ? 'Cloudflare' : first('x-amz-cf-id') ? 'Amazon CloudFront' : first('x-vercel-id') ? 'Vercel' : first('x-nf-request-id') ? 'Netlify' : '',
    contentType: first('content-type'), location: first('location'),
  };
  return out;
}

/* ── hostname → service fingerprints ─────────────────────────────────────
   Applied to CNAME targets, nameservers, PTR names and other hostnames we
   see in DNS. Several of these are also classic dangling-CNAME services. */
const HOST_FP = [
  [/\.cloudfront\.net$/i, 'Amazon CloudFront', 'cdn'],
  [/\.elb\.amazonaws\.com$/i, 'AWS Elastic Load Balancing', 'hosting'],
  [/s3[.-][a-z0-9-]*\.amazonaws\.com$|\.s3\.amazonaws\.com$/i, 'Amazon S3', 'hosting'],
  [/\.awsglobalaccelerator\.com$/i, 'AWS Global Accelerator', 'hosting'],
  [/\.execute-api\.[a-z0-9-]+\.amazonaws\.com$/i, 'AWS API Gateway', 'hosting'],
  [/\.cloudflare(?:\.com|\.net)$|\.cdn\.cloudflare\.net$/i, 'Cloudflare', 'cdn'],
  [/\.fastly\.net$|\.fastlylb\.net$/i, 'Fastly', 'cdn'],
  [/\.akamaiedge\.net$|\.akadns\.net$|\.edgekey\.net$|\.edgesuite\.net$/i, 'Akamai', 'cdn'],
  [/\.azureedge\.net$|\.azurefd\.net$/i, 'Azure CDN', 'cdn'],
  [/\.cloudapp\.(?:net|azure\.com)$|\.azurewebsites\.net$/i, 'Microsoft Azure', 'hosting'],
  [/\.trafficmanager\.net$/i, 'Azure Traffic Manager', 'hosting'],
  [/\.blob\.core\.windows\.net$/i, 'Azure Blob Storage', 'hosting'],
  [/\.appspot\.com$/i, 'Google App Engine', 'hosting'],
  [/\.googlehosted\.com$|\.ghs\.google(?:hosted)?\.com$/i, 'Google Cloud', 'hosting'],
  [/\.storage\.googleapis\.com$/i, 'Google Cloud Storage', 'hosting'],
  [/\.firebaseapp\.com$|\.web\.app$/i, 'Firebase Hosting', 'hosting'],
  [/\.github\.io$/i, 'GitHub Pages', 'hosting'],
  [/\.gitlab\.io$/i, 'GitLab Pages', 'hosting'],
  [/\.netlify\.app$|\.netlify\.com$/i, 'Netlify', 'hosting'],
  [/\.vercel-dns\.com$|\.vercel\.app$/i, 'Vercel', 'hosting'],
  [/\.herokudns\.com$|\.herokuapp\.com$|\.herokussl\.com$/i, 'Heroku', 'hosting'],
  [/\.pantheonsite\.io$/i, 'Pantheon', 'hosting'],
  [/\.wpengine\.com$/i, 'WP Engine', 'hosting'],
  [/\.myshopify\.com$/i, 'Shopify', 'ecommerce'],
  [/\.bigcommerce\.com$/i, 'BigCommerce', 'ecommerce'],
  [/\.squarespace\.com$|\.sqspdns\.com$/i, 'Squarespace', 'cms'],
  [/\.wixdns\.net$|\.wix\.com$/i, 'Wix', 'cms'],
  [/\.webflow\.io$/i, 'Webflow', 'cms'],
  [/\.ghost\.io$/i, 'Ghost', 'cms'],
  [/\.hubspot(?:\.net)?$|\.hs-sites\.com$/i, 'HubSpot', 'marketing'],
  [/\.zendesk\.com$/i, 'Zendesk', 'support'],
  [/\.freshdesk\.com$|\.freshemail\.io$/i, 'Freshdesk', 'support'],
  [/\.intercom\.help$|\.custom\.intercom\.help$/i, 'Intercom', 'support'],
  [/\.helpscoutdocs\.com$/i, 'Help Scout', 'support'],
  [/\.statuspage\.io$/i, 'Statuspage', 'status'],
  [/\.readthedocs\.io$/i, 'Read the Docs', 'docs'],
  [/\.gitbook\.io$/i, 'GitBook', 'docs'],
  [/\.unbouncepages\.com$/i, 'Unbounce', 'marketing'],
  [/\.pardot\.com$/i, 'Pardot', 'marketing'],
  [/\.mktoweb\.com$|\.marketo\.com$/i, 'Marketo', 'marketing'],
  [/\.sendgrid\.net$/i, 'SendGrid', 'email'],
  [/\.mailgun\.org$/i, 'Mailgun', 'email'],
  [/\.desk\.com$/i, 'Desk.com', 'support'],
  [/\.surge\.sh$/i, 'Surge', 'hosting'],
  [/\.bitbucket\.io$/i, 'Bitbucket Pages', 'hosting'],
  [/\.fly\.dev$/i, 'Fly.io', 'hosting'],
  [/\.onrender\.com$/i, 'Render', 'hosting'],
  [/\.digitaloceanspaces\.com$/i, 'DigitalOcean Spaces', 'hosting'],
  [/\.incapdns\.net$/i, 'Imperva Incapsula', 'waf'],
  [/\.sucuri\.net$/i, 'Sucuri', 'waf'],
  [/\.stackpathdns\.com$|\.highwinds/i, 'StackPath', 'cdn'],
  [/\.bunnycdn\.com$|\.b-cdn\.net$/i, 'Bunny CDN', 'cdn'],
  [/\.keycdn\.com$/i, 'KeyCDN', 'cdn'],
  [/\.cdn77\.(?:org|net)$/i, 'CDN77', 'cdn'],
  [/\.edgecastcdn\.net$/i, 'Edgecast', 'cdn'],
  [/\.llnwd\.net$/i, 'Limelight', 'cdn'],
  [/\.zoom\.us$/i, 'Zoom', 'saas'],
  [/\.atlassian\.net$/i, 'Atlassian Cloud', 'saas'],
  [/\.salesforce\.com$|\.force\.com$/i, 'Salesforce', 'crm'],
  [/\.workday\.com$/i, 'Workday', 'hr'],
  [/\.service-now\.com$/i, 'ServiceNow', 'itsm'],
  [/\.okta(?:preview)?\.com$/i, 'Okta', 'identity'],
  [/\.auth0\.com$/i, 'Auth0', 'identity'],
  [/\.onelogin\.com$/i, 'OneLogin', 'identity'],
  [/\.duosecurity\.com$/i, 'Duo', 'identity'],
  [/\.looker(?:studio)?\.(?:google|com)$/i, 'Looker', 'analytics'],
  [/\.jfrog\.io$/i, 'Artifact registry', 'devops'],
];
function hostFingerprint(host){
  host = String(host || '').toLowerCase().replace(/\.$/, '');
  if (!host) return null;
  for (const [re, name, cat] of HOST_FP){ if (re.test(host)) return { name, cat }; }
  return null;
}
function addHostTech(parent, host, source){
  if (!parent) return null;
  const fp = hostFingerprint(host); if (!fp) return null;
  return addTech(fp.name, parent, { cat: fp.cat, source: source || 'dns', host: parent.host || parent.label || host });
}

/* mail exchanger hostname → mail provider */
const MX_FP = [
  [/\.google(?:mail)?\.com$|\.googlemail\.com$/i, 'Google Workspace', 'email'],
  [/\.mail\.protection\.outlook\.com$/i, 'Microsoft 365', 'email'],
  [/\.pphosted\.com$|\.ppe-hosted\.com$/i, 'Proofpoint', 'email security'],
  [/mimecast/i, 'Mimecast', 'email security'],
  [/\.messagelabs\.com$/i, 'Broadcom Email Security', 'email security'],
  [/\.barracudanetworks\.com$|barracuda/i, 'Barracuda', 'email security'],
  [/\.zoho(?:mail)?\.(?:com|eu)$/i, 'Zoho Mail', 'email'],
  [/\.fastmail\.com$|messagingengine/i, 'Fastmail', 'email'],
  [/\.secureserver\.net$/i, 'GoDaddy Email', 'email'],
  [/\.mailgun\.org$/i, 'Mailgun', 'email'],
  [/\.sendgrid\.net$/i, 'SendGrid', 'email'],
  [/\.protonmail\.ch$|\.proton\.me$/i, 'Proton Mail', 'email'],
  [/\.yandex\.net$/i, 'Yandex Mail', 'email'],
  [/\.qq\.com$|\.exmail\.qq\.com$/i, 'Tencent Exmail', 'email'],
  [/\.cisco(?:iphmx)?\.com$|iphmx\.com$/i, 'Cisco Email Security', 'email security'],
  [/\.hornetsecurity\.com$|\.antispameurope/i, 'Hornetsecurity', 'email security'],
  [/\.emailsrvr\.com$/i, 'Rackspace Email', 'email'],
  [/\.hostedemail\.com$/i, 'Open-Xchange', 'email'],
];
function mxFingerprint(host){
  host = String(host || '').toLowerCase().replace(/\.$/, '');
  for (const [re, name, cat] of MX_FP){ if (re.test(host)) return { name, cat }; }
  return null;
}

/* ── takeover-prone CNAME targets ──────────────────────────────────────── */
const TAKEOVER_SUFFIXES = [
  'github.io','herokuapp.com','herokudns.com','cloudfront.net','s3.amazonaws.com','elasticbeanstalk.com',
  'azurewebsites.net','cloudapp.azure.com','trafficmanager.net','azure-api.net','netlify.app','netlify.com',
  'vercel.app','vercel-dns.com','pages.dev','workers.dev','web.app','firebaseapp.com','appspot.com',
  'blogspot.com','fastly.net','fastlylb.net','wordpress.com','zendesk.com','statuspage.io','readthedocs.io',
  'surge.sh','bitbucket.io','myshopify.com','ghost.io','fly.dev','onrender.com','railway.app','up.railway.app',
  'glitch.me','now.sh','shopifypreview.com','unbounce.com','unbouncepages.com','webflow.io','proxy.webflow.com',
  'gitlab.io','pantheon.io','readme.io','sendgrid.net','agilecrm.com','helpscoutdocs.com','freshdesk.com',
  'kayako.com','tawk.to','ngrok.io','ngrok-free.app','ngrok.app','strikingly.com','tilda.ws','wixsite.com',
  'cargo.site','squarespace.com','bigcartel.com','tumblr.com','smugmug.com','instapage.com','leadpages.net',
  'hubspot.net','hubspotpagebuilder.com','knowledgeowl.com','awsglobalaccelerator.com',
];
function takeoverService(cname){
  const c = String(cname || '').toLowerCase().replace(/\.$/, '');
  if (!c) return '';
  if (/^s3[.-]website[.-].*\.amazonaws\.com$/.test(c) || /^s3\..*\.amazonaws\.com$/.test(c)) return 's3.amazonaws.com';
  for (const s of TAKEOVER_SUFFIXES){ if (c === s || c.endsWith('.' + s)) return s; }
  return '';
}

/* ── whois text parser (best-effort, provider-agnostic) ─────────────────── */
function parseWhoisText(txt){
  const out = { registrar: '', registrant: '', created: '', expires: '', updated: '', dnssec: '', nameservers: [], statuses: [], emails: [] };
  const lines = String(txt || '').replace(/\r/g, '').split('\n');
  const dates = [];
  for (const rawLine of lines){
    const line = rawLine.trim();
    if (!line || line.startsWith('%') || line.startsWith('#') || line.startsWith('>>>')) continue;
    const m = line.match(/^([A-Za-z][A-Za-z0-9 \/-]{1,52}):\s*(.*)$/);
    if (!m) continue;
    const key = m[1].toLowerCase().replace(/\s+/g, ' ').trim();
    const val = m[2].trim();
    if (!val) continue;
    if (key === 'registrar' && !out.registrar) out.registrar = val;
    else if ((key === 'registrant organization' || key === 'registrant org' || key === 'registrant') && !out.registrant) out.registrant = val;
    else if (key === 'registrant name' && !out.registrant) out.registrant = val;
    else if (key === 'creation date' || key === 'created' || key === 'domain registration date' || key === 'registered on'){ if (!out.created) out.created = val; dates.push(['created', val]); }
    else if (key === 'registry expiry date' || key === 'registrar registration expiration date' || key === 'expiration date' || key === 'expiry date' || key === 'paid-till'){ if (!out.expires) out.expires = val; dates.push(['expires', val]); }
    else if (key === 'updated date' || key === 'last modified' || key === 'last updated'){ if (!out.updated) out.updated = val; dates.push(['updated', val]); }
    else if (key === 'dnssec' && !out.dnssec) out.dnssec = val;
    else if ((key === 'name server' || key === 'nserver') && TeamsSafe(val)){ for (const part of val.split(/[\s,]+/)){ const ns = part.toLowerCase().replace(/\.$/, ''); if (normalizeHost(ns)) addUnique(out.nameservers, ns); } }
    else if (key === 'domain status' || key === 'status'){ const st = val.split(/\s+/)[0].replace(/^https?:\/\/icann\.org\/e\/?/i, ''); if (st) addUnique(out.statuses, st); }
    if (/e-?mail/i.test(key)){ const em = (val.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/) || [])[0]; if (em) addUnique(out.emails, em.toLowerCase()); }
  }
  // any stray emails (abuse / registrar contacts)
  const mailRe = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g; let mm;
  while ((mm = mailRe.exec(txt || '')) && out.emails.length < 8){ const em = mm[0].toLowerCase(); if (!/example\.(com|org|net)$/.test(em)) addUnique(out.emails, em); }
  return out;
}
/* guard for Name Server values that contain an IPv4 address or glue */
function TeamsSafe(v){ return !/^\d+\.\d+\.\d+\.\d+(\s|$)/.test(v); }

/* ── RDAP vCard / entity helpers ────────────────────────────────────────── */
function vcardField(vcard, key){
  try {
    const rows = Array.isArray(vcard) && Array.isArray(vcard[1]) ? vcard[1] : [];
    for (const row of rows){
      if (!row || row[0] !== key) continue;
      const val = row[3];
      if (Array.isArray(val)) return val.filter(x => typeof x === 'string' && x).join(' ');
      if (typeof val === 'string') return val;
    }
  } catch (e) {}
  return '';
}
function rdapContacts(j){
  const out = { registrar: '', registrant: '', abuseEmail: '', emails: [], orgs: [] };
  const seenEmails = new Set();
  function walk(entities, inheritedRoles, depth){
    if (!Array.isArray(entities) || depth > 3) return;
    for (const ent of entities){
      if (!ent) continue;
      const roles = Array.from(new Set([...(ent.roles || []), ...inheritedRoles]));
      const fn = vcardField(ent.vcardArray, 'fn');
      const org = vcardField(ent.vcardArray, 'org');
      const email = vcardField(ent.vcardArray, 'email');
      if (roles.includes('registrar') && !out.registrar) out.registrar = fn || org || ent.handle || '';
      if (roles.includes('registrant') && !out.registrant) out.registrant = org || fn || '';
      if (roles.includes('abuse') && email && !out.abuseEmail) out.abuseEmail = email.toLowerCase();
      if (email && !seenEmails.has(email.toLowerCase())){ seenEmails.add(email.toLowerCase()); if (out.emails.length < 6) out.emails.push(email.toLowerCase()); }
      if (org){ const o = org.trim(); if (o && !out.orgs.some(x => x.name === o && x.role === (roles[0] || 'entity'))) out.orgs.push({ name: o, role: roles.find(r => ['registrar','registrant','abuse','technical','administrative'].includes(r)) || 'entity' }); }
      if (Array.isArray(ent.entities)) walk(ent.entities, roles, depth + 1);
    }
  }
  walk(j && j.entities, [], 0);
  if (out.registrar){ const x = out.orgs.find(o => o.name.toLowerCase() === out.registrar.toLowerCase()); if (x) x.role = 'registrar'; }
  return out;
}
function rdapEventDate(j, action){
  const ev = (j && Array.isArray(j.events) ? j.events : []).find(e => String(e.eventAction || '').toLowerCase() === action);
  return ev && ev.eventDate ? String(ev.eventDate).slice(0, 10) : '';
}
function daysUntil(dateStr){
  if (!dateStr) return null;
  const t = Date.parse(dateStr);
  if (!isFinite(t)) return null;
  return Math.round((t - Date.now()) / 86400000);
}
function looksLikeDate(s){ return /^\d{4}-\d{2}-\d{2}/.test(String(s || '').trim()); }
