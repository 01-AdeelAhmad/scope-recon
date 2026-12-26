'use strict';
/* ============================================================================
   ScopeRecon — 25 · pipeline
   Per-source status chips, abort-aware exec wrapper and target orchestration.
   ============================================================================ */

const SRC_IMPL = {
  dns: srcDns, rdap: srcRdap, whois: srcWhois, ct: srcCt, crtsh: srcCrtSh,
  hostsearch: srcHostsearch, mail: srcMail, hibp: srcHibp, brute: srcBrute,
  wayback: srcWayback, urlscan: srcUrlscan, virustotal: srcVirusTotal,
  securitytrails: srcSecurityTrails, headers: srcHeaders, reverseip: srcReverseip,
  ptr: srcPtr, shodan: srcShodan, hostprofile: srcHostProfile, otx: srcOtx,
  commoncrawl: srcCommonCrawl, subdomaincenter: srcSubdomainCenter, rapiddns: srcRapidDns,
  hudsonrock: srcHudsonRock, xon: srcXon, github: srcGithub, peeringdb: srcPeeringDb,
  'asn-prefixes': srcAsnPrefixes, neighbours: srcNeighbours, lookalike: srcLookalike,
  chaos: srcChaos, fullhunt: srcFullhunt, 'censys-host': srcCensysHost, 'censys-web': srcCensysWeb,
  abuseipdb: srcAbuseIpdb, 'st-dns': srcStDns, 'st-whois': srcStWhois,
};

/* fast sources gate enrichment and stage B; slow proxy-backed sources start at
   the same time but are only awaited at the very end so they never stall the rest */
const STAGE_A_FAST = ['dns', 'rdap', 'whois', 'ct', 'crtsh', 'hostsearch', 'mail', 'hibp', 'brute',
  'subdomaincenter', 'rapiddns', 'hudsonrock', 'github', 'otx', 'xon',
  'chaos', 'fullhunt', 'st-dns', 'st-whois'];
const STAGE_A_SLOW = ['wayback', 'urlscan', 'virustotal', 'securitytrails', 'commoncrawl'];
const STAGE_B = ['headers', 'reverseip', 'ptr', 'shodan', 'hostprofile', 'censys-host', 'abuseipdb'];
/* stage C depends on addresses/ASNs discovered by stage B */
const STAGE_C = ['peeringdb', 'asn-prefixes', 'neighbours', 'lookalike', 'censys-web'];

function setSourceChip(id){
  const chip = document.querySelector(`.chip[data-chip="${id}"]`);
  if (!chip) return;
  const src = SOURCE_BY_ID[id];
  if (!src) return;
  const st = sourceStatus(src);
  chip.className = sourceChipClass(st);
  chip.textContent = sourceChipText(st, src);
  chip.title = st === 'needs-key' ? 'This provider will not answer without an API key — add one under API keys.'
    : st === 'needs-proxy' ? 'This provider sends no CORS headers, so the browser refuses to read its response. Run cors-proxy.mjs and set the proxy URL under Options.'
    : st === 'run' ? 'Request in flight…'
    : st === 'err' ? 'Last run failed — check the activity log.'
    : st === 'partial' ? 'Some requests succeeded, some failed.'
    : st === 'done' ? 'Finished in the last run.'
    : 'Works from the browser with no extra setup.';
}
function beginSrc(id){
  const s = state.srcStats[id] || (state.srcStats[id] = { active: 0, ok: 0, err: 0 });
  s.active++;
  state.srcState[id] = 'run';
  setSourceChip(id);
  if (typeof queueUi === 'function') queueUi();
}
function finishSrc(id, ok){
  const s = state.srcStats[id] || (state.srcStats[id] = { active: 0, ok: 0, err: 0 });
  s.active = Math.max(0, s.active - 1);
  if (ok === true) s.ok++; else if (ok === false) s.err++;
  if (s.active === 0){
    if (s.ok && s.err) state.srcState[id] = 'partial';
    else if (s.ok) state.srcState[id] = 'done';
    else if (s.err) state.srcState[id] = 'err';
    else delete state.srcState[id];
  }
  setSourceChip(id);
  if (typeof queueUi === 'function') queueUi();
}
function isCurrentCtx(ctx){ return ctx.token === state.runSeq; }

async function execSource(id, ctx, fn){
  if (!isCurrentCtx(ctx) || ctx.signal.aborted) return;
  beginSrc(id);
  try {
    await fn(ctx);
    if (isCurrentCtx(ctx) && !ctx.signal.aborted) finishSrc(id, true);
  } catch (err){
    if (isAbortError(err) || ctx.signal.aborted || !isCurrentCtx(ctx)) return;
    finishSrc(id, false);
    log('err', id, `${ctx.label}: ${cleanErr(err)}`);
  }
}

async function runTarget(t, root, signal, token){
  const ctx = {
    kind: t.kind, host: t.host || null, apex: t.apex || null,
    isApex: t.kind === 'host' && t.host === t.apex,
    target: t, root, label: t.input || t.host || t.ip, signal, token, pivot: !!t.pivot,
  };
  const alive = () => token === state.runSeq && !signal.aborted;
  if (t.kind === 'ip'){
    const first = ['ptr', 'hostprofile', 'censys-host', 'abuseipdb', 'otx', 'shodan', 'reverseip'].filter(id => isRunnableSource(SOURCE_BY_ID[id]));
    await Promise.all(first.map(id => execSource(id, ctx, SRC_IMPL[id])));
    if (!alive()) return;
    const later = ['peeringdb', 'asn-prefixes', 'neighbours'].filter(id => isRunnableSource(SOURCE_BY_ID[id]));
    await Promise.all(later.map(id => execSource(id, ctx, SRC_IMPL[id])));
    return;
  }
  /* registry / domain-dataset lookups only make sense on the apex domain */
  const APEX_ONLY = new Set(['rdap', 'whois', 'hibp', 'xon', 'commoncrawl', 'subdomaincenter', 'rapiddns', 'hudsonrock', 'github', 'otx', 'lookalike', 'chaos', 'fullhunt', 'st-dns', 'st-whois']);
  const usable = id => {
    const src = SOURCE_BY_ID[id];
    if (!isRunnableSource(src)) return false;
    if (APEX_ONLY.has(id) && !ctx.isApex) return false;
    return true;
  };
  const fast = STAGE_A_FAST.filter(usable);
  const slow = STAGE_A_SLOW.filter(usable);
  const fastP = Promise.all(fast.map(id => execSource(id, ctx, SRC_IMPL[id])));
  const slowP = Promise.all(slow.map(id => execSource(id, ctx, SRC_IMPL[id])));
  await fastP;
  if (!alive()) return;
  try { await enrichHosts(ctx); }
  catch (e){ if (!isAbortError(e) && alive()) log('warn', 'dns', `host enrichment: ${cleanErr(e)}`); }
  if (!alive()) return;
  const b = STAGE_B.filter(usable);
  await Promise.all(b.map(id => execSource(id, ctx, SRC_IMPL[id])));
  if (!alive()) return;
  const c = STAGE_C.filter(usable);
  await Promise.all(c.map(id => execSource(id, ctx, SRC_IMPL[id])));
  await slowP;
}
