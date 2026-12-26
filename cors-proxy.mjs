#!/usr/bin/env node
/* ScopeRecon local CORS proxy — zero dependencies, loopback only.
   Usage:  node cors-proxy.mjs            (listens on http://127.0.0.1:8787)
           PORT=9000 node cors-proxy.mjs
   In ScopeRecon: Options → CORS proxy URL → http://127.0.0.1:8787
   It forwards GET/HEAD requests to ?url=<encoded target> for the handful of
   providers that do not send Access-Control-Allow-Origin. Nothing is stored
   and query strings are never logged (API keys sometimes travel there). */
import http from 'node:http';

const PORT = Number(process.env.PORT || 8787);
const HOST = process.env.HOST || '127.0.0.1';
const TIMEOUT_MS = 50000;
const MAX_BYTES = 6 * 1024 * 1024;
const FORWARD_REQ_HEADERS = ['accept', 'content-type', 'authorization', 'apikey', 'api-key', 'x-api-key', 'key', 'user-agent'];
const FORWARD_RES_HEADERS = ['content-type', 'x-ratelimit-remaining', 'x-rate-limit-remaining', 'ratelimit-remaining', 'x-ratelimit-limit', 'retry-after'];

function corsHeaders(req){
  const reqHeaders = req.headers['access-control-request-headers'];
  return {
    'access-control-allow-origin': '*',
    'access-control-allow-methods': 'GET, HEAD, OPTIONS',
    'access-control-allow-headers': reqHeaders || 'accept, content-type, authorization, apikey, api-key, x-api-key, user-agent',
    'access-control-max-age': '600',
  };
}
function send(res, status, headers, body){
  res.writeHead(status, headers);
  if (body && body.length) res.end(body); else res.end();
}
function safeTargetForLog(target){
  try { const u = new URL(target); return u.origin + u.pathname; } catch { return '(invalid)'; }
}

const server = http.createServer(async (req, res) => {
  const cors = corsHeaders(req);
  if (req.method === 'OPTIONS'){
    res.writeHead(204, { ...cors, 'access-control-allow-private-network': 'true' });
    res.end();
    return;
  }
  if (req.method !== 'GET' && req.method !== 'HEAD'){
    send(res, 405, { ...cors, 'content-type': 'text/plain; charset=utf-8' }, 'Method not allowed — use GET or HEAD.');
    return;
  }
  let url;
  try { url = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`); } catch { url = null; }
  const target = url ? url.searchParams.get('url') : null;
  if (!target){
    send(res, 200, { ...cors, 'content-type': 'text/plain; charset=utf-8' },
      'ScopeRecon CORS proxy is running.\n\nUse it as:  http://127.0.0.1:' + PORT + '/?url=<url-encoded target>\nPaste http://127.0.0.1:' + PORT + ' into ScopeRecon → Options → CORS proxy URL.\n');
    return;
  }
  let targetUrl;
  try { targetUrl = new URL(target); } catch {
    send(res, 400, { ...cors, 'content-type': 'application/json' }, JSON.stringify({ error: 'invalid url parameter' }));
    return;
  }
  if (targetUrl.protocol !== 'http:' && targetUrl.protocol !== 'https:'){
    send(res, 400, { ...cors, 'content-type': 'application/json' }, JSON.stringify({ error: 'only http(s) targets are allowed' }));
    return;
  }
  if (targetUrl.hostname === '127.0.0.1' || targetUrl.hostname === 'localhost' || targetUrl.hostname === '::1'){
    send(res, 400, { ...cors, 'content-type': 'application/json' }, JSON.stringify({ error: 'refusing to proxy to loopback' }));
    return;
  }

  const probe = url ? url.searchParams.get('probe') === '1' : false;
  const started = Date.now();
  const headers = {};
  for (const h of FORWARD_REQ_HEADERS) if (req.headers[h]) headers[h] = String(req.headers[h]);

  try {
    const upstream = await fetch(targetUrl, {
      method: req.method === 'HEAD' ? 'HEAD' : 'GET',
      headers,
      redirect: probe ? 'manual' : 'follow',
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (probe){
      /* header-only probe mode: return status + headers as JSON, no body */
      const hdrs = {};
      for (const [k, v] of upstream.headers.entries()) hdrs[k] = v;
      try { if (upstream.body) await upstream.body.cancel(); } catch (e){}
      const payload = JSON.stringify({ status: upstream.status, statusText: upstream.statusText || '', url: target, headers: hdrs });
      res.writeHead(200, { ...cors, 'content-type': 'application/json; charset=utf-8', 'content-length': String(Buffer.byteLength(payload)), 'cache-control': 'no-store' });
      res.end(payload);
      console.log(`${new Date().toISOString()}  probe ${upstream.status}  ${safeTargetForLog(target)}  ${Date.now() - started}ms`);
      return;
    }
    const buf = req.method === 'HEAD' ? Buffer.alloc(0) : Buffer.from(await upstream.arrayBuffer());
    if (buf.length > MAX_BYTES){
      send(res, 502, { ...cors, 'content-type': 'application/json' }, JSON.stringify({ error: 'upstream response larger than 6 MB' }));
      console.log(`${new Date().toISOString()}  413  ${safeTargetForLog(target)}  (${(buf.length / 1048576).toFixed(1)} MB, too large)`);
      return;
    }
    const outHeaders = { ...cors, 'content-length': String(buf.length), 'cache-control': 'no-store' };
    for (const h of FORWARD_RES_HEADERS){
      const v = upstream.headers.get(h);
      if (v) outHeaders[h] = v;
    }
    if (!outHeaders['content-type']) outHeaders['content-type'] = 'application/octet-stream';
    res.writeHead(upstream.status, outHeaders);
    res.end(buf);
    console.log(`${new Date().toISOString()}  ${upstream.status}  ${safeTargetForLog(target)}  ${Date.now() - started}ms  ${buf.length}B`);
  } catch (err) {
    const timedOut = err && (err.name === 'TimeoutError' || err.name === 'AbortError');
    const status = timedOut ? 504 : 502;
    const message = timedOut ? 'upstream timed out after ' + Math.round(TIMEOUT_MS / 1000) + 's' : 'upstream request failed: ' + String((err && err.cause && err.cause.code) || (err && err.message) || err);
    send(res, status, { ...cors, 'content-type': 'application/json' }, JSON.stringify({ error: message }));
    console.log(`${new Date().toISOString()}  ${status}  ${safeTargetForLog(target)}  ${Date.now() - started}ms  (${message})`);
  }
});

server.on('error', err => {
  if (err && err.code === 'EADDRINUSE') console.error(`Port ${PORT} is already in use. Start with PORT=<other> node cors-proxy.mjs`);
  else console.error('CORS proxy error:', err);
  process.exit(1);
});
server.listen(PORT, HOST, () => {
  console.log(`ScopeRecon CORS proxy listening on http://${HOST}:${PORT}`);
  console.log(`Paste http://${HOST}:${PORT} into ScopeRecon → Options → CORS proxy URL. Ctrl+C to stop.`);
});
