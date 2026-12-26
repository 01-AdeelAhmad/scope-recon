#!/usr/bin/env node
/* Minimal static server for ScopeRecon's single-file build.
   Usage: node serve.mjs   →  http://127.0.0.1:8080/  (PORT=xxxx to change) */
import http from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { join, dirname, normalize, extname, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(fileURLToPath(import.meta.url));
const distFile = join(root, 'dist', 'scope-recon.html');
const PORT = Number(process.env.PORT || 8080);
const HOST = process.env.HOST || '127.0.0.1';
const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8', '.png': 'image/png', '.svg': 'image/svg+xml',
  '.txt': 'text/plain; charset=utf-8', '.md': 'text/markdown; charset=utf-8', '.ico': 'image/x-icon',
};

const server = http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, 'http://localhost');
    let pathname = decodeURIComponent(u.pathname);
    if (pathname === '/' || pathname === '/index.html' || pathname === '/scope-recon.html' || pathname === '/dist/scope-recon.html') pathname = '/dist/scope-recon.html';
    const rel = normalize(pathname).replace(/^([/\\])+/, '');
    const file = normalize(join(root, rel));
    if (file !== root && !file.startsWith(root + sep)){
      res.writeHead(403, { 'content-type': 'text/plain' }); res.end('Forbidden'); return;
    }
    const s = await stat(file).catch(() => null);
    if (!s || !s.isFile()){
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('Not found. The app lives at / — run "node build.mjs" first if dist/scope-recon.html is missing.');
      return;
    }
    const body = await readFile(file);
    res.writeHead(200, { 'content-type': MIME[extname(file).toLowerCase()] || 'application/octet-stream', 'cache-control': 'no-store' });
    res.end(body);
  } catch (err) {
    res.writeHead(500, { 'content-type': 'text/plain; charset=utf-8' });
    res.end('Server error: ' + String((err && err.message) || err));
  }
});
server.on('error', err => {
  if (err && err.code === 'EADDRINUSE') console.error(`Port ${PORT} is already in use. Start with PORT=<other> node serve.mjs`);
  else console.error(err);
  process.exit(1);
});
server.listen(PORT, HOST, async () => {
  const ok = await stat(distFile).then(() => true).catch(() => false);
  console.log(`ScopeRecon serving at http://${HOST}:${PORT}/`);
  if (!ok) console.log('Warning: dist/scope-recon.html is missing — run "node build.mjs" first.');
});
