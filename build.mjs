#!/usr/bin/env node
/* ScopeRecon build — inlines the stylesheet and every js/*.js module into one
   portable HTML file: dist/scope-recon.html (no external requests needed). */
import { readFileSync, writeFileSync, readdirSync, mkdirSync, statSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(fileURLToPath(import.meta.url));
const jsDir = join(root, 'js');
const distDir = join(root, 'dist');
mkdirSync(distDir, { recursive: true });

const css = readFileSync(join(root, 'styles.css'), 'utf8');
const files = readdirSync(jsDir).filter(f => f.endsWith('.js')).sort();
const jsParts = files.map(f => {
  const src = readFileSync(join(jsDir, f), 'utf8');
  if (/<\/script/i.test(src)) throw new Error(`${f} contains a literal </script> — cannot inline safely`);
  return `/* ══════════════════════════════════════════════════════════════════════\n   ${f}\n   ══════════════════════════════════════════════════════════════════════ */\n${src}`;
});
const bundle = `(function(){\n'use strict';\n${jsParts.join('\n\n')}\n})();`;

let html = readFileSync(join(root, 'index.html'), 'utf8');
if (!html.includes('<!-- APP_BUNDLE -->')) throw new Error('index.html is missing the <!-- APP_BUNDLE --> placeholder');
html = html.replace('<link rel="stylesheet" href="styles.css">', () => `<style>\n${css}\n</style>`);
html = html.replace('<!-- APP_BUNDLE -->', () => `<script>\n${bundle}\n</script>`);

const out = join(distDir, 'scope-recon.html');
writeFileSync(out, html);
const kb = (statSync(out).size / 1024).toFixed(1);
console.log(`Built ${out} — ${kb} KB from ${files.length} modules (${files.join(', ')})`);
