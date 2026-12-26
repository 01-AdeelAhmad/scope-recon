'use strict';
/* ============================================================================
   ScopeRecon — 30 · graph
   Canvas force-directed graph: simulation, camera, drawing, pointer events.
   ============================================================================ */

const Graph = (() => {
  let canvas = null, ctx = null;
  let W = 0, H = 0, dpr = 1;
  let raf = null, needsDraw = true, lastNow = 0;
  let drag = null, camAnim = null;
  const cam = { x: 0, y: 0, k: 1 };

  /* ── helpers ──────────────────────────────────────────────────────────── */
  function accentRgb(){
    try {
      const v = getComputedStyle(document.documentElement).getPropertyValue('--accent-rgb').trim();
      if (v) return v;
    } catch (e) {}
    return '201,72,31';
  }
  function visibleNodes(){
    const out = [];
    for (const n of state.nodes.values()) if (!state.hiddenTypes.has(n.type)) out.push(n);
    return out;
  }
  function nodeScreenRadius(n){
    return Math.max(3.4, Math.min(n.r * 1.65, n.r * Math.pow(cam.k, 0.6)));
  }
  function restLength(a, b){
    if (a.type === 'target' || b.type === 'target') return 96;
    if (a.type === 'ip' || a.type === 'ip6' || b.type === 'ip' || b.type === 'ip6') return 74;
    if (a.type === 'tech' || b.type === 'tech' || a.type === 'record' || b.type === 'record' || a.type === 'port' || b.type === 'port') return 58;
    if (a.type === 'url' || b.type === 'url') return 62;
    return 84;
  }
  function reheat(a = 0.6){
    state.alpha = Math.max(state.alpha, a);
    needsDraw = true;
  }
  function redraw(){ needsDraw = true; }

  /* ── camera ───────────────────────────────────────────────────────────── */
  function flyTo(tx, ty, tk, dur = 360){
    camAnim = { fx: cam.x, fy: cam.y, fk: cam.k, tx, ty, tk, t0: performance.now(), dur: Math.max(1, dur) };
    needsDraw = true;
  }
  function updateCamAnim(now){
    if (!camAnim) return;
    const p = clamp((now - camAnim.t0) / camAnim.dur, 0, 1);
    const e = 1 - Math.pow(1 - p, 3);
    cam.x = camAnim.fx + (camAnim.tx - camAnim.fx) * e;
    cam.y = camAnim.fy + (camAnim.ty - camAnim.fy) * e;
    cam.k = camAnim.fk + (camAnim.tk - camAnim.fk) * e;
    if (p >= 1) camAnim = null;
    needsDraw = true;
  }
  function fit(animate = true){
    const vis = visibleNodes();
    if (!vis.length || !W || !H){ cam.x = 0; cam.y = 0; cam.k = 1; redraw(); return; }
    const xs = vis.map(n => n.x).sort((a, b) => a - b);
    const ys = vis.map(n => n.y).sort((a, b) => a - b);
    const n = vis.length;
    const q = i => clamp(i, 0, n - 1);
    const lo = Math.floor(n * 0.02), hi = q(Math.ceil(n * 0.98) - 1);
    const x0 = xs[lo], x1 = xs[hi], y0 = ys[lo], y1 = ys[hi];
    const w = Math.max(140, x1 - x0), h = Math.max(140, y1 - y0);
    const pad = 64;
    const k = clamp(Math.min((W - pad * 2) / w, (H - pad * 2) / h), 0.10, 1.7);
    const tx = (x0 + x1) / 2, ty = (y0 + y1) / 2;
    if (animate) flyTo(tx, ty, k);
    else { cam.x = tx; cam.y = ty; cam.k = k; camAnim = null; redraw(); }
  }
  function focus(n, k){
    if (!n) return;
    flyTo(n.x, n.y, k || Math.max(cam.k, 1.05));
  }

  /* ── physics ──────────────────────────────────────────────────────────── */
  function step(){
    const nodes = visibleNodes();
    const n = nodes.length;
    if (!n) return;
    const alpha = state.alpha;
    const REP = 2500, CUT2 = 760 * 760, SPRING = 0.018;

    // repulsion + simple collision
    for (let i = 0; i < n; i++){
      const a = nodes[i];
      for (let j = i + 1; j < n; j++){
        const b = nodes[j];
        let dx = b.x - a.x, dy = b.y - a.y;
        let d2 = dx * dx + dy * dy;
        if (d2 > CUT2) continue;
        if (d2 < 1){ dx = (Math.random() - 0.5) * 2; dy = (Math.random() - 0.5) * 2; d2 = dx * dx + dy * dy + 1; }
        const d = Math.sqrt(d2);
        const f = (REP * alpha) / Math.max(90, d2);
        const fx = (dx / d) * f, fy = (dy / d) * f;
        a.vx -= fx; a.vy -= fy; b.vx += fx; b.vy += fy;
        const minD = (a.r + b.r) * 2.3 + 9;
        if (d < minD){
          const push = (minD - d) * 0.28;
          const nx = dx / d, ny = dy / d;
          a.x -= nx * push; a.y -= ny * push; b.x += nx * push; b.y += ny * push;
        }
      }
    }
    // springs
    for (const e of state.edges){
      const a = state.nodes.get(e.a), b = state.nodes.get(e.b);
      if (!a || !b || state.hiddenTypes.has(a.type) || state.hiddenTypes.has(b.type)) continue;
      let dx = b.x - a.x, dy = b.y - a.y;
      const d = Math.sqrt(dx * dx + dy * dy) || 0.01;
      const f = SPRING * alpha * (d - restLength(a, b));
      const fx = (dx / d) * f, fy = (dy / d) * f;
      a.vx += fx; a.vy += fy; b.vx -= fx; b.vy -= fy;
    }
    // gravity towards each component anchor
    for (const node of nodes){
      const gx = (node.ax || 0) - node.x, gy = (node.ay || 0) - node.y;
      const strength = node.type === 'target' ? 0.085 : 0.0075;
      node.vx += gx * strength * alpha;
      node.vy += gy * strength * alpha;
    }
    // integrate
    const dragged = drag && drag.mode === 'node' ? drag.node : null;
    for (const node of nodes){
      if (node === dragged){ node.vx = 0; node.vy = 0; continue; }
      node.vx *= 0.80; node.vy *= 0.80;
      if (!isFinite(node.x)) node.x = 0;
      if (!isFinite(node.y)) node.y = 0;
      node.x += clamp(node.vx, -40, 40);
      node.y += clamp(node.vy, -40, 40);
    }
    state.alpha *= 0.984;
    if (state.alpha < 0.004) state.alpha = 0;
  }

  /* ── picking ──────────────────────────────────────────────────────────── */
  function pick(sx, sy){
    let best = null, bestScore = Infinity;
    for (const n of state.nodes.values()){
      if (state.hiddenTypes.has(n.type)) continue;
      const nx = W / 2 + (n.x - cam.x) * cam.k;
      const ny = H / 2 + (n.y - cam.y) * cam.k;
      const R = nodeScreenRadius(n) + 5;
      const dx = sx - nx, dy = sy - ny;
      const d = Math.sqrt(dx * dx + dy * dy);
      if (d <= R && d - R < bestScore){ best = n; bestScore = d - R; }
    }
    return best;
  }

  /* ── drawing ──────────────────────────────────────────────────────────── */
  const EDGE_LABEL_RELS = new Set(['CNAME', 'PTR', 'NS', 'MX', 'co-hosted', 'breach', 'finding']);

  function roundRectPath(c, x, y, w, h, r){
    r = Math.min(r, w / 2, h / 2);
    c.beginPath();
    c.moveTo(x + r, y);
    c.arcTo(x + w, y, x + w, y + h, r);
    c.arcTo(x + w, y + h, x, y + h, r);
    c.arcTo(x, y + h, x, y, r);
    c.arcTo(x, y, x + w, y, r);
    c.closePath();
  }

  function drawEdges(now, visibleCount){
    const sel = state.selected ? state.nodes.get(state.selected) : null;
    const hoverId = !drag ? state.hover : null;
    const accent = accentRgb();
    ctx.lineCap = 'round';
    for (const e of state.edges){
      const a = state.nodes.get(e.a), b = state.nodes.get(e.b);
      if (!a || !b || state.hiddenTypes.has(a.type) || state.hiddenTypes.has(b.type)) continue;
      const ax = W / 2 + (a.x - cam.x) * cam.k, ay = H / 2 + (a.y - cam.y) * cam.k;
      const bx = W / 2 + (b.x - cam.x) * cam.k, by = H / 2 + (b.y - cam.y) * cam.k;
      if ((ax < -40 && bx < -40) || (ax > W + 40 && bx > W + 40) || (ay < -40 && by < -40) || (ay > H + 40 && by > H + 40)) continue;
      const active = !!((sel && (e.a === sel.id || e.b === sel.id)) || (hoverId && (e.a === hoverId || e.b === hoverId)));
      let alpha = active ? 0.7 : 0.18;
      if (sel && !active) alpha = 0.06;
      ctx.strokeStyle = active ? 'rgba(' + accent + ',' + alpha + ')' : 'rgba(58,64,72,' + alpha + ')';
      ctx.lineWidth = active ? 1.3 : 0.85;
      ctx.beginPath(); ctx.moveTo(ax, ay); ctx.lineTo(bx, by); ctx.stroke();
      const showLabel = e.rel && ((active && cam.k >= 0.45) || (cam.k >= 1.15 && visibleCount <= 130 && EDGE_LABEL_RELS.has(e.rel)));
      if (showLabel){
        const mx = (ax + bx) / 2, my = (ay + by) / 2;
        const txt = trunc(e.rel, 16);
        ctx.font = '9px ui-monospace, SFMono-Regular, Menlo, monospace';
        const tw = ctx.measureText(txt).width;
        ctx.fillStyle = 'rgba(251,248,241,0.9)';
        ctx.fillRect(mx - tw / 2 - 3, my - 6, tw + 6, 12);
        ctx.fillStyle = active ? 'rgba(' + accent + ',0.98)' : 'rgba(92,86,74,0.78)';
        ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
        ctx.fillText(txt, mx, my + 0.5);
      }
    }
  }

  function drawNodes(sel, nbrs, hoverId, visibleCount){
    const k = cam.k;
    const accent = accentRgb();
    const labels = [];
    for (const n of state.nodes.values()){
      if (state.hiddenTypes.has(n.type)) continue;
      const R = nodeScreenRadius(n);
      const x = W / 2 + (n.x - cam.x) * k, y = H / 2 + (n.y - cam.y) * k;
      if (x < -60 || x > W + 60 || y < -60 || y > H + 60) continue;
      const meta = TYPES[n.type] || TYPES.record;
      const color = meta.color;
      const isSel = !!sel && sel.id === n.id;
      const isHover = hoverId === n.id;
      const related = !!sel && (nbrs.has(n.id) || isSel);
      let alpha = n.scope === false ? 0.52 : 1;
      if (sel && !related) alpha *= 0.34;
      if (isHover && !isSel) alpha = Math.min(1, alpha + 0.15);
      ctx.globalAlpha = alpha;

      // soft halo for targets, findings and focus
      if (n.type === 'target' || n.type === 'finding' || isSel || isHover || n.pivot){
        ctx.shadowColor = isSel ? 'rgba(' + accent + ',0.9)' : color;
        ctx.shadowBlur = isSel ? 16 : isHover ? 12 : 8;
      } else { ctx.shadowBlur = 0; }

      ctx.fillStyle = color;
      const shape = meta.shape || 'circle';
      if (shape === 'square'){
        roundRectPath(ctx, x - R, y - R, R * 2, R * 2, R * 0.36);
        ctx.fill();
      } else if (shape === 'diamond'){
        ctx.beginPath(); ctx.moveTo(x, y - R * 1.25); ctx.lineTo(x + R * 1.25, y); ctx.lineTo(x, y + R * 1.25); ctx.lineTo(x - R * 1.25, y); ctx.closePath();
        ctx.fill();
      } else {
        ctx.beginPath(); ctx.arc(x, y, R, 0, Math.PI * 2); ctx.fill();
      }
      ctx.shadowBlur = 0;

      // rim in paper colour so overlapping nodes stay legible
      ctx.lineWidth = 1.2;
      ctx.strokeStyle = 'rgba(251,248,241,0.95)';
      if (shape === 'square'){ roundRectPath(ctx, x - R, y - R, R * 2, R * 2, R * 0.36); ctx.stroke(); }
      else if (shape === 'diamond'){ ctx.beginPath(); ctx.moveTo(x, y - R * 1.25); ctx.lineTo(x + R * 1.25, y); ctx.lineTo(x, y + R * 1.25); ctx.lineTo(x - R * 1.25, y); ctx.closePath(); ctx.stroke(); }
      else { ctx.beginPath(); ctx.arc(x, y, R, 0, Math.PI * 2); ctx.stroke(); }

      // target / pivot rings
      if (n.type === 'target' || n.isTarget || n.pivot){
        ctx.globalAlpha = alpha;
        ctx.strokeStyle = isSel ? '#1c2127' : 'rgba(' + accent + ',0.85)';
        ctx.lineWidth = n.pivot && n.type !== 'target' ? 1.5 : 1.7;
        ctx.beginPath(); ctx.arc(x, y, R + 4.5, 0, Math.PI * 2); ctx.stroke();
      }
      if (isHover && !isSel){
        ctx.strokeStyle = 'rgba(28,33,39,0.55)'; ctx.lineWidth = 1.2;
        ctx.beginPath(); ctx.arc(x, y, R + 3, 0, Math.PI * 2); ctx.stroke();
      }
      if (isSel){
        ctx.strokeStyle = '#1c2127'; ctx.lineWidth = 2;
        ctx.beginPath(); ctx.arc(x, y, R + 7, 0, Math.PI * 2); ctx.stroke();
        ctx.strokeStyle = 'rgba(' + accent + ',0.55)'; ctx.lineWidth = 1;
        ctx.beginPath(); ctx.arc(x, y, R + 11, 0, Math.PI * 2); ctx.stroke();
      }
      ctx.globalAlpha = 1;

      // label candidates (drawn after all shapes, with overlap avoidance)
      const alwaysLabel = isSel || isHover || related || n.type === 'target' || n.type === 'finding' || n.isTarget || n.pivot;
      const show = alwaysLabel
        || (n.type === 'domain' && k >= 0.42)
        || (n.type === 'subdomain' && k >= 0.70)
        || ((n.type === 'ip' || n.type === 'ip6') && k >= 0.92)
        || (k >= 1.12 && visibleCount <= 240);
      if (show){
        const prio = isSel ? 100 : isHover ? 95 : (n.type === 'target' || n.type === 'finding' || n.isTarget || n.pivot) ? 80 : related ? 60 : n.type === 'domain' ? 40 : n.type === 'subdomain' ? 35 : n.type === 'ip' || n.type === 'ip6' ? 30 : 20;
        labels.push({ n, x, y, R, alpha, isSel, related, prio, force: isSel || isHover });
      }
    }

    /* labels: highest priority first, skipping any that would collide with a placed label */
    labels.sort((a, b) => b.prio - a.prio);
    const placed = [];
    for (const L of labels){
      const n = L.n;
      const text = trunc(n.label, n.type === 'target' ? 36 : n.type === 'org' ? 24 : 30);
      const fontSize = n.type === 'target' ? 11.5 : n.type === 'finding' ? 10.5 : 10;
      ctx.font = (n.type === 'target' ? '700 ' : '500 ') + fontSize + 'px ui-monospace, SFMono-Regular, Menlo, Consolas, monospace';
      const tw = ctx.measureText(text).width;
      const lx = L.x, ly = L.y + L.R + 5.5;
      const rect = { x: lx - tw / 2 - 4, y: ly - 2, w: tw + 8, h: fontSize + 5 };
      if (!L.force && placed.some(p => rect.x < p.x + p.w && rect.x + rect.w > p.x && rect.y < p.y + p.h && rect.y + rect.h > p.y)) continue;
      placed.push(rect);
      ctx.globalAlpha = L.alpha * (sel && !L.related ? 0.5 : 1);
      ctx.textAlign = 'center'; ctx.textBaseline = 'top';
      ctx.lineWidth = 3.2; ctx.strokeStyle = 'rgba(243,240,231,0.95)';
      ctx.strokeText(text, lx, ly);
      ctx.fillStyle = L.isSel ? 'rgb(' + accent + ')' : (n.type === 'target' || n.isTarget || n.pivot) ? '#1c2127' : n.scope === false ? '#8f8879' : '#343b44';
      ctx.fillText(text, lx, ly);
      ctx.globalAlpha = 1;
    }
  }

  function drawTooltip(){
    const id = state.hover;
    if (!id || drag || !state.pointer) return;
    const n = state.nodes.get(id);
    if (!n || state.hiddenTypes.has(n.type)) return;
    const meta = TYPES[n.type] || TYPES.record;
    const line1 = trunc(n.label, 56);
    const line2 = `${meta.label} · ${n.scope === false ? 'out of scope' : 'in scope'}${n.sources && n.sources.length ? ' · ' + n.sources.slice(0, 3).join(', ') : ''}`;
    ctx.font = '600 12px Inter, ui-sans-serif, system-ui, sans-serif';
    const w1 = ctx.measureText(line1).width;
    ctx.font = '10.5px Inter, ui-sans-serif, system-ui, sans-serif';
    const w2 = ctx.measureText(line2).width;
    const bw = Math.max(w1, w2) + 20, bh = 42;
    let bx = state.pointer.x + 16, by = state.pointer.y - bh - 12;
    if (bx + bw > W - 8) bx = state.pointer.x - bw - 12;
    if (by < 8) by = state.pointer.y + 18;
    bx = clamp(bx, 8, Math.max(8, W - bw - 8)); by = clamp(by, 8, Math.max(8, H - bh - 8));
    ctx.save();
    ctx.shadowColor = 'rgba(28,33,39,0.28)'; ctx.shadowBlur = 14; ctx.shadowOffsetY = 4;
    ctx.fillStyle = 'rgba(251,248,241,0.98)';
    roundRectPath(ctx, bx, by, bw, bh, 3); ctx.fill();
    ctx.restore();
    ctx.strokeStyle = '#1c2127'; ctx.lineWidth = 1.25;
    roundRectPath(ctx, bx, by, bw, bh, 3); ctx.stroke();
    ctx.fillStyle = meta.color; ctx.beginPath(); ctx.arc(bx + 11, by + 14, 3, 0, Math.PI * 2); ctx.fill();
    ctx.textAlign = 'left'; ctx.textBaseline = 'middle';
    ctx.font = '600 12px Inter, ui-sans-serif, system-ui, sans-serif'; ctx.fillStyle = '#1c2127';
    ctx.fillText(line1, bx + 19, by + 14);
    ctx.font = '10.5px ui-monospace, SFMono-Regular, Menlo, monospace'; ctx.fillStyle = '#6c675c';
    ctx.fillText(line2, bx + 10, by + 31);
  }

  function draw(){
    if (!ctx) return;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, W, H);
    // backdrop: warm paper with a soft vignette
    ctx.fillStyle = '#f3f0e7'; ctx.fillRect(0, 0, W, H);
    const grad = ctx.createRadialGradient(W * 0.5, H * 0.44, 0, W * 0.5, H * 0.44, Math.max(W, H) * 0.72);
    grad.addColorStop(0, 'rgba(255,254,249,0.65)'); grad.addColorStop(0.55, 'rgba(243,240,231,0)'); grad.addColorStop(1, 'rgba(203,192,168,0.42)');
    ctx.fillStyle = grad; ctx.fillRect(0, 0, W, H);

    const vis = visibleNodes();
    if (!vis.length) return;

    // dotted grid
    const step = 38;
    if (step * cam.k >= 15 && step * cam.k <= 120){
      const left = cam.x - (W / 2) / cam.k, right = cam.x + (W / 2) / cam.k;
      const top = cam.y - (H / 2) / cam.k, bottom = cam.y + (H / 2) / cam.k;
      const x0 = Math.floor(left / step) * step, y0 = Math.floor(top / step) * step;
      const nx = Math.min(400, Math.ceil((right - x0) / step) + 1), ny = Math.min(300, Math.ceil((bottom - y0) / step) + 1);
      ctx.fillStyle = 'rgba(96,86,66,0.24)';
      for (let i = 0; i < nx; i++){
        for (let j = 0; j < ny; j++){
          const gx = W / 2 + (x0 + i * step - cam.x) * cam.k;
          const gy = H / 2 + (y0 + j * step - cam.y) * cam.k;
          ctx.fillRect(gx, gy, 1.4, 1.4);
        }
      }
    }

    const sel = state.selected ? state.nodes.get(state.selected) : null;
    const nbrs = new Set();
    if (sel){
      for (const e of state.edges){
        if (e.a === sel.id) nbrs.add(e.b);
        else if (e.b === sel.id) nbrs.add(e.a);
      }
    }
    const hoverId = !drag ? state.hover : null;
    drawEdges(performance.now(), vis.length);
    drawNodes(sel, nbrs, hoverId, vis.length);
    drawTooltip();
  }

  /* ── pointer events ───────────────────────────────────────────────────── */
  function evPos(ev){
    const r = canvas.getBoundingClientRect();
    return [ev.clientX - r.left, ev.clientY - r.top];
  }
  function onDown(ev){
    if (ev.pointerType === 'mouse' && ev.button !== 0) return;
    const [x, y] = evPos(ev);
    const hit = pick(x, y);
    drag = {
      mode: hit ? 'node' : 'pan', node: hit || null,
      x0: x, y0: y, cx: cam.x, cy: cam.y, wx: hit ? hit.x : 0, wy: hit ? hit.y : 0, moved: 0, pointerId: ev.pointerId,
    };
    camAnim = null;
    try { canvas.setPointerCapture(ev.pointerId); } catch (e) {}
    canvas.classList.add('grabbing');
    needsDraw = true;
  }
  function onMove(ev){
    const [x, y] = evPos(ev);
    state.pointer = { x, y };
    if (drag){
      const dx = x - drag.x0, dy = y - drag.y0;
      drag.moved = Math.max(drag.moved, Math.hypot(dx, dy));
      if (drag.mode === 'node' && drag.node){
        drag.node.x = drag.wx + dx / cam.k;
        drag.node.y = drag.wy + dy / cam.k;
        drag.node.vx = 0; drag.node.vy = 0;
        state.alpha = Math.max(state.alpha, 0.22);
      } else {
        cam.x = drag.cx - dx / cam.k;
        cam.y = drag.cy - dy / cam.k;
      }
    } else {
      const hit = pick(x, y);
      const hid = hit ? hit.id : null;
      if (hid !== state.hover){ state.hover = hid; }
      canvas.classList.toggle('pointing', !!hit);
    }
    needsDraw = true;
  }
  function onUp(ev){
    if (!drag) return;
    const d = drag; drag = null;
    try { canvas.releasePointerCapture(d.pointerId); } catch (e) {}
    canvas.classList.remove('grabbing');
    if (d.moved < 5){
      if (d.mode === 'node' && d.node){ if (typeof selectNode === 'function') selectNode(d.node.id); }
      else { if (typeof selectNode === 'function') selectNode(null); }
    } else if (d.mode === 'node'){
      state.alpha = Math.max(state.alpha, 0.35);
    }
    needsDraw = true;
  }
  function onWheel(ev){
    ev.preventDefault();
    const [x, y] = evPos(ev);
    const wx = cam.x + (x - W / 2) / cam.k, wy = cam.y + (y - H / 2) / cam.k;
    const nk = clamp(cam.k * Math.exp(-ev.deltaY * 0.0014), 0.08, 6);
    cam.x = wx - (x - W / 2) / nk;
    cam.y = wy - (y - H / 2) / nk;
    cam.k = nk; camAnim = null;
    needsDraw = true;
  }
  function onDblClick(ev){
    const [x, y] = evPos(ev);
    const hit = pick(x, y);
    if (hit && typeof pivotNode === 'function') pivotNode(hit);
  }

  /* ── lifecycle ────────────────────────────────────────────────────────── */
  function resize(){
    if (!canvas) return;
    const r = canvas.getBoundingClientRect();
    W = Math.max(1, Math.round(r.width));
    H = Math.max(1, Math.round(r.height));
    dpr = Math.min(2, window.devicePixelRatio || 1);
    canvas.width = Math.round(W * dpr);
    canvas.height = Math.round(H * dpr);
    needsDraw = true;
  }
  function loop(now){
    updateCamAnim(now);
    if (state.alpha > 0.004 && !state.simPaused && state.nodes.size > 0){
      step();
      needsDraw = true;
    }
    if (needsDraw){ draw(); needsDraw = false; }
    lastNow = now;
    raf = requestAnimationFrame(loop);
  }
  function init(el){
    canvas = el;
    ctx = canvas.getContext('2d');
    resize();
    if (window.ResizeObserver){
      const ro = new ResizeObserver(() => { resize(); });
      ro.observe(canvas.parentElement || canvas);
    } else {
      window.addEventListener('resize', resize);
    }
    canvas.addEventListener('pointerdown', onDown);
    canvas.addEventListener('pointermove', onMove);
    canvas.addEventListener('pointerup', onUp);
    canvas.addEventListener('pointercancel', onUp);
    canvas.addEventListener('pointerleave', () => { if (!drag){ state.hover = null; needsDraw = true; } });
    canvas.addEventListener('wheel', onWheel, { passive: false });
    canvas.addEventListener('dblclick', onDblClick);
    canvas.addEventListener('contextmenu', ev => ev.preventDefault());
    if (raf) cancelAnimationFrame(raf);
    raf = requestAnimationFrame(loop);
  }
  function snapshot(){
    if (!canvas) return null;
    draw();
    try { return canvas.toDataURL('image/png'); } catch (e){ return null; }
  }
  function resetCamera(){ cam.x = 0; cam.y = 0; cam.k = 1; camAnim = null; needsDraw = true; }

  return { init, resize, fit, focus, reheat, redraw, pick, snapshot, resetCamera, get cam(){ return cam; }, get size(){ return { W, H }; } };
})();
