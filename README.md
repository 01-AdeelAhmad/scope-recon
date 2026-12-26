# ScopeRecon

A browser-only passive reconnaissance console with a live attack-surface graph. Enter a domain, hostname, or IP; ScopeRecon queries public OSINT sources in parallel and draws every hostname, address, netblock, certificate issuer, technology, and finding as it arrives.

Everything runs in your tab. There is no backend, no account, and no telemetry. API keys stay in your browser's `localStorage` and are only sent to the provider they belong to.

## Run it

**Open it directly:** <https://01-adeelahmad.github.io/scope-recon/>

Or run the single self-contained file locally — open `dist/scope-recon.html` in a browser, or serve it:

```bash
cd scope-recon
node serve.mjs          # http://127.0.0.1:8080/
```

Some providers do not send CORS headers. For those, start the optional local proxy in a second terminal:

```bash
node cors-proxy.mjs     # http://127.0.0.1:8787 (loopback only, zero dependencies)
```

Then open **Setup** in the app's top bar and paste `http://127.0.0.1:8787` into **CORS proxy URL**.

Enter a target in the target bar and press **Enter** (or click **Run recon**). Use **Shift+Enter** to enter additional targets on separate lines.

## Features

- **Field-desk interface** — light paper-and-ink workspace with a top command bar (**Workspace**, **Sources**, **Keys**, **Setup**), a target bar, a full-width graph stage, and an activity log. Configuration slides in as a drawer (`Alt+1…4`).
- **Passive sources** — DNS, RDAP, certificate transparency (CertSpotter, plus historical crt.sh via the local proxy), HTTP headers, name guessing, breach summaries, passive DNS datasets (RapidDNS, subdomain.center, urlscan.io, reverse IP), ASN/netblock data, and optional API-key sources. Sources are grouped with live status chips (`ready`, `running…`, `done`, `needs key`, `needs proxy`).
- **Live graph** — force-directed canvas graph that updates as results stream in. Pan, zoom, drag nodes, hover for details, click to inspect, or double-click a host or IP to pivot into it.
- **Inspector** — plain-language summary, identity and registration data, HTTP response details, ports, CVEs, relationships, and finding guidance with a recommended action.
- **Insights** — overview cards for each asset class (Subdomains first), findings ordered by severity with explanations, attack-surface summary, source coverage, and suggested next steps.
- **Assets browser** — filterable, sortable tables for subdomains, hostnames, IPs, netblocks, DNS, URLs, technologies, certificates, breaches, findings, and the JSON report. Copy rows or export `.txt`, `.csv`, and JSON.
- **Activity log** — per-source progress and errors, with a level filter and visible-event counter.
- **Exports** — compact Markdown summary for AI assistants, JSON report, and graph PNG.
- **Select all / Deselect all** — one toggle for all sources that flips its label when everything is enabled.
- **Accent colours** — six interface accents saved locally.
- **Quick find** — `Ctrl/Cmd+K` jumps to any asset, finding, or action.

## Build

```bash
node build.mjs          # inlines CSS + js/*.js into dist/scope-recon.html
```

No dependencies to install; Node 18+ is only needed for the build script and the local helper scripts.

## Files

```
scope-recon/
├─ index.html            markup template
├─ styles.css            field-desk theme
├─ js/                   application modules (core, network, sources, pipeline, graph, render, assets, enhance, app)
├─ build.mjs             bundles styles + scripts into dist/scope-recon.html
├─ serve.mjs             static server for the build
├─ cors-proxy.mjs        optional loopback CORS relay
└─ dist/scope-recon.html built single-file app
```

## Scope model

- Every host target or pivoted host is a scope root; a hostname is **in scope** when it matches or is a subdomain of a root.
- Double-clicking a discovered hostname adds it as a pivot and enriches the existing graph.
- PTR names and reverse-IP neighbours are shown as context and marked **out of scope**.
- Running again merges new targets into the current graph; **Clear** starts fresh.

## Notes

- Passive OSINT only — validate every finding before reporting or acting on it.
- Provider rate limits and coverage change; results may be partial.
- Only test targets you are authorised to assess.
