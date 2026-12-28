# TraceLens 🔍

**OSINT toolkit for links & images** — check whether a URL is safe with 70+ security engines and an independent **AI safety verdict**, trace its real redirect path like a browser and replay every hop as an animation, see **what the web says** about the domain, and run image intelligence (OCR, objects, safety, reverse-image search).

![TraceLens](https://img.shields.io/badge/stack-Node.js%20%2B%20Express-339933) ![UI](https://img.shields.io/badge/UI-vanilla%20JS%20%2B%20CSS-22d3ee) ![Deploy](https://img.shields.io/badge/deploy-Render%20free%20tier-8b5cf6)

> **White-labeled by design** — the UI and all client-visible API responses never name the underlying providers. Visitors only see generic capability names ("security engines", "AI verdict", "web presence"). Provider details exist here, in the deployer's env vars and server logs only.

---

## Features

### 🔗 Link Scanner
- **AI safety verdict** — an independent AI layer reads the full scan report (trace, engine results, page signals, web results) and returns a **Safe / Caution / Unsafe** verdict with a confidence score, a 5-level risk meter, and per-factor findings (flagged engines, cross-domain redirects, lookalike domains, obfuscated URLs, insecure transport, suspicious content, poor web reputation). A code guardrail ensures the AI can never under-call a URL that many engines flagged.
- **Security engine verdict** — 70+ AV engines: malicious/suspicious/harmless counts, community reputation, per-engine results with an "only flagged" filter.
- **What the web says** — live web-search results for the scanned domain (top pages, sources, snippets), so you can see reputation, complaints and context at a glance. The AI verdict also weighs this ("Poor web reputation" factor).
- **Redirect-path tracing** — the server follows the URL hop-by-hop (DNS → status code → `Location` header → final page), collecting IP, server software, content type, TLS state and page metadata. The tracer also detects **password login forms** (credential-harvesting signal), **client-side meta-refresh redirects**, **raw-IP hosts**, **punycode/IDN homograph domains**, **cross-domain redirect counts**, and HTTPS downgrades.
- **Animated browser replay** — a lightweight built-in browser mockup plays the traced path back to you: typewriter URL bar, loading progress, redirect arrows, and a slide for every hop. Play / pause / step / jump to any hop, adjustable speed (0.5×–4×).
- **Path diagram** — a static vertical map of the whole chain for at-a-glance review.

### 🖼 Image Scanner
- **AI image analysis** — scene description, full OCR with per-item locations & notes, object/tag cloud, and a structured safety assessment (violence / adult content / hate symbols / personal data / geolocation risk).
- **Reverse-image search** — paste a public image URL and TraceLens finds **every page using that image** — title, link, source, domain, date and image size — perfect for tracking stolen photos and finding image origins. (Uploaded files get the full AI analysis; the web lookup needs a public URL — see *Web search setup*.)
- Accepts **file upload (drag & drop), data URLs (base64 and URL-encoded), raw base64, or a remote image URL**.

### 🛡 Built-in safety
- SSRF protection — every host is DNS-resolved first; loopback, RFC-1918, CGNAT, link-local (incl. cloud metadata `169.254.169.254`) and IPv6 ULA targets are blocked.
- In-memory per-IP rate limiting, JSON body limits, and hardened response headers (CSP, nosniff, no-framing).
- Defensive UI: every string from remote pages/APIs is HTML-escaped.

---

## Quick start (local)

```bash
npm install
npm start          # http://localhost:3000
```

The app runs with **zero API keys** — path tracing and the UI work immediately; engines, web presence and the AI verdict show a friendly "not configured" notice until configured.

## API keys

## API keys

| Env var | Where to get it | Free tier |
|---|---|---|
| `VT_API_KEY` | [virustotal.com](https://www.virustotal.com/gui/my-api) | 4 lookups/min · 500/day |
| `APIFY_API_TOKEN` | [console.apify.com/settings/integrations](https://console.apify.com/settings/integrations) — powers **web results**, **reverse-image search** and the AI's web-reputation factor | $5 usage credit/month ≈ 2,000 reverse-image searches |
| `TYPESAFE_API_KEY` | [console.typesafe.ai](https://console.typesafe.ai/home) — powers the AI safety verdict (Jev) | see console |
| `PHOTOSCAN_URL` | *(optional)* image-analysis endpoint override | defaults to the hosted service |

Run with keys locally:

```bash
VT_API_KEY=xxx APIFY_API_TOKEN=yyy TYPESAFE_API_KEY=zzz npm start
```

### Optional settings

| Env var | Default | Meaning |
|---|---|---|
| `PORT` | `3000` | HTTP port (Render sets this automatically) |
| `JEVAI_MODEL` | `jev-latest` | AI verdict model alias |
| `APIFY_RIS_ACTOR` | `omkar-cloud~google-reverse-image-search` | Reverse-image-search actor |
| `APIFY_SEARCH_ACTOR` | `apify~google-search-scraper` | Web-search actor (domain results) |
| `MAX_UPLOAD_MB` | `15` | Max image size |
| `TRACE_MAX_HOPS` | `10` | Max redirects followed per trace (capped at 20) |
| `RATE_LIMIT_PER_MIN` | `40` | API requests per client IP per minute |
| `PHOTOSCAN_PROMPT` | *(built-in)* | Custom image-analysis prompt |

Every failed web-search call logs the exact diagnosis for the deployer:

```
[web-search] actor omkar-cloud~google-reverse-image-search failed: HTTP 401 ...
```

The on-page message stays white-labeled and points the deployer here.

---

## Deploy to Render (free tier)

### Option A — Dashboard

1. Go to [dashboard.render.com](https://dashboard.render.com) → **New → Web Service** and connect your Git repo containing this code.
2. Settings:
   - **Runtime:** Node
   - **Build command:** `npm install`
   - **Start command:** `npm start`
   - **Instance type:** Free
3. Add environment variables (**Environment** tab → **Add Environment Variable**):

   | Key | Value |
   |---|---|
   | `VT_API_KEY` | your VirusTotal key |
   | `APIFY_API_TOKEN` | your Apify API token |
   | `TYPESAFE_API_KEY` | your AI-verdict key |

4. **Create Web Service** → wait for the build → open your `onrender.com` URL. Done.

> Free-tier note: the service sleeps after ~15 min of inactivity; the first request afterwards takes ~30–60 s to wake up. VirusTotal's free quota is 4 lookups/min — the app surfaces a clear message if you hit it.

### Option B — Blueprint (`render.yaml` included)

```bash
pip install render-cli   # or: npm i -g @render/cli
render blueprint launch  # from the repo root — prompts you for the env keys
```

The blueprint marks the API keys as `sync: false`, so Render asks for them at launch and never commits them to the repo.

### Web search setup (Apify)

The web features — "What the web says" on the link scanner, reverse-image search on the image scanner, and the AI's web-reputation factor — run on [Apify](https://apify.com) actors:

- **Reverse-image search**: the *Google Reverse Image Search* actor finds **every page using a given image** — title, link, source, domain, date and image size (up to 400 pages per picture).
- **Web results**: the official *Google Search Results* actor fetches what the web says about the scanned domain.

**Setup (2 minutes, no credit card):**

1. Sign up at [apify.com](https://apify.com/) — the free plan includes **$5 of usage credit every month** (≈ 2,000 reverse-image searches at the actor's $2.50/1,000 images pricing).
2. Copy your API token: [console.apify.com/settings/integrations](https://console.apify.com/settings/integrations) → **API tokens**.
3. Set `APIFY_API_TOKEN` on Render → Environment → **Save & Deploy**. That's it — no zones, no proxies, no extra credentials.

**How it's billed:** each reverse-image search runs one actor call for one image URL; each link scan runs one web-search actor call. The $5 monthly free credit covers roughly 2,000 of them combined; unused credit resets monthly. Live scraping means a reverse-image search can take up to ~2–4 minutes — the UI shows progress and results arrive when ready.

**Reverse-image search needs a public image URL.** Paste the image's URL in the URL field of the image scanner. Uploaded files (drag & drop) get the full AI content analysis, but the reverse-image card explains that a URL is needed for the web lookup (the search backend looks pictures up by URL — it has no way to receive an uploaded file).

**Verifying your token works** — a `200` with a JSON array means everything is set up:

```bash
curl -sS -X POST "https://api.apify.com/v2/acts/omkar-cloud~google-reverse-image-search/run-sync-get-dataset-items?token=YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"images":["https://upload.wikimedia.org/wikipedia/commons/a/a8/Tour_Eiffel_Wikimedia_Commons.jpg"]}'
```

**Common errors** (check Render logs for `[web-search]`):

| On-page symptom / log | Meaning | Fix |
|---|---|---|
| `HTTP 401/403` | Wrong or expired token | Re-copy it from console.apify.com → Settings → Integrations and redeploy. |
| `HTTP 402` | Out of usage credit | Top up at [apify.com/pricing](https://apify.com/pricing) or wait for the monthly free-credit reset. |
| `HTTP 404` | Actor ID override is wrong | Restore the defaults (`omkar-cloud~google-reverse-image-search`, `apify~google-search-scraper`) and redeploy. |
| `HTTP 400` (rejected run) | The actor rejected the input | This is fixed in the current build (the search actor needs `queries` as a plain string — older builds sent an array). Redeploy the latest zip. If it persists, the `[web-search]` log line shows the exact reason. |
| `HTTP 408/500` or timeout | Actor run took too long or crashed | Retry — cold-started actors can take a couple of minutes; the wait budget is ~4.8 minutes. |

---

## API reference

### `POST /api/scan/url`
```json
{ "url": "http://example.com" }
```
Returns:
```jsonc
{
  "url": "…", "scannedAt": "…",
  "trace": {
    "startUrl": "…", "hopCount": 2, "truncated": false,
    "totalMs": 259, "distinctHosts": 1, "crossDomainHops": 0,
    "usesIpHost": false, "idnHomograph": false, "privateDowngrade": false,
    "hops": [
      { "url": "…", "host": "…", "ip": "…", "status": 301, "redirectTo": "…",
        "secure": true, "isIpHost": false, "server": "…", "contentType": "…", "ms": 104,
        "page": { "title": "…", "description": "…", "favicon": "…",
                  "hasPasswordInput": false, "metaRefreshTarget": null } }
    ]
  },
  "engines": { "verdict": "clean", "stats": { … }, "reputation": 50, "engines": [ … ] },
  "web": { "available": true, "resultCount": 42, "results": [ { "title", "link", "source", "description", "rank" } ] },
  "ai": {
    "verdict": "safe",            // safe | caution | unsafe
    "adjusted": false,           // true if the code guardrail raised the verdict
    "riskScore": 0.15,            // 0–1
    "confidence": 0.86,           // 0–1
    "factors": [ { "name": "Obfuscated URL structure", "value": 0.02 }, … ]
  }
}
```

The AI verdict runs whenever `TYPESAFE_API_KEY` is set — **even without other keys**, it judges from the trace alone (and weighs web results when they're configured).

### `POST /api/scan/image`
```json
{ "image": "<data URL | base64 | https://…>" }
```
Returns `{ image: { bytes, mime, sourceUrl }, analysis: { description, ocr[], tags[], safety }, web: { available, matchCount, exactMatches[] } }` — each match: `{ title, link, source, domain, date, imageSize, rank }`.
Either engine failing (e.g. missing key) is reported in its own `error` field — the other still runs.

### Others
- `GET /api/health` — liveness probe
- `GET /api/config` — generic capability flags (never names providers)

---

## Project layout

```
tracelens/
├── server.js          # Express server: tracer, engines, web search, AI verdict, guards
├── package.json       # single runtime dep (express)
├── render.yaml        # Render blueprint
└── public/
    ├── index.html     # UI markup
    ├── style.css      # responsive dark theme
    └── app.js         # UI logic incl. animated browser player
```

## Responsible use

TraceLens is built for **authorized investigations, security research and education**. Scanned content belongs to its respective owners — respect the law, platform terms of service, and the privacy of the people behind the data you examine.

## License

MIT
