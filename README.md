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
- **Reverse-image search** — powered by web-scale reverse search: **exact matches** (pages hosting the same image) and **visual matches** (similar images), with thumbnails, sources and links — tabbed for at-a-glance triage. Works with pasted image URLs out of the box; uploaded files are supported too when upload credentials are configured (see *Web search setup*).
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

| Env var | Where to get it | Free tier |
|---|---|---|
| `VT_API_KEY` | [virustotal.com](https://www.virustotal.com/gui/my-api) | 4 lookups/min · 500/day |
| `BRIGHTDATA_API_KEY` | [brightdata.com](https://brightdata.com/) → Account Settings → API key — powers **web results**, **reverse-image search** and the AI's web-reputation factor | 5,000 requests/month (credits reset monthly) |
| `TYPESAFE_API_KEY` | [console.typesafe.ai](https://console.typesafe.ai/home) — powers the AI safety verdict (Jev) | see console |
| `PHOTOSCAN_URL` | *(optional)* image-analysis endpoint override | defaults to the hosted service |

Run with keys locally:

```bash
VT_API_KEY=xxx BRIGHTDATA_API_KEY=yyy TYPESAFE_API_KEY=zzz npm start
```

### Optional settings

| Env var | Default | Meaning |
|---|---|---|
| `PORT` | `3000` | HTTP port (Render sets this automatically) |
| `JEVAI_MODEL` | `jev-latest` | AI verdict model alias |
| `BRIGHTDATA_SERP_ZONE` | `serp_api1` | Name of your SERP API zone (see setup below) |
| `BRIGHTDATA_PROXY` | *(unset)* | `user:pass@host:port` — enables reverse-image search for **uploaded** files (see setup below) |
| `MAX_UPLOAD_MB` | `15` | Max image size |
| `TRACE_MAX_HOPS` | `10` | Max redirects followed per trace (capped at 20) |
| `RATE_LIMIT_PER_MIN` | `40` | API requests per client IP per minute |
| `PHOTOSCAN_PROMPT` | *(built-in)* | Custom image-analysis prompt |

Every failed web-search call logs the exact diagnosis for the deployer:

```
[web-search] error: HTTP 401 {"..."}
[web-search] lens upload denied: HTTP 403 ...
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
   | `BRIGHTDATA_API_KEY` | your Bright Data API key |
   | `TYPESAFE_API_KEY` | your AI-verdict key |
   | `BRIGHTDATA_PROXY` | *(optional)* upload credentials — see below |

4. **Create Web Service** → wait for the build → open your `onrender.com` URL. Done.

> Free-tier note: the service sleeps after ~15 min of inactivity; the first request afterwards takes ~30–60 s to wake up. VirusTotal's free quota is 4 lookups/min — the app surfaces a clear message if you hit it.

### Option B — Blueprint (`render.yaml` included)

```bash
pip install render-cli   # or: npm i -g @render/cli
render blueprint launch  # from the repo root — prompts you for the env keys
```

The blueprint marks the API keys as `sync: false`, so Render asks for them at launch and never commits them to the repo.

### Web search setup (Bright Data)

The web features — "What the web says" on the link scanner, reverse-image search on the image scanner, and the AI's web-reputation factor — run on Bright Data's SERP API. The free tier includes **5,000 requests/month** (1 request = 1 credit), and credits reset on the 1st of each month. One URL scan costs 1 request (domain web search); one image scan costs 1 request (reverse-image search).

**Setup (5 minutes, no credit card):**

1. Sign up at [brightdata.com](https://brightdata.com/) — the free tier (5,000 credits/month) is available without a card.
2. **Account Settings → API key** — copy the default key (or create one). It's shown only once.
3. **Control panel → zones** ([brightdata.com/cp/zones](https://brightdata.com/cp/zones)) → **Add zone** → choose **SERP API**. Name it exactly `serp_api1` (the app's default — or set `BRIGHTDATA_SERP_ZONE` to a different name). Parsed-JSON output is part of the SERP zone type.
4. Set the env vars on Render → Environment → **Save & Deploy**:
   - `BRIGHTDATA_API_KEY` — the key from step 2
   - `BRIGHTDATA_SERP_ZONE` — only if you named your zone something other than `serp_api1`

**Reverse-image search on uploaded files (optional):**

Pasting a public image URL works out of the box — the app asks the search backend to look it up directly. For **uploaded** images there's no public URL, so the file is sent through Bright Data's proxy network instead. To enable it:

1. Open your SERP zone in the control panel → **Access details** — you'll see your proxy username (format `brd-customer-hl_XXXXX-zone-serp_api1`) and password.
2. Set `BRIGHTDATA_PROXY` to `USERNAME:PASSWORD@brd.superproxy.io:44445` (substitute your values) and redeploy.

Without this, uploaded images still get the full AI content analysis — only the reverse-image search card shows a notice explaining how to enable it (or to paste a URL instead).

**Verifying your key works** — a `200` with JSON means everything is set up:

```bash
curl -sS -X POST "https://ub.api.brightdata.com/request" \
  -H "Authorization: Bearer YOUR_KEY" -H "Content-Type: application/json" \
  -d '{"zone":"serp_api1","url":"https://www.google.com/search?q=test","format":"json"}'
```

**Common errors** (check Render logs for `[web-search]`):

| On-page symptom / log | Meaning | Fix |
|---|---|---|
| `HTTP 401/403` | Wrong or expired API key | Re-copy it from Account Settings → API key and redeploy. |
| Zone-not-found message | No SERP zone with the configured name | Create the zone (step 3 above), or set `BRIGHTDATA_SERP_ZONE` to match your zone's name. |
| `HTTP 429/402` | Out of credits or rate limit | Free credits reset monthly; check your balance in the control panel. |
| "unexpected format" | Zone isn't a SERP zone | Re-create it as a **SERP API** zone type (not a generic proxy/scraper zone). |
| Upload search unavailable | `BRIGHTDATA_PROXY` missing | Follow the optional proxy setup above. |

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
Returns `{ image: { bytes, mime, sourceUrl }, analysis: { description, ocr[], tags[], safety }, web: { available, exactMatches[], visualMatches[] } }` — each match: `{ title, link, source, image, rank }`.
Either engine failing (e.g. missing key) is reported in its own `error` field — the other still runs.

### Others
- `GET /api/health` — liveness probe
- `GET /api/config` — generic capability flags (never names providers)

---

## Project layout

```
tracelens/
├── server.js          # Express server: tracer, engines, web search, AI verdict, guards
├── package.json       # runtime deps: express, undici (proxy uploads)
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
