# TraceLens 🔍

**OSINT toolkit for links & images** — check whether a URL is safe with 70+ security engines and an independent **AI safety verdict**, trace its real redirect path like a browser and replay every hop as an animation, see **what the web says** about the domain, and run image intelligence (OCR, objects, safety, reverse-image search).

![TraceLens](https://img.shields.io/badge/stack-Node.js%20%2B%20Express-339933) ![UI](https://img.shields.io/badge/UI-vanilla%20JS%20%2B%20CSS-22d3ee) ![Deploy](https://img.shields.io/badge/deploy-Render%20free%20tier-8b5cf6)

> **White-labeled by design** — the UI and all client-visible API responses never name the underlying providers. Visitors only see generic capability names ("security engines", "AI verdict", "web presence"). Provider details exist here, in the deployer's env vars and server logs only.

---

## Features

### 🔗 Link Scanner
- **AI safety verdict & threat classification** — an independent AI layer reads the full scan report (trace, engine results and their site categories, page signals and visible content, and the vulnerability assessment) and returns a **Safe / Caution / Unsafe** verdict with a confidence score, a 5-level risk meter, per-factor findings, and a **specific threat type**: phishing, scam/fraud, malware distribution, misleading download, adult/spam, or counterfeit — with its own confidence and the alternatives the AI weighed. It reads a **text excerpt of the actual page content**, and engine site-categories act as ground truth for the threat type (multiple vendors categorizing the site as "phishing" overrides the AI's guess). Code guardrails ensure the AI can never under-call a URL that many engines flagged, a page with multiple high-severity vulnerabilities, or a link with a concrete classified threat.
- **Security engine verdict** — 70+ AV engines: malicious/suspicious/harmless counts, community reputation, per-engine results with an "only flagged" filter.
- **Page security assessment** — the final page is fetched through Bright Data's network (Fetch API — no zone needed, free tier — or a Web Unlocker zone when configured) and passively scanned for vulnerabilities: **OWASP secure headers** (HSTS, CSP, clickjacking protection, nosniff, Referrer-Policy, Permissions-Policy), **cookie security flags** (Secure/HttpOnly/SameSite), **mixed content** (script/iframe over HTTP on HTTPS pages), **outdated software** (jQuery < 3.5 incl. CVE-2020-11022/23 & CVE-2019-11358, Bootstrap < 3.4 CVE-2019-8331), **forms & TLS** (password forms over HTTP, external form targets — a phishing-kit signal), **info disclosure** (server/powered-by banners) and **risky inline JS** (eval/document.write). Results are scored 0–100 with a letter grade and severity-ranked findings. If the page fetch fails, the scan falls back to the tracer's own page capture automatically.
- **Scan progress bar** — the scan streams phase-by-phase (tracing → engines → page scan → AI verdict), so you always see exactly what's running and what's done.
- **Redirect-path tracing** — the server follows the URL hop-by-hop (DNS → status code → `Location` header → final page), collecting IP, server software, content type, TLS state and page metadata. The tracer also detects **password login forms** (credential-harvesting signal), **client-side meta-refresh redirects**, **raw-IP hosts**, **punycode/IDN homograph domains**, **cross-domain redirect counts**, credentials embedded in the URL, and HTTPS downgrades.
- **Animated browser replay** — a lightweight built-in browser mockup plays the traced path back to you: typewriter URL bar, loading progress, redirect arrows, and a slide for every hop. Play / pause / step / jump to any hop, adjustable speed (0.5×–4×).
- **Path diagram** — a static vertical map of the whole chain for at-a-glance review.

### 🖼 Image Scanner
- **Dual-model AI analysis** — two AI models analyze every image **in parallel** and their findings are merged for accuracy: a primary model (strong general analysis) and a second model (Cloudflare Workers AI, strong **multilingual OCR — including Sinhala**). In the merged report:
  - **OCR entries are unioned and deduplicated** — each entry shows which model read it, and text found by **both models** is flagged as confirmed.
  - **Sinhala-aware accuracy** — when Sinhala script is detected (සිංහල), those entries are surfaced first and transcriptions favor the stronger multilingual model (the primary model is unreliable for Sinhala).
  - Descriptions from both models are shown (the second in a collapsible), tags are unioned, and safety takes the more cautious of the two ratings.
  - Either model failing degrades gracefully to the other — the report shows per-model status chips (generic names; visitors never learn the providers).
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
| `APIFY_API_TOKEN` | [console.apify.com/settings/integrations](https://console.apify.com/settings/integrations) — powers **reverse-image search** | $5 usage credit/month ≈ 2,000 searches |
| `BRIGHTDATA_API_KEY` | [brightdata.com](https://brightdata.com/) → Account Settings → API key — powers the **page vulnerability scan** (Fetch API, no zone needed) | 5,000 requests/month |
| `TYPESAFE_API_KEY` | [console.typesafe.ai](https://console.typesafe.ai/home) — powers the AI safety verdict (Jev) | see console |
| `CLOUDFLARE_ACCOUNT_ID` + `CLOUDFLARE_API_TOKEN` | [dash.cloudflare.com](https://dash.cloudflare.com/) → Workers AI — enables the **second image-analysis model** (dual pipeline, Sinhala/multilingual OCR) | see Workers AI pricing (~$0.10/$0.30 per M tokens) |
| `PHOTOSCAN_URL` | *(optional)* image-analysis endpoint override | defaults to the hosted service |

Run with keys locally:

```bash
VT_API_KEY=xxx APIFY_API_TOKEN=yyy BRIGHTDATA_API_KEY=zzz TYPESAFE_API_KEY=www \
CLOUDFLARE_ACCOUNT_ID=aaa CLOUDFLARE_API_TOKEN=bbb npm start
```

### Optional settings

| Env var | Default | Meaning |
|---|---|---|
| `PORT` | `3000` | HTTP port (Render sets this automatically) |
| `JEVAI_MODEL` | `jev-latest` | AI verdict model alias |
| `APIFY_RIS_ACTOR` | `omkar-cloud~google-reverse-image-search` | Reverse-image-search actor |
| `BRIGHTDATA_UNLOCKER_ZONE` | *(unset)* | Optional — set to your Web Unlocker zone's name for full-fidelity headers; the default Fetch API needs no zone |
| `CLOUDFLARE_MODEL` | `@cf/google/gemma-4-26b-a4b-it` | Second image-analysis model ID |
| `MAX_UPLOAD_MB` | `15` | Max image size |
| `TRACE_MAX_HOPS` | `10` | Max redirects followed per trace (capped at 20) |
| `RATE_LIMIT_PER_MIN` | `40` | API requests per client IP per minute |
| `PHOTOSCAN_PROMPT` / `GEMMA_PROMPT` | *(built-in)* | Custom analysis prompts for the primary / secondary model |

Every failed analysis or page-scan call logs the exact diagnosis for the deployer:

```
[analysis-2] failed: 401 "Authentication error"
[page-scan] unlocker failed: HTTP 401 ...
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
   | `BRIGHTDATA_API_KEY` | your Bright Data API key (page vuln scan) |
   | `TYPESAFE_API_KEY` | your AI-verdict key |

4. **Create Web Service** → wait for the build → open your `onrender.com` URL. Done.

> Free-tier note: the service sleeps after ~15 min of inactivity; the first request afterwards takes ~30–60 s to wake up. VirusTotal's free quota is 4 lookups/min — the app surfaces a clear message if you hit it.

### Option B — Blueprint (`render.yaml` included)

```bash
pip install render-cli   # or: npm i -g @render/cli
render blueprint launch  # from the repo root — prompts you for the env keys
```

The blueprint marks the API keys as `sync: false`, so Render asks for them at launch and never commits them to the repo.

### Reverse-image search setup (Apify)

Reverse-image search on the image scanner runs on [Apify](https://apify.com) actors:

- **Reverse-image search**: the *Google Reverse Image Search* actor finds **every page using a given image** — title, link, source, domain, date and image size (up to 400 pages per picture).

**Setup (2 minutes, no credit card):**

1. Sign up at [apify.com](https://apify.com/) — the free plan includes **$5 of usage credit every month** (≈ 2,000 reverse-image searches at the actor's $2.50/1,000 images pricing).
2. Copy your API token: [console.apify.com/settings/integrations](https://console.apify.com/settings/integrations) → **API tokens**.
3. Set `APIFY_API_TOKEN` on Render → Environment → **Save & Deploy**. That's it — no zones, no proxies, no extra credentials.

**How it's billed:** each reverse-image search runs one actor call for one image URL. The $5 monthly free credit covers roughly 2,000 of them; unused credit resets monthly. Live scraping means a reverse-image search can take up to ~2–4 minutes — the UI shows progress and results arrive when ready.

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
| `HTTP 404` | Actor ID override is wrong | Restore the default (`omkar-cloud~google-reverse-image-search`) and redeploy. |
| `HTTP 408/500` or timeout | Actor run took too long or crashed | Retry — cold-started actors can take a couple of minutes; the wait budget is ~4.8 minutes. |

### Page vulnerability scan setup (Bright Data)

The link scanner's security assessment fetches the final page through Bright Data's network and analyzes it. **The default path uses the Fetch API, which needs no zone at all** — just your API key — so it works on the free tier out of the box. It returns the full page HTML (with anti-bot unblocking handled for you); response headers for the header-based checks come from the tracer's own final-hop capture of the same page.

If you ever create a **Web Unlocker zone** (higher fidelity — real response headers including `Set-Cookie`), set `BRIGHTDATA_UNLOCKER_ZONE` to its name and the scan will use it automatically, falling back to the Fetch API if it fails.

**Setup (2 minutes, no credit card, no zone needed):**

1. Sign up at [brightdata.com](https://brightdata.com/) — the free tier includes 5,000 requests/month, no card required.
2. **Account Settings → API key** — copy the default key (shown only once).
3. Set `BRIGHTDATA_API_KEY` on Render → Environment → **Save & Deploy**. That's it.

**Verifying your key works** — a `200` with a JSON array means everything is set up:

```bash
curl -sS -X POST "https://api.brightdata.com/datasets/v3/scrape?dataset_id=gd_m6gjtfmeh43we6cqc" \
  -H "Authorization: Bearer YOUR_KEY" -H "Content-Type: application/json" \
  -d '{"input":[{"url":"https://example.com"}]}'
```

**Optional — Web Unlocker zone (full-fidelity headers):** control panel → zones → **Add zone** → **Web Unlocker API**, then set `BRIGHTDATA_UNLOCKER_ZONE` to its name. When set, the scan tries the zone first (it returns `status_code`, full `headers`, and `body`) and falls back to the Fetch API on failure.

**Common errors** (check Render logs for `[page-scan]`):

| On-page symptom / log | Meaning | Fix |
|---|---|---|
| `HTTP 401/403` | Wrong or expired API key | Re-copy it from Account Settings → API key and redeploy. |
| `HTTP 402/429` | Out of credits or rate limit | Free credits reset monthly; check your balance in the control panel. |
| Zone error (`HTTP 400`) after setting `BRIGHTDATA_UNLOCKER_ZONE` | No Web Unlocker zone with that name | Fix the zone name or unset the variable (the Fetch API needs no zone) and redeploy. |
| "Fallback used" note on the card | The page fetcher failed but the tracer's capture was analyzed anyway | See the `[page-scan]` log line for why — results are still real, just from the tracer's fetch. |

### Second image-analysis model setup (Cloudflare Workers AI)

The image scanner runs a **dual pipeline**: the primary model plus a second model on Cloudflare Workers AI (`@cf/google/gemma-4-26b-a4b-it` by default) that is substantially better at transcribing **Sinhala** and other non-Latin scripts. Both run in parallel; OCR is unioned with per-model attribution ("confirmed" when both read the same text), and when Sinhala is detected, those entries are prioritized and prefer the second model's transcription.

**Setup (3 minutes):**

1. Sign up / log in at [dash.cloudflare.com](https://dash.cloudflare.com/) and open the **Workers AI** section (the free plan includes a small amount of usage; beyond that, Neuron pricing applies — the model costs ~$0.10 per million input tokens / $0.30 per million output tokens, so thousands of scans cost cents).
2. Copy your **Account ID** (Workers AI overview page, right sidebar) into `CLOUDFLARE_ACCOUNT_ID`.
3. Create an **API token**: [dash.cloudflare.com/profile/api-tokens](https://dash.cloudflare.com/profile/api-tokens) → **Create Token** → use the *Workers AI* template (or a custom token with **Account → Workers AI → Read & Write**). Set `CLOUDFLARE_API_TOKEN` to it.
4. Set both env vars on Render → Environment → **Save & Deploy**.

**Verifying your credentials work** — a `200` with `{"success":true,…}` means everything is set up:

```bash
curl -sS -X POST "https://api.cloudflare.com/client/v4/accounts/YOUR_ACCOUNT_ID/ai/run/@cf/google/gemma-4-26b-a4b-it" \
  -H "Authorization: Bearer YOUR_TOKEN" -H "Content-Type: application/json" \
  -d '{"messages":[{"role":"user","content":"Say hi"}]}'
```

**Common errors** (check Render logs for `[analysis-2]`):

| On-page symptom / log | Meaning | Fix |
|---|---|---|
| Credentials-rejected message (`HTTP 401/403`) | Wrong token or account ID | Re-copy the Account ID (Workers AI overview page) and a fresh token with Workers AI permissions; redeploy. |
| Model/account not found (`HTTP 404`) | Wrong model ID or account ID | Restore the default model (`@cf/google/gemma-4-26b-a4b-it`) and check the account ID; redeploy. |
| `HTTP 429` | Rate limited | Retry shortly. |
| "Model 2 failed" chip but analysis still shows | The second model errored; the primary model's analysis is shown alone | See the `[analysis-2]` log line for the reason — the chip's tooltip also carries it. |

---

## API reference

### `POST /api/scan/url` *(streaming)*
```json
{ "url": "http://example.com" }
```
Responds with **NDJSON** — one JSON object per line, in phase order (this is what drives the progress bar):
```jsonc
{"phase":"start","url":"…"}
{"phase":"trace","trace":{ "startUrl":"…","hopCount":2,"truncated":false,"totalMs":259,
  "distinctHosts":1,"crossDomainHops":0,"usesIpHost":false,"idnHomograph":false,
  "privateDowngrade":false,"credentialsInUrl":false,
  "hops":[ { "url":"…","host":"…","ip":"…","status":301,"redirectTo":"…","secure":true,
    "isIpHost":false,"server":"…","contentType":"…","ms":104,
    "page":{ "title":"…","description":"…","favicon":"…","hasPasswordInput":false,"metaRefreshTarget":null } } ] }}
{"phase":"engines","engines":{ "verdict":"clean","stats":{…},"reputation":50,"engines":[…] }}
{"phase":"page","security":{ "available":true,"source":"unlocker|tracer","statusCode":200,"https":true,
  "score":0,"grade":"F","counts":{ "high":4,"medium":5,"low":7 },
  "stats":{ "headerChecksPassed":0,"headerChecksTotal":6,"missingHeaders":[…],
    "cookiesAnalyzed":2,"cookiesInsecure":2,"mixedContentActive":2,"mixedContentPassive":1,
    "libraries":["jQuery 1.10.2","Bootstrap 3.3.7"],"disclosed":["Server: nginx/1.14.0"],
    "inlineEventHandlers":1,"passwordFormOverHttp":false,"externalFormAction":true },
  "findings":[ { "id":"…","category":"headers|cookies|transport|software|forms|disclosure|javascript",
    "severity":"high|medium|low","title":"…","detail":"…" } ] }}
{"phase":"ai","ai":{ "verdict":"unsafe","adjusted":false,"riskScore":0.93,"confidence":0.88,
  "threat":"phishing","threatLabel":"Phishing — credential harvesting","threatConfidence":0.9,
  "threatAdjusted":false,"threatProbabilities":[ { "type":"phishing","value":0.9 }, { "type":"scam","value":0.05 } ],
  "factors":[ { "name":"Outdated or vulnerable software","value":0.8 }, … ] }}
{"phase":"done","url":"…","scannedAt":"…"}
```
A mid-stream failure emits `{"phase":"error","error":"…"}` and closes.

`threat` is one of `none`, `phishing`, `scam`, `malware`, `fake_download`, `adult_spam`, `counterfeit` — classified from the complete report (engine flags + site categories, page content, URL, redirects, vulnerabilities). When several security vendors categorize the site (e.g. "phishing"), that ground truth overrides the AI's pick and `threatAdjusted` becomes true.

The AI verdict runs whenever `TYPESAFE_API_KEY` is set — **even without other keys**, it judges from the trace alone (and weighs the vulnerability assessment when it's available).

### `POST /api/scan/image`
```json
{ "image": "<data URL | base64 | https://…>" }
```
Returns:
```jsonc
{
  "image": { "bytes": 3480, "mime": "image/png", "sourceUrl": null },
  "analysis": {
    "description": "…",                 // primary model
    "descriptionSecondary": "…",         // second model (when configured)
    "sinhalaDetected": true,             // Sinhala script found in the OCR
    "models": { "primary": "ok", "secondary": "ok" },   // or an error message per model
    "ocr": [ { "content": "ශ්‍රී ලංකා…", "location": "top", "notes": "",
               "source": "primary|secondary", "confirmed": true /* found by both */ } ],
    "tags": ["…"],                       // unioned from both models
    "safety": { "rating": "safe", "notes": "…", "categories": { … } }
  },
  "web": { "available": true, "matchCount": 3, "exactMatches": [ { "title", "link", "source", "domain", "date", "imageSize", "rank" } ] }
}
```
Either analysis model failing (e.g. missing key) degrades to the other — the `models` object reports per-model status. The reverse-image search likewise reports its own `error` while analysis still runs.

### Others
- `GET /api/health` — liveness probe
- `GET /api/config` — generic capability flags (never names providers)

---

## Project layout

```
tracelens/
├── server.js          # Express server: tracer, engines, page vuln scan, AI verdict, guards
├── package.json       # single runtime dep (express)
├── render.yaml        # Render blueprint
└── public/
    ├── index.html     # UI markup
    ├── style.css      # responsive dark theme
    └── app.js         # UI logic incl. streaming progress + animated browser player
```

## Responsible use

TraceLens is built for **authorized investigations, security research and education**. Scanned content belongs to its respective owners — respect the law, platform terms of service, and the privacy of the people behind the data you examine.

## License

MIT
