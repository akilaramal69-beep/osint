# TraceLens 🔍

**OSINT toolkit for links & images** — check whether a URL is safe with 70+ security engines and an independent **AI safety verdict**, trace its real redirect path like a browser and replay every hop as an animation, and run image intelligence (OCR, objects, safety, web presence).

![TraceLens](https://img.shields.io/badge/stack-Node.js%20%2B%20Express-339933) ![UI](https://img.shields.io/badge/UI-vanilla%20JS%20%2B%20CSS-22d3ee) ![Deploy](https://img.shields.io/badge/deploy-Render%20free%20tier-8b5cf6)

> **White-labeled by design** — the UI and all client-visible API responses never name the underlying providers. Visitors only see generic capability names ("security engines", "AI verdict", "web presence"). Provider details exist here, in the deployer's env vars and server logs only.

---

## Features

### 🔗 Link Scanner
- **AI safety verdict** — an independent AI layer reads the full scan report (trace, engine results, page signals) and returns a **Safe / Caution / Unsafe** verdict with a confidence score, a 5-level risk meter, and per-factor findings (flagged engines, cross-domain redirects, lookalike domains, obfuscated URLs, insecure transport, suspicious content). A code guardrail ensures the AI can never under-call a URL that many engines flagged.
- **Security engine verdict** — 70+ AV engines: malicious/suspicious/harmless counts, community reputation, per-engine results with an "only flagged" filter.
- **Redirect-path tracing** — the server follows the URL hop-by-hop (DNS → status code → `Location` header → final page), collecting IP, server software, content type, TLS state and page metadata. The tracer also detects **password login forms** (credential-harvesting signal), **client-side meta-refresh redirects**, **raw-IP hosts**, **punycode/IDN homograph domains**, **cross-domain redirect counts**, and HTTPS downgrades.
- **Animated browser replay** — a lightweight built-in browser mockup plays the traced path back to you: typewriter URL bar, loading progress, redirect arrows, and a slide for every hop. Play / pause / step / jump to any hop, adjustable speed (0.5×–4×).
- **Path diagram** — a static vertical map of the whole chain for at-a-glance review.

### 🖼 Image Scanner
- **AI image analysis** — scene description, full OCR with per-item locations & notes, object/tag cloud, and a structured safety assessment (violence / adult content / hate symbols / personal data / geolocation risk).
- **Web presence** — best-guess labels, web entities with relevance scores, pages containing the image, and tabs for exact / partial / visually-similar matches found on the web.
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
| `GOOGLE_VISION_API_KEY` | [Google Cloud Console](https://console.cloud.google.com/) → enable **Cloud Vision API** → create an API key | 1,000 units/month |
| `TYPESAFE_API_KEY` | [console.typesafe.ai](https://console.typesafe.ai/home) — powers the AI safety verdict (Jev) | see console |
| `PHOTOSCAN_URL` | *(optional)* image-analysis endpoint override | defaults to the hosted service |

Run with keys locally:

```bash
VT_API_KEY=xxx GOOGLE_VISION_API_KEY=yyy TYPESAFE_API_KEY=zzz npm start
```

### Optional settings

| Env var | Default | Meaning |
|---|---|---|
| `PORT` | `3000` | HTTP port (Render sets this automatically) |
| `JEVAI_MODEL` | `jev-latest` | AI verdict model alias |
| `GOOGLE_PROJECT_ID` | *(unset)* | Sent as `x-goog-user-project` — set only if your Vision key belongs to a different project/organization than the request context |
| `VISION_URL` | Google's endpoint | Override the web-presence endpoint (self-hosted proxy, testing) |
| `MAX_UPLOAD_MB` | `15` | Max image size |
| `TRACE_MAX_HOPS` | `10` | Max redirects followed per trace (capped at 20) |
| `RATE_LIMIT_PER_MIN` | `40` | API requests per client IP per minute |
| `PHOTOSCAN_PROMPT` | *(built-in)* | Custom image-analysis prompt |

When a web-presence call is denied, the app logs the exact diagnosis for the deployer, e.g.:

```
[web-presence] denied: HTTP 403 status=PERMISSION_DENIED reason=SERVICE_DISABLED message="Permission denied on the service."
```

Match the `reason=` code to the table below for the fix.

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
   | `GOOGLE_VISION_API_KEY` | your Google Vision key |
   | `TYPESAFE_API_KEY` | your AI-verdict key |

4. **Create Web Service** → wait for the build → open your `onrender.com` URL. Done.

> Free-tier note: the service sleeps after ~15 min of inactivity; the first request afterwards takes ~30–60 s to wake up. VirusTotal's free quota is 4 lookups/min — the app surfaces a clear message if you hit it.

### Option B — Blueprint (`render.yaml` included)

```bash
pip install render-cli   # or: npm i -g @render/cli
render blueprint launch  # from the repo root — prompts you for the env keys
```

The blueprint marks the API keys as `sync: false`, so Render asks for them at launch and never commits them to the repo.

### Google Vision key checklist (fixes "Permission denied on the service")

If the web-presence card reports that credentials were denied, the key is being rejected — **the app now tells you exactly why**. Every failed call writes the precise denial reason to your Render logs (look for `[web-presence] denied:`), and the on-page message names the specific cause. The reasons and their fixes:

| Reason (in logs) | Meaning | Fix |
|---|---|---|
| `SERVICE_DISABLED` | The **Cloud Vision API is not enabled** for the key's project — the most common cause of "Permission denied on the service" | Console → **APIs & Services → Library → Cloud Vision API → Enable** — and make sure you enable it in **the same project the key belongs to** (check the project dropdown at the top). Then redeploy. |
| `API_TARGET_BLOCKED` | The key is **API-restricted** and Vision isn't on its allowlist | Console → **APIs & Services → Credentials** → your key → **API restrictions** → add *Cloud Vision API* (or choose "Don't restrict key"). Then redeploy. |
| `API_KEY_INVALID` | Key typo or deleted | Re-copy the key into the `GOOGLE_VISION_API_KEY` env var. Then redeploy. |
| `IP_BLOCKED` / `CLIENT_IP_BLOCKED` | Key is restricted to specific IPs | Add the deployment's egress IPs to the allowlist — or remove the IP restriction (Render free-tier IPs aren't static, so removing it is easier). Then redeploy. |
| `REFERER_BLOCKED` | Key is restricted to HTTP referrers | **Remove referrer restrictions entirely** — server-side calls send no referrer, so they can never match. Then redeploy. |
| `PROJECT_BLOCKED` | Project blocked (billing/policy) | Console → Billing — make sure the project has billing enabled and isn't suspended. |
| `USER_PROJECT_DENIED` | The `GOOGLE_PROJECT_ID` you set doesn't accept this key | Fix the project ID or unset `GOOGLE_PROJECT_ID`. |

Setup checklist from scratch:

1. Create/select a project in [Google Cloud Console](https://console.cloud.google.com/) and **enable billing** (required by Vision, even on the free tier).
2. **APIs & Services → Library → Cloud Vision API → Enable.**
3. **APIs & Services → Credentials → Create credentials → API key.**
4. (Recommended) Restrict the key to the Cloud Vision API only — but **never** use HTTP-referrer restrictions, and prefer no IP restrictions for a Render deployment.
5. Set `GOOGLE_VISION_API_KEY` in Render → Environment → **Save & Deploy** (changing env vars requires a redeploy — changes alone don't restart the service until deployed).
6. Optional: set `GOOGLE_PROJECT_ID` (the project ID, not the name) if your key belongs to a different project/organization than the request context — it's sent as the `x-goog-user-project` header.

**Verifying the key works** — run this from any terminal; a `200` with JSON (even with warnings) means the key is fine, and any error shows the same reason code the app logs:

```bash
curl -sS -X POST "https://vision.googleapis.com/v1/images:annotate" \
  -H "content-type: application/json" \
  -H "x-goog-api-key: YOUR_KEY" \
  -d '{"requests":[{"image":{"content":"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKsMIQAAAABJRU5ErkJggg=="},"features":[{"type":"WEB_DETECTION","maxResults":1}]}]}'
```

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
  "ai": {
    "verdict": "safe",            // safe | caution | unsafe
    "adjusted": false,           // true if the code guardrail raised the verdict
    "riskScore": 0.15,            // 0–1
    "confidence": 0.86,           // 0–1
    "factors": [ { "name": "Obfuscated URL structure", "value": 0.02 }, … ]
  }
}
```

The AI verdict runs whenever `TYPESAFE_API_KEY` is set — **even without other keys**, it judges from the trace alone.

### `POST /api/scan/image`
```json
{ "image": "<data URL | base64 | https://…>" }
```
Returns `{ image: { bytes, mime, sourceUrl }, analysis: { description, ocr[], tags[], safety }, web: { bestGuessLabels, webEntities[], pages[], fullMatches[], partialMatches[], visuallySimilar[] } }`.
Either engine failing (e.g. missing key) is reported in its own `error` field — the other still runs.

### Others
- `GET /api/health` — liveness probe
- `GET /api/config` — generic capability flags (never names providers)

---

## Project layout

```
tracelens/
├── server.js          # Express server: tracer, engines, AI verdict, image analysis, guards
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
