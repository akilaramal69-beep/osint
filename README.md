# TraceLens 🔍

**OSINT toolkit for links & images** — check whether a URL is safe with VirusTotal, trace its real redirect path like a browser and replay every hop as an animation, and run image intelligence (OCR, objects, safety, web presence) with PhotoScan + Google Cloud Vision.

![TraceLens](https://img.shields.io/badge/stack-Node.js%20%2B%20Express-339933) ![UI](https://img.shields.io/badge/UI-vanilla%20JS%20%2B%20CSS-22d3ee) ![Deploy](https://img.shields.io/badge/deploy-Render%20free%20tier-8b5cf6)

---

## Features

### 🔗 Link Scanner
- **VirusTotal verdict** — 70+ AV engines, malicious/suspicious/harmless counts, community reputation, per-engine results with an "only flagged" filter, and a direct link to the full VT report.
- **Redirect-path tracing** — the server follows the URL hop-by-hop (DNS → status code → `Location` header → final page), collecting IP, server software, content type, TLS state and page metadata (title, description, favicon).
- **Animated browser replay** — a lightweight built-in browser mockup plays the traced path back to you: typewriter URL bar, loading progress, redirect arrows, and a slide for every hop. Play / pause / step / jump to any hop, adjustable speed (0.5×–4×).
- **Path diagram** — a static vertical map of the whole chain for at-a-glance review.

### 🖼 Image Scanner
- **PhotoScan (VLM)** — scene description, full OCR with per-item locations & notes, object/tag cloud, and a structured safety assessment (violence / adult content / hate symbols / personal data / geolocation risk).
- **Google Cloud Vision WEB_DETECTION** — best-guess labels, web entities with relevance scores, pages containing the image, and tabs for exact / partial / visually-similar matches found on the web.
- Accepts **file upload (drag & drop), data URLs, raw base64, or a remote image URL**.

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

The app runs with **zero API keys** — path tracing and the UI work immediately; VirusTotal and Google Vision show a friendly "key missing" notice until configured.

## API keys

| Env var | Where to get it | Free tier |
|---|---|---|
| `VT_API_KEY` | [virustotal.com](https://www.virustotal.com/gui/my-api) | 4 lookups/min · 500/day |
| `GOOGLE_VISION_API_KEY` | [Google Cloud Console](https://console.cloud.google.com/) → enable **Cloud Vision API** → create an API key | 1,000 units/month |
| `PHOTOSCAN_URL` | *(optional)* PhotoScan endpoint override | defaults to `https://photoscan-2j9p.zai-ai.site` |

Run with keys locally:

```bash
VT_API_KEY=xxx GOOGLE_VISION_API_KEY=yyy npm start
```

### Optional settings

| Env var | Default | Meaning |
|---|---|---|
| `PORT` | `3000` | HTTP port (Render sets this automatically) |
| `MAX_UPLOAD_MB` | `15` | Max image size (PhotoScan's limit is 15 MB) |
| `TRACE_MAX_HOPS` | `10` | Max redirects followed per trace (capped at 20) |
| `RATE_LIMIT_PER_MIN` | `40` | API requests per client IP per minute |
| `PHOTOSCAN_PROMPT` | *(built-in)* | Custom analysis prompt for PhotoScan |

---

## Deploy to Render (free tier)

### Option A — Dashboard (no repo needed)

1. Go to [dashboard.render.com](https://dashboard.render.com) → **New → Web Service**.
2. Connect your Git repo containing this code (or use the Render CLI / blueprint below).
3. Settings:
   - **Runtime:** Node
   - **Build command:** `npm install`
   - **Start command:** `npm start`
   - **Instance type:** Free
4. Add environment variables (**Environment** tab → **Add Environment Variable**):

   | Key | Value |
   |---|---|
   | `VT_API_KEY` | your VirusTotal key |
   | `GOOGLE_VISION_API_KEY` | your Google Vision key |

   (`PHOTOSCAN_URL` is optional — the default works out of the box.)
5. **Create Web Service** → wait for the build → open your `onrender.com` URL. Done.

> Free-tier note: the service sleeps after ~15 min of inactivity; the first request afterwards takes ~30–60 s to wake up. VirusTotal's free quota is 4 lookups/min — the app surfaces a clear message if you hit it.

### Option B — Blueprint (`render.yaml` included)

```bash
pip install render-cli   # or: npm i -g @render/cli
render blueprint launch  # from the repo root — prompts you for the env keys
```

The included `render.yaml` marks the API keys as `sync: false`, so Render asks for them at launch and never commits them to the repo.

### Google Vision key checklist

1. Create/select a project in [Google Cloud Console](https://console.cloud.google.com/).
2. **APIs & Services → Library → Cloud Vision API → Enable.**
3. **APIs & Services → Credentials → Create credentials → API key.**
4. (Recommended) Restrict the key to the Cloud Vision API only.

---

## API reference

### `POST /api/scan/url`
```json
{ "url": "http://example.com" }
```
Returns `{ url, scannedAt, trace: { startUrl, hops[], hopCount, truncated, privateDowngrade }, virustotal: { verdict, stats, reputation, engines[], reportUrl } }`.
Each hop: `{ url, host, ip, status, statusText, redirectTo?, server, contentType, ms, page?: { title, description, favicon } }`.

### `POST /api/scan/image`
```json
{ "image": "<data URL | base64 | https://…>" }
```
Returns `{ image: { bytes, mime, sourceUrl }, photoscan: { description, ocr[], tags[], safety }, vision: { bestGuessLabels, webEntities[], pages[], fullMatches[], partialMatches[], visuallySimilar[] } }`.
Either engine failing (e.g. missing key) is reported in its own `error` field — the other still runs.

### Others
- `GET /api/health` — liveness probe
- `GET /api/config` — which integrations are configured (no secrets)

---

## Project layout

```
tracelens/
├── server.js          # Express server: tracer, VirusTotal, Vision, PhotoScan, guards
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
