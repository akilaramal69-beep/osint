'use strict';

/**
 * TraceLens — OSINT link & image intelligence server
 *
 * Endpoints:
 *   GET  /api/health      — liveness probe
 *   GET  /api/config       — which capabilities are configured (generic flags, never leaks providers)
 *   POST /api/scan/url     — { url } -> engine verdict + traced redirect path + web results + AI safety verdict
 *   POST /api/scan/image   — { image, prompt? } (data URL / base64 / image URL) -> AI analysis + reverse-image search
 *
 * NOTE: messages returned to clients never name third-party providers — the UI stays white-labeled.
 *       Provider details are only written to server logs (deployer-facing) and the README.
 */

const express = require('express');
const path = require('path');
const dns = require('dns').promises;

const app = express();
const PORT = process.env.PORT || 3000;

const MAX_BODY_MB = Math.max(1, parseInt(process.env.MAX_UPLOAD_MB || '15', 10) || 15);
const MAX_HOPS = Math.min(20, Math.max(1, parseInt(process.env.TRACE_MAX_HOPS || '10', 10) || 10));
const HOP_TIMEOUT_MS = 15000;
const ANALYSIS_TIMEOUT_MS = 95000;
const AI_TIMEOUT_MS = 30000;

app.set('trust proxy', true);
app.use(express.json({ limit: `${MAX_BODY_MB + 10}mb` }));

// --- small hardening headers (CSP allows inline style attributes used by the UI) ---
app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': [
      "default-src 'self'",
      "script-src 'self'",
      "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
      "font-src 'self' https://fonts.gstatic.com",
      "img-src * data:",
      "connect-src 'self'",
    ].join('; '),
  });
  next();
});

const UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 TraceLens/1.0 (+osint link tracer)';

const CONFIG = {
  vtKey: process.env.VT_API_KEY || '',
  apifyToken: process.env.APIFY_API_TOKEN || process.env.APIFY_TOKEN || '',
  // actor override (rarely changed)
  apifyRisActor: process.env.APIFY_RIS_ACTOR || 'omkar-cloud~google-reverse-image-search',
  // endpoint base override (testing / self-hosted relay)
  apifyApiBase: (process.env.APIFY_API_BASE || 'https://api.apify.com/v2').replace(/\/+$/, ''),
  // page fetch for the vulnerability scan (provider: Bright Data — never named to clients).
  // Primary path is the zone-less Fetch API (works on the free tier); a Web Unlocker
  // zone is an optional higher-fidelity path (real response headers incl. Set-Cookie).
  bdKey: process.env.BRIGHTDATA_API_KEY || process.env.BRIGHTDATA_API_TOKEN || '',
  bdZone: process.env.BRIGHTDATA_UNLOCKER_ZONE || '', // only set if you actually have an unlocker zone
  bdUrl: process.env.BRIGHTDATA_URL || 'https://ub.api.brightdata.com/request',
  bdFetchUrl: process.env.BRIGHTDATA_FETCH_URL || 'https://api.brightdata.com/datasets/v3/scrape',
  aiKey: process.env.TYPESAFE_API_KEY || process.env.JEVAI_API_KEY || '',
  aiModel: process.env.JEVAI_MODEL || 'jev-latest',
  aiUrl: (process.env.JEVAI_URL || 'https://api.typesafe.ai/v1/systemone').replace(/\/+$/, ''),
  photoscanUrl: (process.env.PHOTOSCAN_URL || 'https://photoscan-2j9p.zai-ai.site').replace(/\/+$/, ''),
  photoscanPrompt:
    process.env.PHOTOSCAN_PROMPT ||
    'You are an OSINT image analyst. Analyze the attached image and return ONLY a JSON object with these keys: scene_description (string), extracted_text (array of {content, location, notes} for every visible text element), objects_tags (array of short tags), safety_assessment (object with rating: safe|suspicious|unsafe, categories: {violence, adult_content, hate_or_symbols, personal_data, geolocation_risk}, notes). Be factual and specific.',
  // second analysis model (provider: Cloudflare Workers AI — never named to clients).
  // Strong multilingual OCR (incl. Sinhala) — runs in parallel with the primary model.
  cfAccountId: process.env.CLOUDFLARE_ACCOUNT_ID || '',
  cfApiToken: process.env.CLOUDFLARE_API_TOKEN || process.env.CLOUDFLARE_AI_TOKEN || '',
  cfModel: process.env.CLOUDFLARE_MODEL || '@cf/google/gemma-4-26b-a4b-it',
  cfApiBase: (process.env.CLOUDFLARE_AI_URL || 'https://api.cloudflare.com/client/v4/accounts').replace(/\/+$/, ''),
  gemmaPrompt:
    process.env.GEMMA_PROMPT ||
    'You are an OSINT image analyst with expert multilingual OCR skills. Analyze the attached image and return ONLY a JSON object (no markdown fences, no commentary) with these keys: scene_description (string, factual), extracted_text (array of {content, location, notes} for EVERY visible text element — transcribe each text element exactly as written, in its native script; this includes Sinhala (සිංහල), Tamil, Arabic, Chinese, and any other script; do NOT translate, transliterate, or skip any script), objects_tags (array of short tags), safety_assessment (object with rating: safe|suspicious|unsafe, categories: {violence, adult_content, hate_or_symbols, personal_data, geolocation_risk}, notes).',
};

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

function httpError(code, message) {
  const e = new Error(message);
  e.status = code;
  return e;
}

const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function fetchTimeout(url, opts = {}, ms = HOP_TIMEOUT_MS) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(new Error('timeout')), ms);
  return fetch(url, { ...opts, signal: ctl.signal }).finally(() => clearTimeout(timer));
}

function normalizeInputUrl(raw) {
  if (typeof raw !== 'string' || !raw.trim()) throw httpError(400, 'Missing "url" field');
  let s = raw.trim();
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = 'https://' + s;
  let u;
  try {
    u = new URL(s);
  } catch {
    throw httpError(400, 'Invalid URL');
  }
  if (!/^https?:$/.test(u.protocol)) throw httpError(400, 'Only http:// and https:// URLs are supported');
  return u;
}

function isPrivateIp(ip) {
  const addr = String(ip).toLowerCase();
  if (addr.includes('.') && !addr.includes(':')) {
    const parts = addr.split('.').map(Number);
    if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // multicast / reserved
    return false;
  }
  const v6 = addr.replace(/^\[|\]$/g, '');
  if (v6 === '::1' || v6 === '::') return true;
  if (/^::ffff:\d+\.\d+\.\d+\.\d+$/.test(v6)) return isPrivateIp(v6.slice(7)); // mapped v4
  if (/^f[cd][0-9a-f]{2}:/.test(v6)) return true; // unique local fc00::/7
  if (/^fe[89ab][0-9a-f]:/.test(v6)) return true; // link-local fe80::/10
  return false;
}

const dnsCache = new Map();
async function resolvePublicHost(hostname) {
  if (dnsCache.has(hostname)) {
    const cached = dnsCache.get(hostname);
    if (Date.now() - cached.at < 60000) {
      if (cached.blocked) throw httpError(403, `Blocked non-public host (${hostname} → ${cached.addr})`);
      return cached.addrs;
    }
  }
  let addrs;
  try {
    addrs = await dns.lookup(hostname, { all: true });
  } catch {
    throw httpError(400, `Cannot resolve host "${hostname}"`);
  }
  if (!addrs || !addrs.length) throw httpError(400, `Cannot resolve host "${hostname}"`);
  const bad = addrs.find((a) => isPrivateIp(a.address));
  if (bad) {
    dnsCache.set(hostname, { at: Date.now(), blocked: true, addr: bad.address });
    throw httpError(403, `Blocked non-public host (${hostname} → ${bad.address})`);
  }
  if (dnsCache.size > 2000) dnsCache.clear();
  dnsCache.set(hostname, { at: Date.now(), addrs: addrs.map((a) => a.address) });
  return addrs.map((a) => a.address);
}

function decodeEntities(s) {
  return String(s)
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&nbsp;/g, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => {
      try {
        return String.fromCodePoint(parseInt(h, 16));
      } catch {
        return '';
      }
    })
    .replace(/&#(\d+);/g, (_, d) => {
      try {
        return String.fromCodePoint(parseInt(d, 10));
      } catch {
        return '';
      }
    });
}

function attrFromHtml(html, re) {
  const m = html.match(re);
  if (!m) return '';
  return decodeEntities(m[1]).replace(/\s+/g, ' ').trim();
}

function extractPageMeta(html, baseUrl) {
  const u = new URL(baseUrl);
  const meta = {
    title: attrFromHtml(html, /<title[^>]*>([\s\S]*?)<\/title>/i),
    description:
      attrFromHtml(html, /<meta[^>]+(?:name|property)=["'](?:description|og:description|twitter:description)["'][^>]*content=["']([^"']*)["']/i) ||
      attrFromHtml(html, /<meta[^>]+content=["']([^"']*)["'][^>]*(?:name|property)=["'](?:description|og:description|twitter:description)["']/i),
  };
  const faviconRel =
    attrFromHtml(html, /<link[^>]+rel=["'][^"']*icon[^"']*["'][^>]*href=["']([^"']*)["']/i) ||
    attrFromHtml(html, /<link[^>]+href=["']([^"']*)["'][^>]+rel=["'][^"']*icon[^"']*["']/i);
  try {
    meta.favicon = new URL(faviconRel || '/favicon.ico', u.origin).href;
  } catch {
    meta.favicon = '';
  }
  const ogImage = attrFromHtml(html, /<meta[^>]+property=["']og:image["'][^>]*content=["']([^"']*)["']/i);
  if (ogImage) {
    try {
      meta.ogImage = new URL(ogImage, baseUrl).href;
    } catch {
      /* ignore */
    }
  }
  // credential-harvesting signal: password form on the page
  meta.hasPasswordInput = /<input[^>]+type\s*=\s*["']?password/i.test(html);
  // client-side redirect signal: <meta http-equiv="refresh" content="…;url=…">
  const mr = html.match(/<meta[^>]+http-equiv=["']?refresh["']?[^>]*content=["']?([^"'>]+)/i);
  if (mr) {
    const content = mr[1].trim();
    const urlMatch = content.match(/url\s*=\s*(.+)$/i);
    if (urlMatch) {
      try {
        meta.metaRefreshTarget = new URL(decodeEntities(urlMatch[1].replace(/['"]/g, '').trim()), baseUrl).href;
      } catch {
        meta.metaRefreshTarget = 'invalid target';
      }
    } else {
      meta.metaRefreshTarget = '(self reload)';
    }
  }
  return meta;
}

// ---------------------------------------------------------------------------
// redirect-path tracer (the "automated browser path" — real traced hops)
// ---------------------------------------------------------------------------

const IP_HOST_RE = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;

async function traceUrl(startUrl) {
  const hops = [];
  let current = startUrl.href;
  let truncated = false;
  const hostsSeen = new Set();

  for (let i = 0; i <= MAX_HOPS; i++) {
    let u;
    try {
      u = new URL(current);
    } catch {
      break;
    }

    const hop = {
      url: u.href,
      host: u.hostname,
      secure: u.protocol === 'https:',
      isIpHost: IP_HOST_RE.test(u.hostname),
      ip: '',
      status: 0,
      statusText: '',
      location: '',
      server: '',
      contentType: '',
      ms: 0,
      error: '',
    };
    hops.push(hop);
    hostsSeen.add(u.hostname);

    // DNS + SSRF guard (loopback / RFC1918 / link-local / metadata endpoints)
    try {
      const ips = await resolvePublicHost(u.hostname);
      hop.ip = ips[0];
    } catch (e) {
      hop.error = e.message || 'DNS lookup failed';
      break;
    }

    const t0 = Date.now();
    let res;
    try {
      res = await fetchTimeout(u.href, {
        redirect: 'manual',
        headers: {
          'user-agent': UA,
          accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        },
      });
    } catch (e) {
      hop.error = /timeout/i.test(String(e && e.message)) ? 'Connection timed out' : `Connection failed (${(e && e.message) || 'network error'})`;
      break;
    }
    hop.ms = Date.now() - t0;
    hop.status = res.status;
    hop.statusText = res.statusText;
    hop.server = res.headers.get('server') || '';
    hop.contentType = (res.headers.get('content-type') || '').split(';')[0];
    hop.location = res.headers.get('location') || '';

    if ([301, 302, 303, 307, 308].includes(res.status) && hop.location) {
      hop.redirectTo = new URL(hop.location, u.href).href;
      current = hop.redirectTo;
      if (i === MAX_HOPS) truncated = true;
      continue;
    }

    // final hop — pull a bounded slice of HTML for page metadata + security analysis
    if (res.status >= 200 && res.status < 300) {
      try {
        const html = (await res.text()).slice(0, 400000);
        if (/\bhtml\b|\bxml\b/i.test(hop.contentType) || html.trimStart().startsWith('<')) {
          hop.page = extractPageMeta(html, u.href);
        }
        // internal (underscore) fields — analyzed server-side, stripped before the
        // response is sent to the client
        hop._html = html;
        hop._headers = {};
        for (const [hk, hv] of res.headers) hop._headers[hk.toLowerCase()] = hv;
      } catch {
        /* ignore body read errors */
      }
    }
    break;
  }

  let crossDomainHops = 0;
  for (const h of hops) {
    if (h.redirectTo) {
      try {
        if (new URL(h.redirectTo).hostname !== h.host) crossDomainHops++;
      } catch {
        /* ignore */
      }
    }
  }

  return {
    startUrl: startUrl.href,
    hops,
    hopCount: hops.length,
    truncated,
    totalMs: hops.reduce((a, h) => a + (h.ms || 0), 0),
    distinctHosts: hostsSeen.size,
    crossDomainHops,
    usesIpHost: hops.some((h) => h.isIpHost),
    idnHomograph: hops.some((h) => /^xn--/i.test(h.host) || h.host.includes('.xn--')),
    privateDowngrade: hops.some((h, idx) => idx > 0 && !h.secure && hops[idx - 1].secure),
    credentialsInUrl: Boolean(startUrl.username || startUrl.password),
  };
}

// return a client-safe copy of a trace without internal (underscore) analysis fields.
// The original object is left untouched — the page-security scan still needs them.
function stripTraceInternal(trace) {
  if (!trace || !Array.isArray(trace.hops)) return trace;
  const out = { ...trace };
  out.hops = trace.hops.map((h) => {
    const { _html, _headers, ...rest } = h;
    return rest;
  });
  return out;
}

// ---------------------------------------------------------------------------
// multi-engine URL reputation (provider: VirusTotal v3 — never named to clients)
// ---------------------------------------------------------------------------

function vtUrlId(url) {
  return Buffer.from(url, 'utf8').toString('base64url');
}

async function vtScanUrl(url) {
  if (!CONFIG.vtKey) throw httpError(503, 'Security engines are not configured on this deployment');
  const id = vtUrlId(url.href);
  const api = 'https://www.virustotal.com/api/v3';
  const headers = { 'x-apikey': CONFIG.vtKey };

  let res = await fetch(`${api}/urls/${id}`, { headers }).catch(() => null);
  if (res && res.status === 429) throw httpError(429, 'Security engine rate limit reached — wait a minute and try again');
  if (!res) throw httpError(502, 'Security engine check failed (service unreachable)');

  let submitted = false;
  if (res.status === 404) {
    // Unknown URL — submit for scanning, then poll for the report
    submitted = true;
    const sub = await fetch(`${api}/urls`, {
      method: 'POST',
      headers: { ...headers, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ url: url.href }).toString(),
    }).catch(() => null);
    if (sub && sub.status === 429) throw httpError(429, 'Security engine rate limit reached — wait a minute and try again');
    if (!sub || (sub.status >= 400 && sub.status !== 409)) {
      console.error('VT submit failed:', sub ? sub.status : 'network error');
      throw httpError(502, 'Security engine submission failed');
    }

    for (let attempt = 0; attempt < 5; attempt++) {
      await sleep(3000);
      res = await fetch(`${api}/urls/${id}`, { headers }).catch(() => null);
      if (res && res.ok) break;
    }
  }

  if (!res || !res.ok) {
    if (res && res.status === 404) throw httpError(504, 'URL submitted for analysis — results still pending, retry in ~30 seconds');
    console.error('VT lookup failed:', res ? res.status : 'network error');
    throw httpError(502, 'Security engine check failed');
  }

  const json = await res.json().catch(() => null);
  const attrs = (json && json.data && json.data.attributes) || {};
  const stats = attrs.last_analysis_stats || {};
  const results = attrs.last_analysis_results || {};
  const engines = Object.values(results)
    .map((r) => ({ engine: r.engine_name, category: r.category, result: r.result, method: r.method }))
    .filter((e) => e.engine);

  const verdict =
    (stats.malicious || 0) >= 2
      ? 'malicious'
      : (stats.malicious || 0) === 1 || (stats.suspicious || 0) >= 1
        ? 'suspicious'
        : (stats.harmless || 0) >= 1
          ? 'clean'
          : 'unknown';

  return {
    verdict,
    submitted,
    stats: {
      harmless: stats.harmless || 0,
      malicious: stats.malicious || 0,
      suspicious: stats.suspicious || 0,
      undetected: stats.undetected || 0,
      timeout: stats.timeout || 0,
    },
    reputation: typeof attrs.reputation === 'number' ? attrs.reputation : null,
    categories: attrs.categories || {},
    engines,
    lastAnalysisDate: attrs.last_analysis_date || null,
  };
}

// ---------------------------------------------------------------------------
// web search & reverse-image search (provider: Apify actors — never named to clients)
//   - Reverse image search actor → every page using a given image URL
//   - Google Search scraper      → what the web says about a scanned domain
// Platform free tier: $5 of usage credit monthly (≈ 2,000 reverse-image searches).
// Actors are run synchronously: POST /v2/acts/{actorId}/run-sync-get-dataset-items
// ---------------------------------------------------------------------------

const APIFY_RIS_TIMEOUT_MS = 290000; // live scraping can take a few minutes

async function apifyRunActor(actorId, input, ms) {
  if (!CONFIG.apifyToken) throw httpError(503, 'Web search is not configured on this deployment');
  // Apify's sync endpoint waits up to 300s server-side; keep our client budget just under it
  const url = `${CONFIG.apifyApiBase}/acts/${actorId}/run-sync-get-dataset-items?token=${encodeURIComponent(
    CONFIG.apifyToken
  )}&timeout=${Math.floor(ms / 1000) - 5}`;
  const res = await fetchTimeout(
    url,
    { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(input) },
    ms
  ).catch(() => null);

  if (!res) throw httpError(504, 'Web search timed out — the search backend is busy, try again shortly');
  const text = await res.text().catch(() => '');

  if (!res.ok) {
    // deployer-facing log with the raw provider message; client gets white-labeled guidance
    console.error(`[web-search] actor ${actorId} failed: HTTP ${res.status} ${text.slice(0, 500)}`);
    if (res.status === 401 || res.status === 403)
      throw httpError(503, 'Web search credentials were rejected — re-copy the platform API token from your account settings into the environment variable and redeploy. See the README web-search checklist.');
    if (res.status === 402)
      throw httpError(429, 'Web search is out of usage credit — the free monthly credit is exhausted. Top up your account or wait for the monthly reset. See the README web-search checklist.');
    if (res.status === 404)
      throw httpError(503, 'Web search is misconfigured — the configured search backend wasn’t found. Check the actor ID override and redeploy. See the README web-search checklist.');
    if (res.status === 429)
      throw httpError(429, 'Web search is rate limited — wait a moment and try again');
    if (res.status === 400 || res.status === 408 || res.status >= 500)
      throw httpError(502, 'Web search could not complete — the search backend rejected or failed the run. The exact cause is in your deployment logs ([web-search] lines); if it persists, please report it so the request can be adjusted.');
    throw httpError(502, 'Web search failed');
  }

  let items;
  try {
    items = JSON.parse(text);
  } catch {
    console.error('[web-search] non-JSON actor response:', text.slice(0, 200));
    throw httpError(502, 'Web search returned an unexpected format');
  }
  if (!Array.isArray(items)) {
    console.error('[web-search] unexpected actor output type:', typeof items);
    throw httpError(502, 'Web search returned an unexpected format');
  }
  return items;
}

// Reverse-image search: every page that uses the given image URL.
// (Only image URLs are supported — uploaded files have no public URL to search.)
async function reverseImageSearch(imageUrl) {
  const items = await apifyRunActor(CONFIG.apifyRisActor, { images: [imageUrl], maxResults: 1 }, APIFY_RIS_TIMEOUT_MS);
  const row = items.find((it) => it && typeof it === 'object' && (it.input_image || it.exact_matches)) || items[0] || {};
  const matches = (Array.isArray(row.exact_matches) ? row.exact_matches : [])
    .map((m) => ({
      title: typeof m.title === 'string' ? m.title : '',
      link: typeof m.link === 'string' ? m.link : '',
      source: typeof m.source === 'string' ? m.source : typeof m.domain === 'string' ? m.domain : '',
      domain: typeof m.domain === 'string' ? m.domain : '',
      date: typeof m.date === 'string' ? m.date : '',
      imageSize:
        m.image && typeof m.image.width === 'number' && typeof m.image.height === 'number' ? `${m.image.width}×${m.image.height}` : '',
      rank: typeof m.position === 'number' ? m.position : null,
    }))
    .filter((m) => m.title || m.link);
  return {
    available: true,
    matchCount: typeof row.exact_match_count === 'number' ? row.exact_match_count : matches.length,
    exactMatches: matches.slice(0, 40),
  };
}

// ---------------------------------------------------------------------------
// page fetch & passive vulnerability assessment
// (page fetch provider: Bright Data Web Unlocker — never named to clients)
//
// Detection ruleset (passive — no exploitation, only response inspection):
//   1. OWASP secure headers  — HSTS, CSP, X-Frame-Options/frame-ancestors,
//      X-Content-Type-Options, Referrer-Policy, Permissions-Policy
//   2. Cookie security       — Secure / HttpOnly / SameSite flags
//   3. Mixed content        — http:// subresources on https pages (script/iframe = high)
//   4. Outdated libraries   — jQuery < 3.5 (CVE-2020-11022/23), < 1.12/2.2
//      (CVE-2019-11358), Bootstrap < 3.4 (CVE-2019-8331)
//   5. Forms & TLS          — password forms over http, external form actions
//   6. Info disclosure      — Server/X-Powered-By version banners
//   7. Inline-JS risk surface — event handler attributes, eval/document.write
// ---------------------------------------------------------------------------

const BD_FETCH_TIMEOUT_MS = 60000;
const BD_FETCH_DATASET = 'gd_m6gjtfmeh43we6cqc'; // zone-less "any URL as HTML" fetch dataset

// build the fallback result from the tracer's own final-hop capture
function tracerFallback(trace, error) {
  const fallbackHop = (trace && trace.hops && trace.hops.length && trace.hops[trace.hops.length - 1]) || {};
  return {
    ok: false,
    source: 'tracer',
    statusCode: fallbackHop.status,
    headers: fallbackHop._headers || {},
    body: fallbackHop._html || '',
    error,
  };
}

// map a provider HTTP failure to a white-labeled client message
function bdPageError(status, text) {
  if (status === 401 || status === 403)
    return 'Page security scan credentials were rejected — re-copy the API key from your account settings into the environment variable and redeploy. See the README page-scan checklist.';
  if (status === 402 || status === 429)
    return 'Page security scan is out of usage credit or rate limited — try again later. See the README page-scan checklist.';
  if (status === 404)
    return 'Page security scan is misconfigured — the fetch dataset/zone override is wrong. Restore the defaults and redeploy. See the README page-scan checklist.';
  return `Page security scan failed (HTTP ${status}). Details are in your deployment logs ([page-scan] lines).`;
}

// fetch the final page for analysis. Strategy chain:
//   1. Fetch API (zone-less, free-tier)  → page_html; response headers merged from the tracer's capture
//   2. Web Unlocker zone (optional, higher fidelity — only when BRIGHTDATA_UNLOCKER_ZONE is explicitly set)
//   3. Tracer's own capture (always available; weaker anti-bot bypass)
async function fetchPageForAnalysis(url, trace) {
  const tracer = tracerFallback(trace, null);

  if (!CONFIG.bdKey) return { ...tracer, error: 'Page security scan is not configured on this deployment' };

  // --- strategy 2 (optional): Web Unlocker zone — full fidelity (real headers incl. Set-Cookie) ---
  if (CONFIG.bdZone) {
    const res = await fetchTimeout(
      CONFIG.bdUrl,
      {
        method: 'POST',
        headers: { authorization: `Bearer ${CONFIG.bdKey}`, 'content-type': 'application/json' },
        body: JSON.stringify({ zone: CONFIG.bdZone, url, format: 'json' }),
      },
      BD_FETCH_TIMEOUT_MS
    ).catch(() => null);
    if (res && res.ok) {
      const json = await res.json().catch(() => null);
      if (json && typeof json === 'object' && typeof json.body === 'string') {
        const headers = {};
        for (const [hk, hv] of Object.entries(json.headers || {})) headers[String(hk).toLowerCase()] = hv;
        return { ok: true, source: 'unlocker', statusCode: json.status_code || 200, headers, body: json.body.slice(0, 400000) };
      }
    } else if (res) {
      const text = await res.text().catch(() => '');
      console.error(`[page-scan] unlocker failed: HTTP ${res.status} ${text.slice(0, 300)}`);
    }
    // fall through to the Fetch API
  }

  // --- strategy 1: Fetch API — no zone required, returns the full page HTML ---
  const fetchUrl = `${CONFIG.bdFetchUrl}${CONFIG.bdFetchUrl.includes('?') ? '&' : '?'}dataset_id=${BD_FETCH_DATASET}&include_errors=true`;
  const res = await fetchTimeout(
    fetchUrl,
    {
      method: 'POST',
      headers: { authorization: `Bearer ${CONFIG.bdKey}`, 'content-type': 'application/json' },
      body: JSON.stringify({ input: [{ url }] }),
    },
    BD_FETCH_TIMEOUT_MS
  ).catch(() => null);

  if (!res) return tracerFallback(trace, 'Page fetch failed (service unreachable or timed out)');
  const text = await res.text().catch(() => '');

  if (!res.ok) {
    console.error(`[page-scan] fetch failed: HTTP ${res.status} ${text.slice(0, 300)}`);
    return tracerFallback(trace, bdPageError(res.status, text));
  }

  let items;
  try {
    items = JSON.parse(text);
  } catch {
    console.error('[page-scan] non-JSON fetch response:', text.slice(0, 200));
    return tracerFallback(trace, 'Page security scan failed (unexpected response format)');
  }
  const row = Array.isArray(items) ? items.find((it) => it && typeof it === 'object') : null;
  const html = row && typeof row.page_html === 'string' ? row.page_html : '';
  if (!html) {
    // the page returned no content (error record?) — fall back to the tracer's capture
    const errMsg = row && row.error && typeof row.error === 'string' ? `Page fetch failed: ${row.error}` : null;
    return tracerFallback(trace, errMsg || 'Page security scan returned no page content');
  }
  // the Fetch API returns no response headers — merge the tracer's own capture
  // (real response headers from the final hop) for the header-based checks
  return {
    ok: true,
    source: 'fetch-api',
    statusCode: tracer.statusCode || (row.final_url ? 200 : null),
    headers: tracer.headers,
    body: html.slice(0, 400000),
  };
}

// --- analysis helpers ---

function compareVersions(a, b) {
  const pa = String(a).split('.').map((x) => parseInt(x, 10) || 0);
  const pb = String(b).split('.').map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] || 0) - (pb[i] || 0);
    if (d !== 0) return d > 0 ? 1 : -1;
  }
  return 0;
}

const SEC_HEADER_CHECKS = [
  {
    header: 'strict-transport-security',
    title: 'Missing Strict-Transport-Security (HSTS)',
    severity: 'medium',
    detail: 'The site never tells browsers to use HTTPS only. Visitors can be downgraded to HTTP first, enabling SSL-strip man-in-the-middle attacks.',
  },
  {
    header: 'content-security-policy',
    title: 'Missing Content-Security-Policy (CSP)',
    severity: 'medium',
    detail: 'No CSP is defined, so the page has no defense-in-depth against cross-site scripting (XSS) and content injection.',
  },
  {
    header: 'x-frame-options',
    title: 'Missing clickjacking protection',
    severity: 'medium',
    detail: 'Neither X-Frame-Options nor a CSP frame-ancestors directive is set, so the page can be embedded in an iframe and overlaid to trick users into clicking (clickjacking).',
    passesWith: (h) => /frame-ancestors/i.test(h['content-security-policy'] || ''),
  },
  {
    header: 'x-content-type-options',
    title: 'Missing X-Content-Type-Options: nosniff',
    severity: 'low',
    detail: 'Browsers may MIME-sniff responses and execute content as a different type — a classic vector turning benign uploads into scripts.',
  },
  {
    header: 'referrer-policy',
    title: 'Missing Referrer-Policy',
    severity: 'low',
    detail: 'Full URLs (including query strings with tokens/IDs) can leak to any third-party resource the page links to.',
  },
  {
    header: 'permissions-policy',
    title: 'Missing Permissions-Policy',
    severity: 'low',
    detail: 'Powerful browser features (camera, microphone, geolocation) are not restricted, so any embedded content could request them.',
  },
];

function analyzeCookies(headers, pageIsHttps, findings) {
  const raw = headers['set-cookie'];
  if (!raw) return { analyzed: 0, insecure: 0 };
  // header may arrive as an array (multiple Set-Cookie) or a single string
  const cookies = Array.isArray(raw) ? raw : [raw];
  let analyzed = 0;
  let insecure = 0;
  for (const c of cookies) {
    if (typeof c !== 'string' || !c.trim()) continue;
    analyzed++;
    const lower = c.toLowerCase();
    const missing = [];
    if (!/\bsecure\b/.test(lower) && pageIsHttps) missing.push('Secure');
    if (!/\bhttponly\b/.test(lower)) missing.push('HttpOnly');
    if (!/\bsamesite\s*=/i.test(c)) missing.push('SameSite');
    if (missing.length >= 2 || (missing.length === 1 && missing[0] !== 'SameSite')) {
      insecure++;
      const name = c.split('=')[0].trim() || 'cookie';
      findings.push({
        id: `cookie-${name}`,
        category: 'cookies',
        severity: missing.includes('Secure') && missing.includes('HttpOnly') ? 'high' : 'medium',
        title: `Insecure cookie: ${name.slice(0, 40)}`,
        detail: `Cookie is set without ${missing.join(', ')} — it can be read by JavaScript (session theft via XSS) or sent over plain HTTP (theft on the wire).`,
      });
    }
  }
  return { analyzed, insecure };
}

function analyzeMixedContent(html, pageIsHttps, findings) {
  if (!pageIsHttps || !html) return { scriptLike: 0, passive: 0 };
  let scriptLike = 0;
  let passive = 0;
  const re = /(?:src|href|data-src)\s*=\s*["']http:\/\//gi;
  let m;
  while ((m = re.exec(html)) !== null) {
    // classify by the element around the match (script/iframe/object = dangerous)
    const before = html.slice(Math.max(0, m.index - 150), m.index).toLowerCase();
    if (/<(script|iframe|object|embed)[^>]*\s/.test(before)) scriptLike++;
    else passive++;
  }
  if (scriptLike > 0)
    findings.push({
      id: 'mixed-content-active',
      category: 'transport',
      severity: 'high',
      title: `Mixed content: ${scriptLike} script/iframe resource${scriptLike === 1 ? '' : 's'} loaded over plain HTTP`,
      detail: 'Active mixed content on an HTTPS page — an on-path attacker can hijack the page by modifying those scripts/iframes.',
    });
  if (passive > 0)
    findings.push({
      id: 'mixed-content-passive',
      category: 'transport',
      severity: 'low',
      title: `Mixed content: ${passive} passive resource${passive === 1 ? '' : 's'} over plain HTTP`,
      detail: 'Images/media loaded over HTTP on an HTTPS page — leaks referrers and lets an attacker swap displayed content.',
    });
  return { scriptLike, passive };
}

function analyzeLibraries(html, findings) {
  const out = [];
  if (!html) return out;
  const jq = html.match(/jquery(?:[.\-/]|\/)?(\d+)\.(\d+)\.(\d+)/i) || html.match(/jquery[-.]?(\d+)\.(\d+)\.(\d+)/i);
  if (jq) {
    const ver = `${jq[1]}.${jq[2]}.${jq[3]}`;
    if (compareVersions(ver, '3.5.0') < 0) {
      const cves = compareVersions(ver, '1.12.0') < 0 || (ver.startsWith('2.') && compareVersions(ver, '2.2.0') < 0)
        ? 'CVE-2019-11358 (prototype pollution) and CVE-2020-11022/11023 (XSS)'
        : 'CVE-2020-11022 / CVE-2020-11023 (XSS)';
      out.push(`jQuery ${ver}`);
      findings.push({
        id: 'lib-jquery',
        category: 'software',
        severity: 'high',
        title: `Outdated jQuery ${ver} with known vulnerabilities`,
        detail: `This jQuery version predates 3.5.0 and is affected by ${cves}. Attackers can abuse these flaws to run JavaScript in visitors' browsers.`,
      });
    } else {
      out.push(`jQuery ${ver}`);
    }
  }
  const bs = html.match(/bootstrap[.-]?v?(\d+)\.(\d+)\.(\d+)/i) || html.match(/\/(\d+)\.(\d+)\.(\d+)\/bootstrap/i);
  if (bs) {
    const ver = `${bs[1]}.${bs[2]}.${bs[3]}`;
    if (compareVersions(ver, '3.4.0') < 0) {
      out.push(`Bootstrap ${ver}`);
      findings.push({
        id: 'lib-bootstrap',
        category: 'software',
        severity: 'medium',
        title: `Outdated Bootstrap ${ver} with known vulnerabilities`,
        detail: 'Bootstrap below 3.4.0 is affected by CVE-2019-8331 — XSS via the Tooltip/Popover data-template attribute.',
      });
    } else {
      out.push(`Bootstrap ${ver}`);
    }
  }
  return out;
}

function analyzeForms(html, pageIsHttps, pageUrl, findings) {
  if (!html) return { passwordOverHttp: false, externalAction: false };
  let passwordOverHttp = false;
  let externalAction = false;
  const forms = html.match(/<form\b[^>]*>/gi) || [];
  for (const f of forms) {
    const actionMatch = f.match(/action\s*=\s*["']([^"']*)["']/i);
    if (actionMatch && actionMatch[1] && /^https?:\/\//i.test(actionMatch[1])) {
      try {
        if (new URL(actionMatch[1]).hostname !== new URL(pageUrl).hostname) externalAction = true;
      } catch {
        /* ignore */
      }
    }
  }
  const hasPassword = /<input[^>]+type\s*=\s*["']?password/i.test(html);
  if (hasPassword && !pageIsHttps) passwordOverHttp = true;
  if (passwordOverHttp)
    findings.push({
      id: 'form-password-http',
      category: 'forms',
      severity: 'high',
      title: 'Password form served over plain HTTP',
      detail: 'The page contains a password field but is not encrypted — submitted credentials travel in clear text and can be intercepted.',
    });
  if (externalAction)
    findings.push({
      id: 'form-external-action',
      category: 'forms',
      severity: 'medium',
      title: 'Form posts to an external domain',
      detail: 'At least one form submits its data to a different domain than the page — common in phishing kits that relay harvested credentials.',
    });
  return { passwordOverHttp, externalAction };
}

function analyzeDisclosure(headers, findings) {
  const out = [];
  const server = headers['server'] || '';
  if (/\d+\.\d+/.test(server)) {
    out.push(`Server: ${server}`);
    findings.push({
      id: 'server-banner',
      category: 'disclosure',
      severity: 'low',
      title: `Server software version disclosed (${server.slice(0, 40)})`,
      detail: 'The Server header reveals exact software versions — letting attackers match known exploits to this site.',
    });
  }
  const powered = headers['x-powered-by'] || '';
  if (powered) {
    out.push(`X-Powered-By: ${powered.slice(0, 40)}`);
    findings.push({
      id: 'powered-by',
      category: 'disclosure',
      severity: 'low',
      title: `Technology stack disclosed (${powered.slice(0, 40)})`,
      detail: 'X-Powered-By reveals the backend framework — free reconnaissance for targeted attacks.',
    });
  }
  return out;
}

function analyzeInlineJs(html, findings) {
  if (!html) return 0;
  const handlerMatches = html.match(/\son[a-z]+\s*=\s*["']/gi) || [];
  const count = handlerMatches.length;
  const risky = /\b(?:eval\s*\(|document\.write\s*\()/.test(html);
  if (risky)
    findings.push({
      id: 'inline-risky-js',
      category: 'javascript',
      severity: 'low',
      title: 'Risky inline JavaScript (eval / document.write)',
      detail: 'The page uses eval() or document.write() — both are dangerous with untrusted input and undermine CSP protections.',
    });
  return count;
}

// run the full passive assessment over a fetched page
function analyzePageSecurity(pageUrl, fetched) {
  const headers = fetched.headers || {};
  const html = fetched.body || '';
  const pageIsHttps = /^https:\/\//i.test(pageUrl);
  const findings = [];

  // 1. secure headers
  let checksPassed = 0;
  const missingHeaders = [];
  for (const check of SEC_HEADER_CHECKS) {
    const present = headers[check.header] !== undefined && String(headers[check.header]).trim() !== '';
    if (present || (check.passesWith && check.passesWith(headers))) checksPassed++;
    else {
      missingHeaders.push(check.header);
      findings.push({ id: `hdr-${check.header}`, category: 'headers', severity: check.severity, title: check.title, detail: check.detail });
    }
  }

  // 2. cookies
  const cookies = analyzeCookies(headers, pageIsHttps, findings);
  // 3. mixed content
  const mixed = analyzeMixedContent(html, pageIsHttps, findings);
  // 4. outdated libraries
  const libs = analyzeLibraries(html, findings);
  // 5. forms
  const forms = analyzeForms(html, pageIsHttps, pageUrl, findings);
  // 6. info disclosure
  const disclosed = analyzeDisclosure(headers, findings);
  // 7. inline JS surface
  const inlineHandlers = analyzeInlineJs(html, findings);

  // score: severity-weighted deductions from a perfect 100
  const WEIGHT = { high: 18, medium: 10, low: 4, info: 0 };
  const deduction = findings.reduce((a, f) => a + (WEIGHT[f.severity] || 0), 0);
  const score = Math.max(0, 100 - deduction);
  const grade = score >= 95 ? 'A+' : score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 55 ? 'C' : score >= 40 ? 'D' : 'F';
  const counts = { high: 0, medium: 0, low: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;

  return {
    available: true,
    source: fetched.source,
    statusCode: fetched.statusCode || null,
    https: pageIsHttps,
    score,
    grade,
    counts,
    stats: {
      headerChecksPassed: checksPassed,
      headerChecksTotal: SEC_HEADER_CHECKS.length,
      missingHeaders,
      cookiesAnalyzed: cookies.analyzed,
      cookiesInsecure: cookies.insecure,
      mixedContentActive: mixed.scriptLike,
      mixedContentPassive: mixed.passive,
      libraries: libs,
      disclosed,
      inlineEventHandlers: inlineHandlers,
      passwordFormOverHttp: forms.passwordOverHttp,
      externalFormAction: forms.externalAction,
    },
    findings: findings.sort((a, b) => {
      const order = { high: 0, medium: 1, low: 2, info: 3 };
      return (order[a.severity] ?? 9) - (order[b.severity] ?? 9);
    }),
  };
}

// ---------------------------------------------------------------------------
// image content analysis (provider: hosted VLM — never named to clients)
// ---------------------------------------------------------------------------

function stripCodeFence(s) {
  const m = String(s).match(/```(?:json)?\s*([\s\S]*?)```/i);
  return (m ? m[1] : String(s)).trim();
}

function normalizePhotoscan(json) {
  let inner = null;
  for (const k of ['analysis', 'scan', 'result', 'answer', 'response', 'data']) {
    const v = json && json[k];
    if (typeof v === 'string') {
      const parsed = stripCodeFence(v);
      try {
        inner = JSON.parse(parsed);
        break;
      } catch {
        /* keep looking */
      }
    } else if (v && typeof v === 'object') {
      inner = v;
      break;
    }
  }
  const src = inner && typeof inner === 'object' ? inner : {};
  const rawText = typeof json.analysis === 'string' ? stripCodeFence(json.analysis) : '';
  return normalizeAnalysisFields(src, rawText && !inner ? rawText : '', typeof json.durationMs === 'number' ? json.durationMs : null);
}

// shared field-normalizer for both analysis models (same output contract)
function normalizeAnalysisFields(src, fallbackDescription, durationMs) {
  const s = src && typeof src === 'object' ? src : {};
  const ocrRaw = s.extracted_text || s.ocr || s.ocr_text || [];
  const ocr = (Array.isArray(ocrRaw) ? ocrRaw : [])
    .map((t) =>
      typeof t === 'string' ? { content: t, location: '', notes: '' } : { content: t.content || '', location: t.location || '', notes: t.notes || '' }
    )
    .filter((t) => t.content);
  const safety = s.safety_assessment || s.safety || {};
  return {
    durationMs: durationMs ?? null,
    description: s.scene_description || s.description || fallbackDescription || '',
    ocr,
    tags: (Array.isArray(s.objects_tags) ? s.objects_tags : s.tags) || [],
    safety: {
      rating: String(safety.rating || 'unknown').toLowerCase(),
      notes: safety.notes || '',
      categories: safety.categories || {},
    },
    raw: s,
  };
}

async function photoscanScan(dataUrl, prompt) {
  const res = await fetchTimeout(
    `${CONFIG.photoscanUrl}/api/scan`,
    {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ image: dataUrl, prompt: prompt || CONFIG.photoscanPrompt, format: 'json' }),
    },
    ANALYSIS_TIMEOUT_MS
  ).catch(() => null);
  if (!res) throw httpError(502, 'Image analysis service is unreachable');
  const text = await res.text().catch(() => '');
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    console.error('PhotoScan non-JSON response:', res.status, text.slice(0, 200));
    throw httpError(502, 'Image analysis failed (unexpected response)');
  }
  if (!res.ok) {
    console.error('PhotoScan error:', res.status, json && (json.error || json.message));
    throw httpError(502, 'Image analysis failed');
  }
  const normalized = normalizePhotoscan(json);
  if (!normalized.description && !normalized.ocr.length && !normalized.tags.length) {
    throw httpError(502, 'Image analysis returned no results');
  }
  return normalized;
}

// ---------------------------------------------------------------------------
// second analysis model — strong multilingual OCR (incl. Sinhala).
// Runs in parallel with the primary model; results are merged.
// (provider: Cloudflare Workers AI — never named to clients)
// ---------------------------------------------------------------------------

const CF_AI_TIMEOUT_MS = 120000;

function extractCfText(json) {
  // Workers AI chat response: { success, result: { response } } — with fallbacks
  const r = json && json.result;
  if (!r) return '';
  if (typeof r.response === 'string') return r.response;
  if (Array.isArray(r.choices) && r.choices[0] && r.choices[0].message && typeof r.choices[0].message.content === 'string') {
    return r.choices[0].message.content;
  }
  return '';
}

async function gemmaScan(dataUrl) {
  if (!CONFIG.cfAccountId || !CONFIG.cfApiToken)
    throw httpError(503, 'The secondary analysis model is not configured on this deployment');

  const res = await fetchTimeout(
    `${CONFIG.cfApiBase}/${encodeURIComponent(CONFIG.cfAccountId)}/ai/run/${CONFIG.cfModel}`,
    {
      method: 'POST',
      headers: { authorization: `Bearer ${CONFIG.cfApiToken}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        messages: [
          { role: 'system', content: 'You are a precise multilingual OSINT image analyst. Always respond with valid JSON only.' },
          {
            role: 'user',
            content: [
              { type: 'text', text: CONFIG.gemmaPrompt },
              { type: 'image_url', image_url: { url: dataUrl } },
            ],
          },
        ],
        max_tokens: 4096,
        temperature: 0.1,
      }),
    },
    CF_AI_TIMEOUT_MS
  ).catch(() => null);

  if (!res) throw httpError(502, 'The secondary analysis model is unreachable or timed out');
  const text = await res.text().catch(() => '');
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    console.error('[analysis-2] non-JSON response:', res.status, text.slice(0, 200));
    throw httpError(502, 'The secondary analysis model failed (unexpected response)');
  }
  if (!res.ok || json.success === false) {
    const detail = (json.errors && json.errors[0]) || json.error || `HTTP ${res.status}`;
    console.error('[analysis-2] failed:', res.status, JSON.stringify(detail).slice(0, 300));
    if (res.status === 401 || res.status === 403)
      throw httpError(503, 'The secondary analysis model’s credentials were rejected — check the account ID and API token, then redeploy. See the README image-analysis checklist.');
    if (res.status === 404)
      throw httpError(503, 'The secondary analysis model is misconfigured — the model or account ID wasn’t found. Check CLOUDFLARE_MODEL / CLOUDFLARE_ACCOUNT_ID and redeploy.');
    if (res.status === 429)
      throw httpError(429, 'The secondary analysis model is rate limited — try again shortly');
    throw httpError(502, 'The secondary analysis model failed');
  }

  // extract the model's text and parse the JSON it was asked to produce
  const raw = extractCfText(json);
  if (!raw) {
    console.error('[analysis-2] no text in result:', JSON.stringify(json).slice(0, 200));
    throw httpError(502, 'The secondary analysis model returned no content');
  }
  let parsed = null;
  try {
    parsed = JSON.parse(stripCodeFence(raw));
  } catch {
    // model wrapped in prose or fences with prose — try to find the JSON object
    const m = raw.match(/\{[\s\S]*}/);
    if (m) {
      try {
        parsed = JSON.parse(m[0]);
      } catch {
        /* fall through */
      }
    }
  }
  if (!parsed || typeof parsed !== 'object') {
    console.error('[analysis-2] unparseable model output:', raw.slice(0, 200));
    throw httpError(502, 'The secondary analysis model returned an unparseable response');
  }
  const normalized = normalizeAnalysisFields(parsed, '', null);
  if (!normalized.description && !normalized.ocr.length && !normalized.tags.length) {
    throw httpError(502, 'The secondary analysis model returned no usable results');
  }
  return normalized;
}

// ---------------------------------------------------------------------------
// dual-pipeline merge — union both models' findings for accuracy
// ---------------------------------------------------------------------------

const SINHALA_RE = /[\u0D80-\u0DFF]/;

const normOcrKey = (s) => String(s).replace(/\s+/g, ' ').trim().toLowerCase();

function mergeAnalyses(primary, secondary) {
  if (primary && secondary) {
    // ---- OCR merge: union with per-entry attribution ----
    const byKey = new Map();
    const push = (entry, source) => {
      const key = normOcrKey(entry.content);
      if (!key) return;
      if (byKey.has(key)) {
        const existing = byKey.get(key);
        existing.source = 'both';
        existing.confirmed = true;
        // for non-Latin scripts the secondary model transcribes more faithfully — keep its location/notes
        if (SINHALA_RE.test(entry.content) && source === 'secondary') {
          existing.location = entry.location || existing.location;
          existing.notes = entry.notes || existing.notes;
        }
      } else {
        byKey.set(key, { ...entry, source, confirmed: false });
      }
    };
    for (const e of primary.ocr) push(e, 'primary');
    for (const e of secondary.ocr) push(e, 'secondary');
    let ocr = [...byKey.values()];

    // Sinhala accuracy: when the image contains Sinhala, sort those entries first
    // and (for duplicates that slipped through with different transcriptions) keep
    // the secondary model's version — the primary model is unreliable for Sinhala.
    const hasSinhala = ocr.some((e) => SINHALA_RE.test(e.content));
    if (hasSinhala) {
      const sinhala = ocr.filter((e) => SINHALA_RE.test(e.content));
      const rest = ocr.filter((e) => !SINHALA_RE.test(e.content));
      ocr = [...sinhala, ...rest];
    }

    // ---- tags: union, primary order first ----
    const tags = [...new Set([...(primary.tags || []), ...(secondary.tags || [])])];

    // ---- safety: worse rating wins, both notes kept ----
    const ORDER = { unsafe: 3, suspicious: 2, safe: 1, unknown: 0 };
    const rating = (ORDER[secondary.safety.rating] || 0) > (ORDER[primary.safety.rating] || 0) ? secondary.safety.rating : primary.safety.rating;
    const safety = {
      rating,
      notes: [primary.safety.notes, secondary.safety.notes].filter(Boolean).join(' | ') || '',
      categories: { ...primary.safety.categories, ...secondary.safety.categories },
    };

    return {
      description: primary.description || secondary.description || '',
      descriptionSecondary: secondary.description || '',
      ocr,
      tags,
      safety,
      sinhalaDetected: hasSinhala,
      models: { primary: 'ok', secondary: 'ok' },
    };
  }

  // single-model fallback — whichever one succeeded, reshaped into the merged form
  const one = primary || secondary;
  if (!one) return null;
  return {
    description: one.description || '',
    descriptionSecondary: '',
    ocr: (one.ocr || []).map((e) => ({ ...e, source: primary ? 'primary' : 'secondary', confirmed: false })),
    tags: one.tags || [],
    safety: one.safety,
    sinhalaDetected: (one.ocr || []).some((e) => SINHALA_RE.test(e.content)),
    models: { primary: primary ? 'ok' : 'skipped', secondary: secondary ? 'ok' : 'skipped' },
  };
}

// ---------------------------------------------------------------------------
// AI safety verdict (provider: Jev / TypeSafe System One — never named to clients)
// ---------------------------------------------------------------------------

const AI_FACTORS = [
  { key: 'flagged_by_engines', name: 'Flagged by security engines' },
  { key: 'domain_hopping', name: 'Cross-domain redirect chain' },
  { key: 'deceptive_domain', name: 'Lookalike / brand-imitating domain' },
  { key: 'obfuscated_url', name: 'Obfuscated URL structure' },
  { key: 'insecure_transport', name: 'Insecure (HTTP) transport' },
  { key: 'suspicious_content', name: 'Suspicious page content' },
  { key: 'vulnerable_page', name: 'Vulnerable page configuration' },
  { key: 'outdated_software', name: 'Outdated or vulnerable software' },
];

async function jevAsk(stateStr, questions) {
  const call = () =>
    fetchTimeout(
      CONFIG.aiUrl,
      {
        method: 'POST',
        headers: {
          authorization: `Bearer ${CONFIG.aiKey}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ model: CONFIG.aiModel, state: stateStr, questions }),
      },
      AI_TIMEOUT_MS
    ).catch(() => null);

  let res = await call();
  if (res && (res.status === 429 || res.status >= 500)) {
    await sleep(1500);
    res = await call();
  }
  if (!res) throw httpError(502, 'AI verdict service is unreachable');
  if (res.status === 401 || res.status === 403) {
    console.error('AI verdict auth failed:', res.status);
    throw httpError(503, 'AI verdict is not configured correctly (invalid credentials)');
  }
  if (!res.ok) {
    const t = await res.text().catch(() => '');
    console.error('AI verdict error:', res.status, t.slice(0, 300));
    throw httpError(502, 'AI verdict failed');
  }
  return res.json().catch(() => null);
}

async function aiVerdictScan(urlHref, trace, engines, security, fetchedPage) {
  if (!CONFIG.aiKey) return { error: 'AI verdict is not configured on this deployment' };

  const hops = (trace && trace.hops) || [];
  const final = hops[hops.length - 1] || {};
  const flaggedEngines =
    engines && !engines.error
      ? engines.engines
          .filter((e) => e.category === 'malicious' || e.category === 'suspicious')
          .slice(0, 15)
          .map((e) => `${e.engine}: ${e.result || e.category}`)
      : [];

  // readable text excerpt of the final page (tags stripped) — real content evidence
  // for the AI. Prefer the page fetched for the vulnerability scan (anti-bot bypassed),
  // fall back to the tracer's own capture.
  let pageText = null;
  const rawHtml = (fetchedPage && fetchedPage.body) || final._html || '';
  if (rawHtml) {
    pageText = rawHtml
      .replace(/<script[\s\S]*?<\/script>/gi, ' ')
      .replace(/<style[\s\S]*?<\/style>/gi, ' ')
      .replace(/<!--[\s\S]*?-->/g, ' ')
      .replace(/<[^>]+>/g, ' ')
      .replace(/&nbsp;/g, ' ')
      .replace(/&amp;/g, '&')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 2500);
    if (!pageText) pageText = null;
  }

  const state = {
    kind: 'link-safety scan report',
    scannedUrl: urlHref,
    credentialsInUrl: !!(trace && trace.credentialsInUrl),
    redirectTrace: {
      hopCount: trace && trace.hopCount,
      distinctHosts: trace && trace.distinctHosts,
      crossDomainRedirects: trace && trace.crossDomainHops,
      usesIpLiteralHost: !!(trace && trace.usesIpHost),
      punycodeHost: !!(trace && trace.idnHomograph),
      httpsDowngrade: !!(trace && trace.privateDowngrade),
      truncatedAtLimit: !!(trace && trace.truncated),
      traceError: (trace && trace.error) || null,
      hops: hops.map((h) => ({
        url: h.url,
        httpStatus: h.status || null,
        https: h.secure,
        error: h.error || null,
      })),
      finalPage:
        final.page !== undefined && final.page
          ? {
              title: final.page.title || null,
              description: final.page.description || null,
              hasPasswordLoginForm: !!final.page.hasPasswordInput,
              metaRefreshTarget: final.page.metaRefreshTarget || null,
              visibleTextExcerpt: pageText,
            }
          : null,
      finalHopError: final.error || null,
    },
    securityEngines:
      engines && !engines.error
        ? {
            verdict: engines.verdict,
            stats: engines.stats,
            communityReputation: engines.reputation,
            // vendor site-categories (e.g. "phishing", "malware") — strong threat-type signal
            siteCategories: Object.values(engines.categories || {})
              .filter((c) => typeof c === 'string' && c && c.toLowerCase() !== 'uncategorized')
              .slice(0, 10),
            flagged: flaggedEngines,
          }
        : { unavailable: true, reason: (engines && engines.error) || null },
    vulnerabilityAssessment:
      security && !security.error
        ? {
            grade: security.grade,
            score: security.score,
            https: security.https,
            findingCount: security.counts,
            findings: security.findings.slice(0, 12).map((f) => ({ severity: f.severity, category: f.category, title: f.title })),
            signals: {
              insecureCookies: security.stats.cookiesInsecure,
              activeMixedContent: security.stats.mixedContentActive,
              passwordFormOverHttp: security.stats.passwordFormOverHttp,
              externalFormAction: security.stats.externalFormAction,
              outdatedLibraries: security.stats.libraries,
              technologyDisclosed: security.stats.disclosed,
            },
          }
        : { unavailable: true, reason: (security && security.error) || null },
  };

  const questions = {
    verdict: {
      type: 'choice',
      instructions: 'Based on this link-scan report, choose the overall safety verdict for a user considering opening this link.',
      criteria: {
        safe: 'No credible signs of malicious or deceptive activity',
        caution: 'Some risk indicators are present, or the destination cannot be fully verified',
        unsafe: 'Strong indicators of phishing, malware, scam, or deceptive activity',
      },
    },
    threat: {
      type: 'choice',
      instructions:
        'Considering ALL evidence in this report — security-engine flags and site categories, the page title and its visible text content, the domain, the URL structure, the redirect chain, and the vulnerability assessment — classify the specific threat this link poses to a user who opens it. Choose the single best fit.',
      criteria: {
        none: 'No specific threat — the evidence does not point to any of the threat types below',
        phishing:
          'Credential phishing — a fake or spoofed login page, brand impersonation, or urgent pressure to enter passwords, card numbers, or account details (e.g. "your account will be suspended")',
        scam:
          'Scam or fraud — fake shops, too-good-to-be-true offers, prize/lottery/investment fraud, fake services that take payment and deliver nothing',
        malware:
          'Malware distribution — the page serves malicious downloads, drive-by exploits, or malicious scripts that infect visitors',
        fake_download:
          'Misleading download — the page pushes suspicious or unwanted downloads, fake "update required" installers, or cracked-software bundles',
        adult_spam:
          'Adult content or spam farm — sexual content, aggressive advertising, clickbait, or low-value content farms',
        counterfeit:
          'Counterfeit or unauthorized commerce — knock-off goods, unlicensed streaming, or otherwise illicit merchandise',
      },
    },
    risk: {
      type: 'score',
      instructions: 'Rate the overall risk to a typical user who opens this link.',
      criteria: [
        'Minimal risk — routine, well-known destination',
        'Low risk — nothing suspicious detected',
        'Moderate risk — some anomalies worth heeding',
        'High risk — multiple suspicious indicators',
        'Severe risk — almost certainly malicious',
      ],
    },
    flagged_by_engines: { type: 'noul', instructions: 'Independent security engines flagged this URL as malicious, suspicious, or phishing' },
    domain_hopping: { type: 'noul', instructions: 'The redirect chain crosses multiple unrelated domains in a way typical of malicious campaigns' },
    deceptive_domain: { type: 'noul', instructions: 'A domain in this chain imitates a well-known brand, or uses a lookalike or homograph spelling to deceive users' },
    obfuscated_url: {
      type: 'noul',
      instructions:
        'The URL structure is obfuscated or suspicious — embedded credentials, an IP-literal host, excessive random-looking subdomains, an abused shortener, or a suspicious file path or query string',
    },
    insecure_transport: { type: 'noul', instructions: 'Part or all of the navigation happens over plain HTTP where HTTPS should be used, or HTTPS is downgraded mid-chain' },
    suspicious_content: { type: 'noul', instructions: 'The final page title, visible text, or password-form signals suggest phishing, credential harvesting, scams, or other harmful content' },
    vulnerable_page: {
      type: 'noul',
      instructions:
        'The final page has exploitable weaknesses — insecure cookies, active mixed content, a password form over HTTP, or missing security-relevant response headers',
    },
    outdated_software: { type: 'noul', instructions: 'The final page runs outdated or vulnerable software components with publicly known CVEs (e.g. an old jQuery or Bootstrap version)' },
  };

  const json = await jevAsk(JSON.stringify(state), questions);
  if (!json || !json.answers) throw httpError(502, 'AI verdict failed (empty response)');

  const a = json.answers;
  const choice = a.verdict || {};
  const risk = a.risk || {};
  let verdict = ['safe', 'caution', 'unsafe'].includes(choice.choice) ? choice.choice : 'caution';
  const riskScore = typeof risk.score === 'number' ? Math.max(0, Math.min(1, risk.score / 4)) : null;
  const confidence = typeof choice.confidence === 'number' ? choice.confidence : null;

  // ---- threat-type classification ----
  const THREAT_LABELS = {
    none: null, // no threat → not surfaced as one
    phishing: 'Phishing — credential harvesting',
    scam: 'Scam / fraud',
    malware: 'Malware distribution',
    fake_download: 'Misleading download',
    adult_spam: 'Adult / spam content',
    counterfeit: 'Counterfeit / illicit commerce',
  };
  const threatAns = a.threat || {};
  let threat = Object.prototype.hasOwnProperty.call(THREAT_LABELS, threatAns.choice) ? threatAns.choice : 'none';
  let threatAdjusted = false;

  // guardrail: engine site-categories are ground truth for the threat type — if
  // several vendors categorize the site (e.g. "phishing"), that wins over the AI's guess
  if (engines && !engines.error && engines.categories) {
    const cats = Object.values(engines.categories)
      .map((c) => String(c || '').toLowerCase())
      .filter(Boolean);
    const count = (pred) => cats.filter(pred).length;
    let forced = null;
    if (count((c) => c.includes('phish')) >= 2) forced = 'phishing';
    else if (count((c) => c.includes('malware') || c.includes('malicious')) >= 2) forced = 'malware';
    else if (count((c) => c.includes('fraud') || c.includes('scam')) >= 2) forced = 'scam';
    if (forced && threat !== forced) {
      threat = forced;
      threatAdjusted = true;
    }
  }

  const threatLabel = THREAT_LABELS[threat] || null;
  const threatConfidence = threatAns.confidence !== undefined && typeof threatAns.confidence === 'number' ? threatAns.confidence : null;
  const threatProbabilities =
    threatAns.probabilities && typeof threatAns.probabilities === 'object'
      ? Object.entries(threatAns.probabilities)
          .filter(([k, v]) => k !== 'none' && typeof v === 'number' && v >= 0.05)
          .sort((x, y) => y[1] - x[1])
          .slice(0, 3)
          .map(([k, v]) => ({ type: k, value: v }))
      : [];

  // code guardrail: never let the AI under-call a clearly-flagged URL
  let adjusted = false;
  const mal = engines && !engines.error ? engines.stats.malicious || 0 : 0;
  if (mal >= 2 && verdict === 'safe') {
    verdict = 'caution';
    adjusted = true;
  }
  // guardrail 2: a badly vulnerable page (many high-severity findings) is a real risk
  // to visitors even if nothing is malicious — never call it plainly "safe"
  const highFindings = security && !security.error ? security.counts.high || 0 : 0;
  if (highFindings >= 2 && verdict === 'safe') {
    verdict = 'caution';
    adjusted = true;
  }
  if (mal >= 5 && verdict !== 'unsafe') {
    verdict = 'unsafe';
    adjusted = true;
  }
  // guardrail 3: a concrete threat type other than "none" is incompatible with a "safe" verdict
  if (threat !== 'none' && verdict === 'safe') {
    verdict = 'caution';
    adjusted = true;
  }

  const factors = AI_FACTORS.map((f) => {
    const ans = a[f.key];
    return { name: f.name, value: ans && typeof ans.noul === 'number' ? ans.noul : null };
  })
    .filter((f) => f.value !== null)
    .sort((x, y) => y.value - x.value);

  return { verdict, adjusted, riskScore, confidence, factors, threat, threatLabel, threatConfidence, threatProbabilities, threatAdjusted };
}

// ---------------------------------------------------------------------------
// rate limiting (tiny in-memory, per-IP)
// ---------------------------------------------------------------------------

const hits = new Map();
const RATE_LIMIT = parseInt(process.env.RATE_LIMIT_PER_MIN || '40', 10) || 40;
app.use('/api', (req, res, next) => {
  const key = req.ip || 'unknown';
  const now = Date.now();
  const recent = (hits.get(key) || []).filter((t) => now - t < 60000);
  if (recent.length >= RATE_LIMIT) {
    return res.status(429).json({ error: `Rate limit exceeded (${RATE_LIMIT} requests/minute). Try again shortly.` });
  }
  recent.push(now);
  hits.set(key, recent);
  if (hits.size > 10000) hits.clear();
  next();
});

// ---------------------------------------------------------------------------
// routes
// ---------------------------------------------------------------------------

app.get('/api/health', (req, res) => res.json({ ok: true, uptime: process.uptime() }));

app.get('/api/config', (req, res) =>
  res.json({
    aiVerdict: Boolean(CONFIG.aiKey),
    securityEngines: Boolean(CONFIG.vtKey),
    imageAnalysis: true,
    imageAnalysisDual: Boolean(CONFIG.cfAccountId && CONFIG.cfApiToken),
    reverseImage: Boolean(CONFIG.apifyToken),
    pageSecurity: Boolean(CONFIG.bdKey),
    maxUploadMb: MAX_BODY_MB,
    maxHops: MAX_HOPS,
  })
);

// NDJSON streaming scan — the client reads newline-delimited events as each
// phase completes, driving the progress bar:
//   {"phase":"start","url":…} → {"phase":"trace",…} → {"phase":"engines",…}
//   → {"phase":"page",…} → {"phase":"ai",…} → {"phase":"done",…}
app.post(
  '/api/scan/url',
  wrap(async (req, res) => {
    const url = normalizeInputUrl(req.body && req.body.url);
    res.setHeader('content-type', 'application/x-ndjson; charset=utf-8');
    res.setHeader('cache-control', 'no-store');
    res.setHeader('x-accel-buffering', 'no');
    res.flushHeaders();
    const send = (obj) => res.write(JSON.stringify(obj) + '\n');

    send({ phase: 'start', url: url.href });

    // phase 1 — trace the redirect path
    let trace;
    try {
      trace = await traceUrl(url);
    } catch (e) {
      trace = { error: (e && e.message) || 'Trace failed', hops: [] };
    }
    send({ phase: 'trace', trace: stripTraceInternal(trace) });

    // phase 2 (parallel) — security engines + page fetch & vulnerability assessment
    const finalUrl = (trace.hops && trace.hops.length && trace.hops[trace.hops.length - 1].url) || url.href;
    const [enginesR, pageR] = await Promise.allSettled([vtScanUrl(url), fetchPageForAnalysis(finalUrl, trace)]);
    const engines = enginesR.status === 'fulfilled' ? enginesR.value : { error: (enginesR.reason && enginesR.reason.message) || 'Security engine scan failed' };
    send({ phase: 'engines', engines });

    let security;
    const fetched = pageR.status === 'fulfilled' ? pageR.value : { ok: false, source: 'tracer', headers: {}, body: '', error: 'Page fetch failed' };
    if (fetched.ok || (fetched.body && fetched.headers && Object.keys(fetched.headers).length)) {
      try {
        security = analyzePageSecurity(finalUrl, fetched);
        if (!fetched.ok && fetched.error) security.error = fetched.error;
      } catch (e) {
        security = { error: (e && e.message) || 'Page security assessment failed' };
      }
    } else {
      security = { error: fetched.error || 'Page security assessment unavailable' };
    }
    send({ phase: 'page', security });

    // phase 3 — AI verdict over the full report
    let ai = { error: 'AI verdict is not configured on this deployment' };
    if (CONFIG.aiKey) {
      try {
        ai = await aiVerdictScan(url.href, trace, engines, security, fetched);
      } catch (e) {
        ai = { error: (e && e.message) || 'AI verdict failed' };
      }
    }
    send({ phase: 'ai', ai });

    send({ phase: 'done', url: url.href, scannedAt: new Date().toISOString() });
    res.end();
  })
);

app.post(
  '/api/scan/image',
  wrap(async (req, res) => {
    const body = req.body || {};
    const image = typeof body.image === 'string' ? body.image.trim() : '';
    if (!image) throw httpError(400, 'Missing "image" field (data URL, raw base64, or image URL)');

    const maxBytes = MAX_BODY_MB * 1024 * 1024;
    let dataUrl;
    let b64;
    let mime = '';
    let sourceUrl = null;
    let bytes = 0;

    if (/^https?:\/\//i.test(image)) {
      // remote image — fetch it (guarded), then scan the bytes with both engines
      const u = normalizeInputUrl(image);
      sourceUrl = u.href;
      await resolvePublicHost(u.hostname);
      let r;
      try {
        r = await fetchTimeout(u.href, { redirect: 'manual', headers: { 'user-agent': UA } }, 20000);
      } catch {
        throw httpError(502, 'Could not download image (timed out or network error)');
      }
      if (!r.ok) throw httpError(502, `Could not download image (HTTP ${r.status})`);
      const declared = parseInt(r.headers.get('content-length') || '0', 10);
      if (declared && declared > maxBytes) throw httpError(413, `Image too large (max ${MAX_BODY_MB} MB)`);
      const buf = Buffer.from(await r.arrayBuffer());
      if (buf.length > maxBytes) throw httpError(413, `Image too large (max ${MAX_BODY_MB} MB)`);
      mime = (r.headers.get('content-type') || '').split(';')[0] || 'image/png';
      b64 = buf.toString('base64');
      dataUrl = `data:${mime};base64,${b64}`;
      bytes = buf.length;
    } else {
      const m = image.match(/^data:([^;,]*)(;base64)?,([\s\S]*)$/);
      if (m) {
        mime = m[1] || '';
        if (m[2]) {
          b64 = m[3].replace(/\s+/g, '');
        } else {
          // URL-encoded (non-base64) data URL — decode %XX byte-wise, then re-encode
          try {
            const bin = m[3].replace(/%([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
            b64 = Buffer.from(bin, 'binary').toString('base64');
          } catch {
            throw httpError(400, 'Invalid data URL');
          }
        }
      } else {
        b64 = image.replace(/\s+/g, '');
      }
      if (/[-_]/.test(b64)) b64 = Buffer.from(b64, 'base64url').toString('base64');
      if (mime && !/^image\//i.test(mime) && mime !== 'application/octet-stream') {
        throw httpError(415, `Not an image (got "${mime}")`);
      }
      bytes = Math.floor((b64.length * 3) / 4);
      if (bytes > maxBytes) throw httpError(413, `Image too large (max ${MAX_BODY_MB} MB)`);
      if (!mime) mime = 'image/png';
      dataUrl = `data:${mime};base64,${b64}`;
    }

    // dual analysis pipeline: primary model + secondary (multilingual/Sinhala) model,
    // both in parallel with the reverse-image search — results merged for accuracy
    const [primaryR, secondaryR, webR] = await Promise.allSettled([
      photoscanScan(dataUrl, typeof body.prompt === 'string' && body.prompt.trim() ? body.prompt : undefined),
      CONFIG.cfAccountId && CONFIG.cfApiToken
        ? gemmaScan(dataUrl)
        : Promise.reject(httpError(503, 'The secondary analysis model is not configured on this deployment')),
      // reverse-image search works with public image URLs (the search backend
      // looks the picture up by URL); uploads get a clear, actionable notice
      sourceUrl
        ? CONFIG.apifyToken
          ? reverseImageSearch(sourceUrl)
          : Promise.resolve({ error: 'Reverse-image search is not configured on this deployment' })
        : Promise.resolve({
            error:
              'Reverse-image search works with public image URLs — paste the image’s URL in the field above to find every page using it. Uploaded files still get the full AI analysis.',
          }),
    ]);

    const primary = primaryR.status === 'fulfilled' ? primaryR.value : null;
    const secondary = secondaryR.status === 'fulfilled' ? secondaryR.value : null;
    const primaryError = primaryR.status === 'fulfilled' ? null : (primaryR.reason && primaryR.reason.message) || 'Image analysis failed';
    const secondaryError = secondaryR.status === 'fulfilled' ? null : (secondaryR.reason && secondaryR.reason.message) || 'The secondary analysis model failed';
    const merged = mergeAnalyses(primary, secondary);

    let analysis;
    if (merged) {
      analysis = merged;
      // surface the per-model status (primary / secondary) without leaking providers
      analysis.models = {
        primary: primaryError || 'ok',
        secondary: secondaryError || 'ok',
      };
      if (primaryError && secondaryError) analysis.error = primaryError;
    } else {
      analysis = { error: primaryError || secondaryError || 'Image analysis failed' };
    }

    res.json({
      image: { bytes, mime, sourceUrl },
      scannedAt: new Date().toISOString(),
      analysis,
      web: webR.status === 'fulfilled' ? webR.value : { error: (webR.reason && webR.reason.message) || 'Web-presence search failed' },
    });
  })
);

app.use('/api', (req, res) => res.status(404).json({ error: 'Not found' }));
app.use(express.static(path.join(__dirname, 'public')));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  const status = err.status || 500;
  if (status === 500) console.error(err);
  if (res.headersSent) {
    // streaming response already started — close it with an NDJSON error event
    try {
      res.write(JSON.stringify({ phase: 'error', error: err.message || 'Internal server error' }) + '\n');
    } catch {
      /* connection gone */
    }
    return res.end();
  }
  res.status(status).json({ error: err.message || 'Internal server error' });
});

app.listen(PORT, () => {
  console.log(`TraceLens listening on port ${PORT}`);
  console.log(`  VirusTotal: ${CONFIG.vtKey ? 'configured' : 'NOT configured (set VT_API_KEY)'}`);
  console.log(
    `  Reverse-image search (Apify): ${CONFIG.apifyToken ? `configured (actor: ${CONFIG.apifyRisActor})` : 'NOT configured (set APIFY_API_TOKEN)'}`
  );
  console.log(
    `  Page security (Bright Data): ${CONFIG.bdKey ? `configured (zone: ${CONFIG.bdZone})` : 'NOT configured (set BRIGHTDATA_API_KEY) — falls back to the tracer’s own page capture'}`
  );
  console.log(`  AI verdict (Jev): ${CONFIG.aiKey ? 'configured' : 'NOT configured (set TYPESAFE_API_KEY)'}`);
  console.log(
    `  Secondary image model (Cloudflare): ${
      CONFIG.cfAccountId && CONFIG.cfApiToken ? `configured (${CONFIG.cfModel})` : 'NOT configured (set CLOUDFLARE_ACCOUNT_ID + CLOUDFLARE_API_TOKEN for dual-model analysis incl. Sinhala OCR)'
    }`
  );
  console.log(`  PhotoScan: ${CONFIG.photoscanUrl}`);
});
