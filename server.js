'use strict';

/**
 * TraceLens — OSINT link & image intelligence server
 *
 * Endpoints:
 *   GET  /api/health      — liveness probe
 *   GET  /api/config       — which capabilities are configured (generic flags, never leaks providers)
 *   POST /api/scan/url     — { url } -> engine verdict + traced redirect path + AI safety verdict
 *   POST /api/scan/image   — { image, prompt? } (data URL / base64 / image URL) -> AI analysis + web presence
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
  visionKey: process.env.GOOGLE_VISION_API_KEY || '',
  gcpProject: process.env.GOOGLE_PROJECT_ID || '',
  visionUrl: process.env.VISION_URL || 'https://vision.googleapis.com/v1/images:annotate',
  aiKey: process.env.TYPESAFE_API_KEY || process.env.JEVAI_API_KEY || '',
  aiModel: process.env.JEVAI_MODEL || 'jev-latest',
  aiUrl: (process.env.JEVAI_URL || 'https://api.typesafe.ai/v1/systemone').replace(/\/+$/, ''),
  photoscanUrl: (process.env.PHOTOSCAN_URL || 'https://photoscan-2j9p.zai-ai.site').replace(/\/+$/, ''),
  photoscanPrompt:
    process.env.PHOTOSCAN_PROMPT ||
    'You are an OSINT image analyst. Analyze the attached image and return ONLY a JSON object with these keys: scene_description (string), extracted_text (array of {content, location, notes} for every visible text element), objects_tags (array of short tags), safety_assessment (object with rating: safe|suspicious|unsafe, categories: {violence, adult_content, hate_or_symbols, personal_data, geolocation_risk}, notes). Be factual and specific.',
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

    // final hop — pull a bounded slice of HTML for page metadata
    if (res.status >= 200 && res.status < 300) {
      try {
        const html = (await res.text()).slice(0, 400000);
        if (/\bhtml\b|\bxml\b/i.test(hop.contentType) || html.trimStart().startsWith('<')) {
          hop.page = extractPageMeta(html, u.href);
        }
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
  };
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
// image web-presence search (provider: Google Cloud Vision WEB_DETECTION — never named to clients)
// ---------------------------------------------------------------------------

// Map the provider's machine-readable denial reason codes to specific, white-labeled
// client guidance (no provider names — visitors never learn the backend). The exact
// code + raw provider message go to server logs for the deployer, and the README's
// key-checklist table maps each reason code to the exact console click-path.
const VISION_DENIAL_REASONS = {
  SERVICE_DISABLED:
    'Web-presence search unavailable — the required service is not enabled for this key’s project (reason: SERVICE_DISABLED). Enable it in your cloud console — APIs & Services → Library → enable the service for this key’s project — then redeploy. See the README key checklist.',
  API_TARGET_BLOCKED:
    'Web-presence search unavailable — the key is restricted to other services (reason: API_TARGET_BLOCKED). Add this service to the key’s allowed-API list — APIs & Services → Credentials → key → restrictions — or remove the restriction, then redeploy. See the README key checklist.',
  API_KEY_INVALID:
    'Web-presence search unavailable — the key is invalid (reason: API_KEY_INVALID). Re-copy it from your cloud console into the environment variable and redeploy.',
  API_KEY_SERVICE_BLOCKED:
    'Web-presence search unavailable — this key is not allowed to call the required service (reason: API_KEY_SERVICE_BLOCKED). Check the key’s restrictions in your cloud console. See the README key checklist.',
  IP_BLOCKED:
    'Web-presence search unavailable — the key only accepts specific IP addresses (reason: IP_BLOCKED). Add this deployment’s egress IPs to the allowlist, or lift the IP restriction, then redeploy. See the README key checklist.',
  REFERER_BLOCKED:
    'Web-presence search unavailable — the key uses HTTP-referrer restrictions (reason: REFERER_BLOCKED), which never work for server-side calls because no referrer is sent. Remove the referrer restriction, then redeploy. See the README key checklist.',
  CLIENT_IP_BLOCKED:
    'Web-presence search unavailable — the caller IP was blocked by the key’s restrictions (reason: CLIENT_IP_BLOCKED). Add this deployment’s egress IPs to the key’s allowlist, then redeploy. See the README key checklist.',
  PROJECT_BLOCKED:
    'Web-presence search unavailable — the key’s project is blocked, likely a billing or policy issue (reason: PROJECT_BLOCKED). Check the project’s billing status in your cloud console.',
  USER_PROJECT_DENIED:
    'Web-presence search unavailable — the configured project override was refused for this key (reason: USER_PROJECT_DENIED). Make sure the project matches the key, or unset the project override. See the README key checklist.',
};

async function parseVisionError(res) {
  const json = await res.json().catch(() => null);
  const err = (json && json.error) || {};
  const info = (Array.isArray(err.details) ? err.details : []).find((d) => d && typeof d.reason === 'string') || {};
  return { http: res.status, status: err.status || '', reason: info.reason || '', message: err.message || '' };
}

function visionDenialError(diag) {
  // deployer-facing log — full detail including the raw provider message.
  // The README's key-checklist table maps each reason code to its exact fix.
  console.error(`[web-presence] denied: HTTP ${diag.http} status=${diag.status} reason=${diag.reason || 'n/a'} message="${diag.message}"`);
  const clientMsg =
    VISION_DENIAL_REASONS[diag.reason] ||
    `Web-presence search unavailable — the configured credentials were denied (reason: ${diag.reason || 'unknown'}). Enable the required service for the key’s project and check the key’s restrictions, then redeploy. See the README key checklist.`;
  return httpError(503, clientMsg);
}

async function visionScan(b64) {
  if (!CONFIG.visionKey) throw httpError(503, 'Web-presence search is not configured on this deployment');

  const body = JSON.stringify({
    requests: [
      {
        image: { content: b64 },
        features: [{ type: 'WEB_DETECTION', maxResults: 10 }],
      },
    ],
  });

  // Two equivalent auth transports (header / query param). If the first is denied
  // we retry with the second — protects against middleware that strips custom headers.
  const attempts = [
    {
      url: CONFIG.visionUrl,
      headers: {
        'content-type': 'application/json',
        'x-goog-api-key': CONFIG.visionKey,
        ...(CONFIG.gcpProject ? { 'x-goog-user-project': CONFIG.gcpProject } : {}),
      },
    },
    {
      url: `${CONFIG.visionUrl}${CONFIG.visionUrl.includes('?') ? '&' : '?'}key=${encodeURIComponent(CONFIG.visionKey)}`,
      headers: { 'content-type': 'application/json' },
    },
  ];

  let lastDiag = null;
  for (let i = 0; i < attempts.length; i++) {
    const res = await fetch(attempts[i].url, { method: 'POST', headers: attempts[i].headers, body }).catch(() => null);
    if (!res) throw httpError(502, 'Web-presence search failed (service unreachable)');

    if (res.ok) {
      const json = await res.json().catch(() => null);
      const r = (json && json.responses && json.responses[0]) || {};
      if (r.error) {
        console.error('[web-presence] response error:', r.error.message);
        throw httpError(502, 'Web-presence search failed');
      }
      const w = r.webDetection || {};
      return {
        bestGuessLabels: (w.bestGuessLabels || []).map((x) => x.label).filter(Boolean),
        webEntities: (w.webEntities || [])
          .map((e) => ({ description: e.description || '', score: e.score || 0 }))
          .filter((e) => e.description),
        fullMatches: (w.fullMatchingImages || []).map((x) => x.url),
        partialMatches: (w.partialMatchingImages || []).map((x) => x.url),
        pages: (w.pagesWithMatchingImages || []).map((p) => ({ url: p.url, title: p.pageTitle || '' })),
        visuallySimilar: (w.visuallySimilarImages || []).map((x) => x.url),
      };
    }

    lastDiag = await parseVisionError(res);

    if (res.status === 429) {
      console.error('[web-presence] rate limited');
      throw httpError(429, 'Web-presence search is busy — wait a moment and try again');
    }
    // credential denials: retry once with the alternate transport, then report
    if ([400, 401, 403].includes(res.status) && i < attempts.length - 1) continue;
    throw visionDenialError(lastDiag);
  }
  throw visionDenialError(lastDiag);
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
  const ocrRaw = src.extracted_text || src.ocr || src.ocr_text || [];
  const ocr = (Array.isArray(ocrRaw) ? ocrRaw : []).map((t) =>
    typeof t === 'string' ? { content: t, location: '', notes: '' } : { content: t.content || '', location: t.location || '', notes: t.notes || '' }
  );
  const safety = src.safety_assessment || src.safety || {};
  return {
    durationMs: typeof json.durationMs === 'number' ? json.durationMs : null,
    description: src.scene_description || src.description || (rawText && !inner ? rawText : '') || '',
    ocr: ocr.filter((t) => t.content),
    tags: src.objects_tags || src.tags || [],
    safety: {
      rating: safety.rating || 'unknown',
      notes: safety.notes || '',
      categories: safety.categories || {},
    },
    raw: src,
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
// AI safety verdict (provider: Jev / TypeSafe System One — never named to clients)
// ---------------------------------------------------------------------------

const AI_FACTORS = [
  { key: 'flagged_by_engines', name: 'Flagged by security engines' },
  { key: 'domain_hopping', name: 'Cross-domain redirect chain' },
  { key: 'deceptive_domain', name: 'Lookalike / brand-imitating domain' },
  { key: 'obfuscated_url', name: 'Obfuscated URL structure' },
  { key: 'insecure_transport', name: 'Insecure (HTTP) transport' },
  { key: 'suspicious_content', name: 'Suspicious page content' },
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

async function aiVerdictScan(urlHref, trace, engines) {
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

  const state = {
    kind: 'link-safety scan report',
    scannedUrl: urlHref,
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
            flagged: flaggedEngines,
          }
        : { unavailable: true, reason: (engines && engines.error) || null },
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
    suspicious_content: { type: 'noul', instructions: 'The final page title, description, or password-form signals suggest phishing, credential harvesting, scams, or other harmful content' },
  };

  const json = await jevAsk(JSON.stringify(state), questions);
  if (!json || !json.answers) throw httpError(502, 'AI verdict failed (empty response)');

  const a = json.answers;
  const choice = a.verdict || {};
  const risk = a.risk || {};
  let verdict = ['safe', 'caution', 'unsafe'].includes(choice.choice) ? choice.choice : 'caution';
  const riskScore = typeof risk.score === 'number' ? Math.max(0, Math.min(1, risk.score / 4)) : null;
  const confidence = typeof choice.confidence === 'number' ? choice.confidence : null;

  // code guardrail: never let the AI under-call a clearly-flagged URL
  let adjusted = false;
  const mal = engines && !engines.error ? engines.stats.malicious || 0 : 0;
  if (mal >= 2 && verdict === 'safe') {
    verdict = 'caution';
    adjusted = true;
  }
  if (mal >= 5 && verdict !== 'unsafe') {
    verdict = 'unsafe';
    adjusted = true;
  }

  const factors = AI_FACTORS.map((f) => {
    const ans = a[f.key];
    return { name: f.name, value: ans && typeof ans.noul === 'number' ? ans.noul : null };
  })
    .filter((f) => f.value !== null)
    .sort((x, y) => y.value - x.value);

  return { verdict, adjusted, riskScore, confidence, factors };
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
    imageWeb: Boolean(CONFIG.visionKey),
    maxUploadMb: MAX_BODY_MB,
    maxHops: MAX_HOPS,
  })
);

app.post(
  '/api/scan/url',
  wrap(async (req, res) => {
    const url = normalizeInputUrl(req.body && req.body.url);
    const [traceR, enginesR] = await Promise.allSettled([traceUrl(url), vtScanUrl(url)]);
    const trace = traceR.status === 'fulfilled' ? traceR.value : { error: (traceR.reason && traceR.reason.message) || 'Trace failed', hops: [] };
    const engines = enginesR.status === 'fulfilled' ? enginesR.value : { error: (enginesR.reason && enginesR.reason.message) || 'Security engine scan failed' };

    let ai = { error: 'AI verdict is not configured on this deployment' };
    if (CONFIG.aiKey) {
      try {
        ai = await aiVerdictScan(url.href, trace, engines);
      } catch (e) {
        ai = { error: (e && e.message) || 'AI verdict failed' };
      }
    }

    res.json({
      url: url.href,
      scannedAt: new Date().toISOString(),
      trace,
      engines,
      ai,
    });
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

    const [analysisR, webR] = await Promise.allSettled([
      photoscanScan(dataUrl, typeof body.prompt === 'string' && body.prompt.trim() ? body.prompt : undefined),
      visionScan(b64),
    ]);

    res.json({
      image: { bytes, mime, sourceUrl },
      scannedAt: new Date().toISOString(),
      analysis: analysisR.status === 'fulfilled' ? analysisR.value : { error: (analysisR.reason && analysisR.reason.message) || 'Image analysis failed' },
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
  res.status(status).json({ error: err.message || 'Internal server error' });
});

app.listen(PORT, () => {
  console.log(`TraceLens listening on port ${PORT}`);
  console.log(`  VirusTotal: ${CONFIG.vtKey ? 'configured' : 'NOT configured (set VT_API_KEY)'}`);
  console.log(
    `  Google Vision: ${CONFIG.visionKey ? 'configured' : 'NOT configured (set GOOGLE_VISION_API_KEY)'}${
      CONFIG.gcpProject ? ` (project: ${CONFIG.gcpProject})` : ''
    }`
  );
  console.log(`  AI verdict (Jev): ${CONFIG.aiKey ? 'configured' : 'NOT configured (set TYPESAFE_API_KEY)'}`);
  console.log(`  PhotoScan: ${CONFIG.photoscanUrl}`);
});
