'use strict';

/**
 * TraceLens — OSINT link & image intelligence server
 *
 * Endpoints:
 *   GET  /api/health      — liveness probe
 *   GET  /api/config      — which integrations are configured (never leaks keys)
 *   POST /api/scan/url    — { url }  -> VirusTotal verdict + traced redirect path + final page meta
 *   POST /api/scan/image  — { image, prompt? } (data URL / base64 / image URL) -> PhotoScan + Google Vision WEB_DETECTION
 */

const express = require('express');
const path = require('path');
const dns = require('dns').promises;

const app = express();
const PORT = process.env.PORT || 3000;

const MAX_BODY_MB = Math.max(1, parseInt(process.env.MAX_UPLOAD_MB || '15', 10) || 15);
const MAX_HOPS = Math.min(20, Math.max(1, parseInt(process.env.TRACE_MAX_HOPS || '10', 10) || 10));
const HOP_TIMEOUT_MS = 15000;
const PHOTOSCAN_TIMEOUT_MS = 95000;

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

async function resolvePublicHost(hostname) {
  let addrs;
  try {
    addrs = await dns.lookup(hostname, { all: true });
  } catch {
    throw httpError(400, `Cannot resolve host "${hostname}"`);
  }
  if (!addrs || !addrs.length) throw httpError(400, `Cannot resolve host "${hostname}"`);
  const bad = addrs.find((a) => isPrivateIp(a.address));
  if (bad) throw httpError(403, `Blocked non-public host (${hostname} → ${bad.address})`);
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
  return meta;
}

// ---------------------------------------------------------------------------
// redirect-path tracer (the "automated browser path" — real traced hops)
// ---------------------------------------------------------------------------

async function traceUrl(startUrl) {
  const hops = [];
  let current = startUrl.href;
  let truncated = false;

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

  return {
    startUrl: startUrl.href,
    hops,
    hopCount: hops.length,
    truncated,
    privateDowngrade: hops.some((h, idx) => idx > 0 && !h.secure && hops[idx - 1].secure),
  };
}

// ---------------------------------------------------------------------------
// VirusTotal (API v3)
// ---------------------------------------------------------------------------

function vtUrlId(url) {
  return Buffer.from(url, 'utf8').toString('base64url');
}

async function vtScanUrl(url) {
  if (!CONFIG.vtKey) throw httpError(503, 'VirusTotal API key not configured — set VT_API_KEY');
  const id = vtUrlId(url.href);
  const api = 'https://www.virustotal.com/api/v3';
  const headers = { 'x-apikey': CONFIG.vtKey };

  let res = await fetch(`${api}/urls/${id}`, { headers }).catch(() => null);
  if (res && res.status === 429) throw httpError(429, 'VirusTotal rate limit exceeded (free tier: 4 lookups/min, 500/day)');
  if (!res) throw httpError(502, 'VirusTotal unreachable');

  let submitted = false;
  if (res.status === 404) {
    // Unknown URL — submit for scanning, then poll for the report
    submitted = true;
    const sub = await fetch(`${api}/urls`, {
      method: 'POST',
      headers: { ...headers, 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ url: url.href }).toString(),
    }).catch(() => null);
    if (sub && sub.status === 429) throw httpError(429, 'VirusTotal rate limit exceeded (free tier: 4 lookups/min, 500/day)');
    if (!sub || (sub.status >= 400 && sub.status !== 409)) throw httpError(502, `VirusTotal submission failed (${sub ? sub.status : 'network error'})`);

    for (let attempt = 0; attempt < 5; attempt++) {
      await sleep(3000);
      res = await fetch(`${api}/urls/${id}`, { headers }).catch(() => null);
      if (res && res.ok) break;
    }
  }

  if (!res || !res.ok) {
    throw httpError(
      res && res.status === 404 ? 504 : 502,
      res && res.status === 404
        ? 'URL submitted to VirusTotal — analysis still in progress, retry in ~30 seconds'
        : `VirusTotal error (${res ? res.status : 'network error'})`
    );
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
    id,
    reportUrl: `https://www.virustotal.com/gui/url/${id}`,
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
// Google Cloud Vision — WEB_DETECTION
// ---------------------------------------------------------------------------

async function visionScan(b64) {
  if (!CONFIG.visionKey) throw httpError(503, 'Google Vision API key not configured — set GOOGLE_VISION_API_KEY');
  const res = await fetch(`https://vision.googleapis.com/v1/images:annotate?key=${encodeURIComponent(CONFIG.visionKey)}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      requests: [
        {
          image: { content: b64 },
          features: [{ type: 'WEB_DETECTION', maxResults: 10 }],
        },
      ],
    }),
  }).catch(() => null);
  if (!res) throw httpError(502, 'Google Vision unreachable');
  const json = await res.json().catch(() => null);
  if (!res.ok) {
    const msg = (json && json.error && json.error.message) || `HTTP ${res.status}`;
    throw httpError(502, `Google Vision error: ${msg}`);
  }
  const r = (json && json.responses && json.responses[0]) || {};
  if (r.error) throw httpError(502, `Google Vision error: ${r.error.message || 'unknown'}`);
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

// ---------------------------------------------------------------------------
// PhotoScan (hosted VLM)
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
    model: json.model || null,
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
    PHOTOSCAN_TIMEOUT_MS
  ).catch(() => null);
  if (!res) throw httpError(502, 'PhotoScan service unreachable');
  const text = await res.text().catch(() => '');
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    throw httpError(502, `PhotoScan returned a non-JSON response (HTTP ${res.status})`);
  }
  if (!res.ok) throw httpError(502, `PhotoScan error (HTTP ${res.status}: ${json && (json.error || json.message) || 'unknown'})`);
  const normalized = normalizePhotoscan(json);
  if (!normalized.description && !normalized.ocr.length && !normalized.tags.length) {
    throw httpError(502, 'PhotoScan returned no usable analysis');
  }
  return normalized;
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
    virustotal: Boolean(CONFIG.vtKey),
    googleVision: Boolean(CONFIG.visionKey),
    photoScan: true,
    maxUploadMb: MAX_BODY_MB,
    maxHops: MAX_HOPS,
  })
);

app.post(
  '/api/scan/url',
  wrap(async (req, res) => {
    const url = normalizeInputUrl(req.body && req.body.url);
    const [trace, vt] = await Promise.allSettled([traceUrl(url), vtScanUrl(url)]);
    res.json({
      url: url.href,
      scannedAt: new Date().toISOString(),
      trace: trace.status === 'fulfilled' ? trace.value : { error: (trace.reason && trace.reason.message) || 'Trace failed' },
      virustotal: vt.status === 'fulfilled' ? vt.value : { error: (vt.reason && vt.reason.message) || 'VirusTotal scan failed' },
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
        throw httpError(502, `Could not download image (${/timeout/i.test(String(image)) ? 'timed out' : 'network error'})`);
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

    const [ps, vis] = await Promise.allSettled([
      photoscanScan(dataUrl, typeof body.prompt === 'string' && body.prompt.trim() ? body.prompt : undefined),
      visionScan(b64),
    ]);

    res.json({
      image: { bytes, mime, sourceUrl },
      scannedAt: new Date().toISOString(),
      photoscan: ps.status === 'fulfilled' ? ps.value : { error: (ps.reason && ps.reason.message) || 'PhotoScan failed' },
      vision: vis.status === 'fulfilled' ? vis.value : { error: (vis.reason && vis.reason.message) || 'Vision scan failed' },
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
  console.log(`  Google Vision: ${CONFIG.visionKey ? 'configured' : 'NOT configured (set GOOGLE_VISION_API_KEY)'}`);
  console.log(`  PhotoScan: ${CONFIG.photoscanUrl}`);
});
