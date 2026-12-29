/* TraceLens frontend — link scanner + animated browser replay + image intelligence */
'use strict';

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => Array.from(el.querySelectorAll(s));
const esc = (s) =>
  String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hostOf = (u) => {
  try {
    return new URL(u).hostname;
  } catch {
    return String(u).slice(0, 60);
  }
};
const truncateMiddle = (s, n = 56) =>
  String(s).length <= n ? String(s) : `${String(s).slice(0, n - 18)}…${String(s).slice(-14)}`;

let CONFIG = { aiVerdict: false, securityEngines: false, imageAnalysis: true, reverseImage: false, pageSecurity: false, maxUploadMb: 15, maxHops: 10 };
let lastUrlReport = null;
let lastImageReport = null;
let imageDataUrl = null;

/* ------------------------------------------------------------------ init */

async function init() {
  try {
    const r = await fetch('/api/config');
    CONFIG = Object.assign(CONFIG, await r.json());
  } catch {
    /* server down — warnings stay hidden */
  }
  if (!CONFIG.securityEngines || !CONFIG.aiVerdict || !CONFIG.pageSecurity) $('#urlLimitedWarning').hidden = false;
  if (!CONFIG.reverseImage) $('#imageKeyWarning').hidden = false;
  $('#dzHint').textContent = CONFIG.reverseImage
    ? `PNG · JPG · WebP · GIF · up to ${CONFIG.maxUploadMb} MB — reverse-image search needs the image URL field below`
    : `PNG · JPG · WebP · GIF · up to ${CONFIG.maxUploadMb} MB — or paste an image URL below`;
}

init();

/* ------------------------------------------------------------------ tabs */

$$('.tab').forEach((btn) => {
  btn.addEventListener('click', () => {
    $$('.tab').forEach((b) => {
      b.classList.toggle('active', b === btn);
      b.setAttribute('aria-selected', b === btn ? 'true' : 'false');
    });
    $$('.tab-panel').forEach((p) => p.classList.toggle('active', p.id === btn.getAttribute('aria-controls')));
  });
});

/* ================================================================== *
 *  LINK SCANNER
 * ================================================================== */

$('#urlForm').addEventListener('submit', (e) => {
  e.preventDefault();
  scanUrl();
});

$('#urlInput').addEventListener('input', () => {
  $('#urlClear').hidden = !$('#urlInput').value;
});
$('#urlClear').addEventListener('click', () => {
  $('#urlInput').value = '';
  $('#urlClear').hidden = true;
  $('#urlInput').focus();
});

function setBusy(btn, busy, labelBusy) {
  const spinner = $('.spinner', btn);
  const label = $('.btn-label', btn);
  if (busy) {
    if (labelBusy) label.textContent = labelBusy;
    spinner.hidden = false;
    btn.disabled = true;
  } else {
    label.textContent = btn.dataset.label || label.textContent;
    spinner.hidden = true;
    btn.disabled = false;
  }
}
$('#urlScanBtn').dataset.label = 'Scan link';
$('#imageScanBtn').dataset.label = 'Analyze image';

function setStatus(id, msg, kind) {
  const el = $(id);
  if (!msg) {
    el.innerHTML = '';
    el.className = 'status-line';
    return;
  }
  el.className = `status-line ${kind || ''}`;
  el.innerHTML = `${kind === 'error' ? '' : '<span class="pulse"></span>'}${esc(msg)}`;
}

/* ---------------------------- scan progress bar ---------------------------- */

class ProgressUI {
  /**
   * @param root  the .scan-progress container (with .sp-step[data-step], .sp-bar>b, .sp-status)
   * @param steps array of {key, label, pct} — pct is the % reached when this step completes
   */
  constructor(root, steps) {
    this.root = root;
    this.steps = steps;
    this.current = -1;
    this._timer = null;
  }

  reset() {
    this.stop();
    this.current = -1;
    $$('.sp-step', this.root).forEach((el) => el.classList.remove('active', 'done'));
    this.setBar(0);
    this.setStatus('Starting…');
    this.root.hidden = false;
  }

  finish(ok = true) {
    this.stop();
    $$('.sp-step', this.root).forEach((el) => el.classList.add('done'));
    this.setBar(100);
    this.setStatus(ok ? 'Complete' : 'Failed');
    const self = this;
    setTimeout(() => (self.root.hidden = true), ok ? 1400 : 3500);
  }

  fail(msg) {
    this.stop();
    this.setStatus(msg || 'Failed', 'error');
    const self = this;
    setTimeout(() => (self.root.hidden = true), 3500);
  }

  /** advance to the step for `key`; the bar creeps toward its checkpoint while waiting */
  reach(key) {
    const idx = this.steps.findIndex((s) => s.key === key);
    if (idx < 0) return;
    // mark everything before this step as done
    $$('.sp-step', this.root).forEach((el, i) => {
      el.classList.toggle('active', i === idx);
      el.classList.toggle('done', i < idx);
    });
    const label = this.steps[idx].label;
    const next = this.steps[idx + 1];
    this.setStatus(next ? `${label} — working…` : `${label}…`);
    // creep the bar toward the NEXT checkpoint while the current step runs
    const fromPct = this.steps[idx].pct;
    const toPct = next ? next.pct : 100;
    const ms = next ? 30000 : 20000;
    const t0 = performance.now();
    this.stop();
    this._timer = setInterval(() => {
      const t = Math.min(1, (performance.now() - t0) / ms);
      // asymptotic creep: fast at first, slows as it approaches the checkpoint
      const eased = (1 - Math.exp(-2.5 * t)) * 0.92;
      this.setBar(fromPct + (toPct - fromPct) * eased);
    }, 100);
    this.setBar(fromPct);
  }

  stop() {
    if (this._timer) clearInterval(this._timer);
    this._timer = null;
  }

  setBar(pct) {
    $('b', this.root).style.width = `${Math.max(0, Math.min(100, pct))}%`;
  }

  setStatus(msg, kind) {
    const el = $('.sp-status', this.root);
    el.textContent = msg || '';
    el.className = `sp-status ${kind || ''}`;
  }
}

let urlProgress = null;
function getUrlProgress() {
  if (!urlProgress) {
    urlProgress = new ProgressUI($('#scanProgress'), [
      { key: 'trace', label: 'Tracing path', pct: 25 },
      { key: 'engines', label: 'Checking security engines', pct: 55 },
      { key: 'page', label: 'Scanning page for vulnerabilities', pct: 80 },
      { key: 'ai', label: 'Forming AI verdict', pct: 95 },
    ]);
  }
  return urlProgress;
}

/* ---------------------------- streaming URL scan ---------------------------- */

async function scanUrl() {
  const url = $('#urlInput').value.trim();
  if (!url) {
    $('#urlInput').focus();
    return;
  }
  setBusy($('#urlScanBtn'), true, 'Scanning…');
  $('#urlResults').hidden = true;
  setStatus('#urlStatus', 'Scanning…');
  $('#urlInput').value = url;
  const progress = getUrlProgress();
  progress.reset();

  const phases = {};
  try {
    const r = await fetch('/api/scan/url', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url }),
    });

    // non-streaming error (e.g. invalid URL) — plain JSON body
    if (!r.ok) {
      const data = await r.json().catch(() => ({}));
      throw new Error(data.error || `Server error ${r.status}`);
    }

    const reader = r.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    let doneEvent = null;

    const handleLine = (line) => {
      if (!line) return;
      let ev;
      try {
        ev = JSON.parse(line);
      } catch {
        return;
      }
      switch (ev.phase) {
        case 'start':
          break;
        case 'trace':
          phases.trace = ev.trace;
          progress.reach('engines');
          break;
        case 'engines':
          phases.engines = ev.engines;
          progress.reach('page');
          break;
        case 'page':
          phases.security = ev.security;
          progress.reach('ai');
          break;
        case 'ai':
          phases.ai = ev.ai;
          break;
        case 'done':
          doneEvent = ev;
          break;
        case 'error':
          throw new Error(ev.error || 'Scan failed');
      }
    };

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let idx;
      while ((idx = buffer.indexOf('\n')) >= 0) {
        handleLine(buffer.slice(0, idx).trim());
        buffer = buffer.slice(idx + 1);
      }
    }
    handleLine(buffer.trim());

    if (!phases.trace) throw new Error('Scan failed — no response from server');
    const report = {
      url: (doneEvent && doneEvent.url) || url,
      scannedAt: (doneEvent && doneEvent.scannedAt) || new Date().toISOString(),
      trace: phases.trace,
      engines: phases.engines || { error: 'Security engine scan failed' },
      security: phases.security || { error: 'Page security assessment unavailable' },
      ai: phases.ai || { error: 'AI verdict is not configured on this deployment' },
    };
    lastUrlReport = report;
    renderUrlResults(report);
    progress.finish(true);
    setStatus('#urlStatus', `Scan complete — traced ${report.trace.hopCount} hop${report.trace.hopCount === 1 ? '' : 's'}.`);
  } catch (err) {
    progress.fail('Failed');
    setStatus('#urlStatus', err.message, 'error');
  } finally {
    setBusy($('#urlScanBtn'), false);
  }
}

function renderUrlResults(data) {
  renderAi(data.ai);
  renderVerdict(data.engines);
  renderTargetSummary(data.trace);
  renderSecurity(data.security);
  const player = new TracePlayer(data.trace, $('#playerMount'));
  player.start();
  renderPathDiagram(data.trace);
  $('#hopCountLabel').textContent = `${data.trace.hopCount} hop${data.trace.hopCount === 1 ? '' : 's'}${data.trace.truncated ? ' (limit reached)' : ''}`;
  $('#urlResults').hidden = false;
  $('#urlResults').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

/* ---------------------------- AI verdict card ---------------------------- */

/* threat-type presentation (server sends a label already; this adds icons/subtext) */
const THREAT_PRESENTATION = {
  phishing: { icon: '🎣', cls: 'red', desc: 'A fake or spoofed page designed to steal credentials — do not enter any login, card, or account details.' },
  scam: { icon: '💰', cls: 'red', desc: 'Fraudulent offer or service — fake shops, prizes, or investments that take money and deliver nothing.' },
  malware: { icon: '☣️', cls: 'red', desc: 'The page distributes malware — opening it can infect your device. Do not visit, even out of curiosity.' },
  fake_download: { icon: '📥', cls: 'amber', desc: 'Misleading download — fake “update required” installers or bundled unwanted software. Don’t run anything from this page.' },
  adult_spam: { icon: '🚫', cls: 'amber', desc: 'Adult content or spam farm — aggressive ads, clickbait, or low-value content.' },
  counterfeit: { icon: '🏷️', cls: 'amber', desc: 'Counterfeit or unauthorized commerce — knock-off goods or illicit merchandise.' },
};

function renderAi(ai) {
  const body = $('#aiBody');
  const confChip = $('#aiConfidenceChip');
  confChip.hidden = true;

  if (!ai || ai.error) {
    body.innerHTML = `<p class="empty-note">AI verdict unavailable — ${esc(ai ? ai.error : 'not configured on this deployment')}.</p>`;
    return;
  }

  const map = {
    safe: { icon: '✔', cls: 'clean', title: 'Safe', sub: 'The AI layer found no credible signs of malicious activity for this link.' },
    caution: { icon: '⚠', cls: 'suspicious', title: 'Caution', sub: 'The AI layer found risk indicators for this link — proceed carefully.' },
    unsafe: { icon: '⛔', cls: 'malicious', title: 'Unsafe', sub: 'The AI layer found strong indicators that this link is malicious. Do not open it.' },
  };
  const v = map[ai.verdict] || map.caution;

  if (typeof ai.confidence === 'number') {
    confChip.textContent = `AI confidence ${Math.round(ai.confidence * 100)}%`;
    confChip.className = `chip ${ai.confidence >= 0.6 ? 'cyan' : ''}`;
    confChip.hidden = false;
  }

  // ---- threat-type banner (classified from the full report: engines, page, vulns) ----
  const t = THREAT_PRESENTATION[ai.threat];
  let threatBlock = '';
  if (t) {
    const conf = typeof ai.threatConfidence === 'number' ? ` <span class="mono">· ${Math.round(ai.threatConfidence * 100)}%</span>` : '';
    threatBlock = `
    <div class="threat-banner ${t.cls}">
      <div class="threat-icon" aria-hidden="true">${t.icon}</div>
      <div>
        <div class="threat-title">Detected: ${esc(ai.threatLabel || t.icon + ' ' + ai.threat)}${conf}</div>
        <div class="threat-desc">${esc(t.desc)}${ai.threatAdjusted ? ' · Threat type confirmed by cross-checking engine categories.' : ''}</div>
      </div>
    </div>`;
  } else if (ai.verdict === 'safe') {
    threatBlock = `<div class="threat-banner none"><div class="threat-icon" aria-hidden="true">🛡️</div><div><div class="threat-title">No specific threat type identified</div><div class="threat-desc">No phishing, scam, malware, or other threat pattern matched the evidence in this report.</div></div></div>`;
  }
  // alternate hypotheses the AI considered (small chips under the banner)
  const altThreats = (ai.threatProbabilities || []).filter((p) => p.type !== ai.threat && p.value >= 0.15);
  if (altThreats.length) {
    threatBlock += `<div class="tag-cloud" style="margin-top:8px">${altThreats
      .map((p) => `<span class="chip" title="alternative considered by the AI">also possible: ${esc(p.type.replace(/_/g, ' '))} ${Math.round(p.value * 100)}%</span>`)
      .join('')}</div>`;
  }

  const riskPct = ai.riskScore === null || ai.riskScore === undefined ? null : Math.round(ai.riskScore * 100);
  const riskMeter =
    riskPct === null
      ? ''
      : `
    <div class="section-label">Risk level — ${riskPct}%</div>
    <div class="risk-meter" role="img" aria-label="Risk level ${riskPct} percent">
      <i class="risk-marker" style="left:${riskPct}%"></i>
    </div>
    <div class="risk-scale"><span>minimal</span><span>low</span><span>moderate</span><span>high</span><span>severe</span></div>`;

  const factors = Array.isArray(ai.factors) ? ai.factors : [];
  const riskFactors = factors.filter((f) => f.value >= 0.35);
  const clearFactors = factors.filter((f) => f.value < 0.35);

  const factorsBlock = factors.length
    ? `
    <div class="section-label">AI risk assessment</div>
    ${
      riskFactors.length
        ? `<div class="factor-list">${riskFactors
            .map(
              (f) => `<div class="factor-row">
                <span class="chip ${f.value >= 0.6 ? 'red' : 'amber'}">${f.value >= 0.6 ? '⛔' : '⚠'} ${esc(f.name)}</span>
                <span class="factor-bar"><i style="width:${Math.round(f.value * 100)}%"></i></span>
                <span class="factor-val mono">${Math.round(f.value * 100)}%</span>
              </div>`
            )
            .join('')}</div>`
        : '<p class="empty-note">No risk indicators crossed the AI layer’s threshold.</p>'
    }
    ${
      clearFactors.length
        ? `<div class="tag-cloud" style="margin-top:10px">${clearFactors.map((f) => `<span class="chip green" title="no finding">✓ ${esc(f.name)}</span>`).join('')}</div>`
        : ''
    }`
    : '';

  body.innerHTML = `
    <div class="verdict-hero ${v.cls}">
      <div class="verdict-icon">${v.icon}</div>
      <div>
        <div class="verdict-title">${esc(v.title)}</div>
        <div class="verdict-sub">${esc(v.sub)}${ai.adjusted ? ' · Verdict raised after cross-checking engine results.' : ''}</div>
      </div>
    </div>
    ${threatBlock}
    ${riskMeter}
    ${factorsBlock}
    <p class="muted small" style="margin:14px 0 0">The AI verdict and threat classification are advisory layers over the scan report — always weigh them together with the engine results below.</p>
  `;
}

/* ---------------------------- verdict card ---------------------------- */

function renderVerdict(vt) {
  const body = $('#verdictBody');
  if (!vt || vt.error) {
    body.innerHTML = `<div class="notice amber"><strong>Security engines unavailable.</strong> ${esc(vt ? vt.error : 'no data')}</div>`;
    return;
  }

  const map = {
    clean: { icon: '✔', cls: 'clean', title: 'Clean', sub: 'No engine flagged this URL as malicious.' },
    suspicious: { icon: '⚠', cls: 'suspicious', title: 'Suspicious', sub: 'At least one engine flagged this URL — proceed with caution.' },
    malicious: { icon: '⛔', cls: 'malicious', title: 'Malicious', sub: 'Multiple engines flagged this URL as malicious.' },
    unknown: { icon: '?', cls: 'unknown', title: 'Unknown', sub: 'No verdict data available yet.' },
  };
  const v = map[vt.verdict] || map.unknown;
  const total = Object.values(vt.stats).reduce((a, b) => a + b, 0);
  const pct = (n) => (total ? Math.round((n / total) * 100) : 0);
  const rep = vt.reputation;
  const flagged = vt.engines.filter((e) => e.category === 'malicious' || e.category === 'suspicious');

  const catChips = [...new Set(Object.values(vt.categories || {}))]
    .slice(0, 8)
    .map((cat) => `<span class="chip">${esc(cat)}</span>`)
    .join(' ');

  body.innerHTML = `
    <div class="verdict-hero ${v.cls}">
      <div class="verdict-icon">${v.icon}</div>
      <div>
        <div class="verdict-title">${esc(v.title)}</div>
        <div class="verdict-sub">${esc(v.sub)}${vt.submitted ? ' · URL was just submitted for analysis — results may still be partial.' : ''}</div>
      </div>
    </div>
    <div class="stats-row">
      <div class="stat-box mal"><b>${vt.stats.malicious}</b><span>malicious</span></div>
      <div class="stat-box sus"><b>${vt.stats.suspicious}</b><span>suspicious</span></div>
      <div class="stat-box ok"><b>${vt.stats.harmless}</b><span>harmless</span></div>
      <div class="stat-box na"><b>${vt.stats.undetected}</b><span>undetected</span></div>
      <div class="stat-box na"><b>${vt.stats.timeout}</b><span>timeout</span></div>
    </div>
    <div class="stack-bar" title="engine verdicts">
      <i style="width:${pct(vt.stats.malicious)}%;background:#f87171" title="malicious"></i>
      <i style="width:${pct(vt.stats.suspicious)}%;background:#fbbf24" title="suspicious"></i>
      <i style="width:${pct(vt.stats.harmless)}%;background:#34d399" title="harmless"></i>
      <i style="width:${pct(vt.stats.undetected + vt.stats.timeout)}%;background:rgba(255,255,255,.25)" title="undetected/timeout"></i>
    </div>
    <div class="reputation">
      Community reputation:
      <span class="rep-badge" style="color:${rep === null ? 'var(--text-2)' : rep < 0 ? 'var(--red)' : 'var(--green)'}">${rep === null ? 'n/a' : (rep > 0 ? '+' : '') + rep}</span>
      <span class="muted small">${vt.engines.length} engines reported</span>
    </div>
    ${catChips ? `<div class="tag-cloud" style="margin-bottom:12px">${catChips}</div>` : ''}
    <div class="section-label">Engine verdicts</div>
    <div class="engines-filter">
      <button class="f-btn active" data-f="all">All (${vt.engines.length})</button>
      <button class="f-btn" data-f="flag">Flagged (${flagged.length})</button>
    </div>
    <div class="engine-grid">
      ${vt.engines
        .map((e) => {
          const isFlag = e.category === 'malicious' || e.category === 'suspicious';
          const tip = `${e.engine}: ${e.result || e.category}`;
          return `<div class="engine-pill ${isFlag ? 'flag' : ''}" title="${esc(tip)}" data-flag="${isFlag ? 1 : 0}"><i class="dot"></i><span>${esc(e.engine)}</span></div>`;
        })
        .join('')}
    </div>
  `;

  $$('.f-btn', body).forEach((b) =>
    b.addEventListener('click', () => {
      $$('.f-btn', body).forEach((x) => x.classList.toggle('active', x === b));
      const showFlaggedOnly = b.dataset.f === 'flag';
      $$('.engine-pill', body).forEach((p) => {
        p.style.display = showFlaggedOnly && p.dataset.flag === '0' ? 'none' : '';
      });
    })
  );
}

/* ---------------------------- target summary ---------------------------- */

function renderTargetSummary(trace) {
  const body = $('#targetBody');
  if (!trace || trace.error) {
    body.innerHTML = `<div class="notice amber"><strong>Trace failed.</strong> ${esc(trace ? trace.error : 'no data')}</div>`;
    return;
  }
  const first = trace.hops[0] || {};
  const final = trace.hops[trace.hops.length - 1] || {};
  const redirectCount = Math.max(0, trace.hops.filter((h) => h.redirectTo).length);
  const servers = [...new Set(trace.hops.map((h) => h.server).filter(Boolean))].join(', ') || '—';
  const page = final.page || {};
  const rows = [
    ['Start URL', trace.startUrl],
    ['Redirect hops', `${redirectCount} (${trace.distinctHosts} host${trace.distinctHosts === 1 ? '' : 's'})`],
    ['Final URL', final.url || '—'],
    ['Final status', final.status ? `${final.status} ${final.statusText || ''}`.trim() : final.error || '—'],
    ['Resolved IP', first.ip || '—'],
    ['Servers', servers],
    ['Content type', final.contentType || '—'],
  ];
  if (trace.totalMs) rows.push(['Total time', `${trace.totalMs} ms`]);
  if (trace.privateDowngrade) rows.push(['⚠ TLS', 'HTTPS → HTTP downgrade detected in the chain']);
  if (trace.crossDomainHops > 0) rows.push(['Cross-domain redirects', String(trace.crossDomainHops)]);
  if (trace.usesIpHost) rows.push(['⚠ IP-address host', 'The chain navigates to a raw IP address']);
  if (trace.idnHomograph) rows.push(['⚠ Punycode host', 'IDN/punycode domain — possible homograph attack']);
  if (page.hasPasswordInput) rows.push(['⚠ Password form', 'Final page contains a password login form']);
  if (page.metaRefreshTarget) rows.push(['⚠ Client-side redirect', page.metaRefreshTarget]);
  body.innerHTML = `
    <dl class="meta-list">
      ${rows.map(([k, v]) => `<div class="meta-row"><dt>${esc(k)}</dt><dd class="mono">${esc(v)}</dd></div>`).join('')}
    </dl>
    ${trace.truncated ? '<div class="notice amber"><strong>Redirect limit reached.</strong> The chain was longer than the configured hop limit.</div>' : ''}
  `;
}

/* ---------------------------- page security card ---------------------------- */

const SEVERITY_META = {
  high: { icon: '⛔', chip: 'red', label: 'High' },
  medium: { icon: '⚠', chip: 'amber', label: 'Medium' },
  low: { icon: '•', chip: '', label: 'Low' },
  info: { icon: '·', chip: '', label: 'Info' },
};

function renderSecurity(s) {
  const body = $('#securityBody');
  const srcChip = $('#secSourceChip');
  srcChip.hidden = true;

  if (!s || (!s.available && s.error)) {
    body.innerHTML = `<div class="notice amber"><strong>Page security assessment unavailable.</strong> ${esc(s ? s.error : 'no data')}</div>`;
    return;
  }

  if (srcChip) {
    srcChip.textContent = s.source === 'tracer' ? 'tracer capture' : 'live page fetch';
    srcChip.hidden = false;
  }

  // when the primary fetcher failed but the tracer's own capture was analyzed anyway,
  // surface the fetcher error as a note above the (still real) results
  const fetcherNote = s.error ? `<div class="notice amber"><strong>Fallback used.</strong> ${esc(s.error)}</div>` : '';

  const gradeCls = s.score >= 85 ? 'green' : s.score >= 55 ? 'amber' : 'red';
  const stats = s.stats || {};

  const statChips = [];
  if (stats.headerChecksTotal) statChips.push(`${stats.headerChecksPassed}/${stats.headerChecksTotal} security headers`);
  if (stats.cookiesAnalyzed) statChips.push(`${stats.cookiesInsecure ? `${stats.cookiesInsecure} insecure of ` : ''}${stats.cookiesAnalyzed} cookie${stats.cookiesAnalyzed === 1 ? '' : 's'}`);
  if (stats.mixedContentActive) statChips.push(`${stats.mixedContentActive} active mixed content`);
  if (stats.mixedContentPassive) statChips.push(`${stats.mixedContentPassive} passive mixed content`);
  if (stats.passwordFormOverHttp) statChips.push('password form over HTTP');
  if (stats.externalFormAction) statChips.push('external form target');
  if (stats.libraries && stats.libraries.length) statChips.push(`stack: ${stats.libraries.join(', ')}`);
  if (!s.https) statChips.push('no HTTPS');

  const findingsBlock = (s.findings || []).length
    ? s.findings
        .map((f) => {
          const meta = SEVERITY_META[f.severity] || SEVERITY_META.info;
          return `<div class="finding severity-${esc(f.severity)}">
            <span class="chip ${meta.chip}">${meta.icon} ${meta.label}</span>
            <div class="finding-text">
              <div class="finding-title">${esc(f.title)}</div>
              <div class="finding-detail">${esc(f.detail)}</div>
            </div>
          </div>`;
        })
        .join('')
    : '<p class="empty-note">No issues detected — the page passed every passive security check. A missing check would have flagged weak headers, insecure cookies, mixed content, or outdated software.</p>';

  body.innerHTML = `
    ${fetcherNote}
    <div class="sec-hero">
      <div class="sec-grade ${gradeCls}"><b>${esc(s.grade)}</b><span>${s.score}/100</span></div>
      <div class="sec-legend">
        <div class="sec-legend-row">
          <span class="chip red">⛔ ${s.counts.high} high</span>
          <span class="chip amber">⚠ ${s.counts.medium} medium</span>
          <span class="chip">${s.counts.low} low</span>
        </div>
        <div class="muted small">${statChips.length ? statChips.map((c) => esc(c)).join(' · ') : 'No security signals collected.'}</div>
      </div>
    </div>
    <div class="sec-bar" title="security score">
      <i style="width:${s.score}%;background:${s.score >= 85 ? '#34d399' : s.score >= 55 ? '#fbbf24' : '#f87171'}"></i>
    </div>
    <div class="section-label">Findings</div>
    ${findingsBlock}
  `;
}

/* ---------------------------- path diagram ---------------------------- */

function statusChip(h) {
  if (h.error) return `<span class="chip red">${esc(h.error)}</span>`;
  const s = h.status;
  const cls = s >= 500 ? 'red' : s >= 400 ? 'red' : s >= 300 ? 'cyan' : s >= 200 ? 'green' : 'amber';
  return `<span class="chip ${cls}">${s} ${esc(h.statusText || '')}</span>`;
}

function renderPathDiagram(trace) {
  const el = $('#pathDiagram');
  if (!trace || trace.error) {
    el.innerHTML = `<p class="empty-note">Path tracing unavailable: ${esc(trace.error)}</p>`;
    return;
  }
  el.innerHTML = `<div class="path-list">${trace.hops
    .map((h, i) => {
      const isLast = i === trace.hops.length - 1 && !h.redirectTo;
      const secureChip = `<span class="chip ${h.secure ? 'green' : 'amber'}">${h.secure ? '🔒 https' : '⚠ http'}</span>`;
      const extra = [];
      if (h.isIpHost) extra.push('<span class="chip amber">IP host</span>');
      if (h.page && h.page.hasPasswordInput) extra.push('<span class="chip red">password form</span>');
      if (h.page && h.page.metaRefreshTarget) extra.push('<span class="chip amber">meta-refresh</span>');
      return `
      <div class="path-node">
        <div class="path-rail">
          <div class="path-dot ${i === 0 ? 'first' : isLast ? 'last' : h.error ? 'err' : ''}">${i === 0 ? '▶' : isLast ? '✓' : h.error ? '✕' : i}</div>
          ${isLast ? '' : '<div class="path-line"></div>'}
        </div>
        <div class="path-body">
          <div class="path-url">${esc(h.url)}</div>
          <div class="path-status">${statusChip(h)} ${secureChip} ${h.server ? `<span class="chip">${esc(h.server)}</span>` : ''} ${h.ms ? `<span class="chip">${h.ms} ms</span>` : ''} ${extra.join('')}</div>
        </div>
      </div>`;
    })
    .join('')}</div>
    ${trace.truncated ? '<div class="notice amber" style="margin-top:8px"><strong>Hop limit reached</strong> — chain truncated.</div>' : ''}`;
}

/* ================================================================== *
 *  ANIMATED BROWSER PLAYER
 * ================================================================== */

class TracePlayer {
  constructor(trace, mount) {
    this.trace = trace;
    this.mount = mount;
    this.hops = (trace && trace.hops) || [];
    this.index = -1;
    this.runId = 0;
    this.playing = false;
    this.speed = 1;
    this._justJumped = false;
    this.build();
  }

  build() {
    this.mount.innerHTML = `
      <div class="player" tabindex="0">
        <div class="browser-top">
          <div class="lights"><i></i><i></i><i></i></div>
          <div class="browser-nav">
            <i class="${this.index > 0 ? '' : 'off'}">◀</i><i class="off">▶</i>
          </div>
          <div class="browser-url">
            <span class="lock">🔒</span>
            <span class="url-text"></span>
            <span class="caret" hidden></span>
          </div>
        </div>
        <div class="browser-progress"><b></b></div>
        <div class="browser-viewport"></div>
        <div class="browser-status">
          <span class="status-msg">Ready — press play</span>
          <span class="status-net"></span>
        </div>
        <div class="player-controls">
          <button class="pc-btn primary" data-act="play" title="Play / pause">▶ Play</button>
          <button class="pc-btn" data-act="prev" title="Previous hop">◀◀</button>
          <button class="pc-btn" data-act="next" title="Next hop">▶▶</button>
          <button class="pc-btn" data-act="replay" title="Replay from start">↺</button>
          <select class="speed-select" title="Playback speed" aria-label="Playback speed">
            <option value="0.5">0.5×</option>
            <option value="1" selected>1×</option>
            <option value="2">2×</option>
            <option value="4">4×</option>
          </select>
          <div class="timeline"></div>
        </div>
      </div>`;

    this.root = $('.player', this.mount);
    this.urlText = $('.url-text', this.root);
    this.caret = $('.caret', this.root);
    this.lock = $('.lock', this.root);
    this.progress = $('.browser-progress b', this.root);
    this.viewport = $('.browser-viewport', this.root);
    this.statusMsg = $('.status-msg', this.root);
    this.statusNet = $('.status-net', this.root);
    this.playBtn = $('[data-act="play"]', this.root);
    this.timeline = $('.timeline', this.root);

    this.timeline.innerHTML = this.hops
      .map((h, i) => {
        let cls = '';
        if (h.error) cls = 'error';
        else if (h.status >= 400) cls = 'red';
        else if (h.status >= 300) cls = 'amber';
        return `<button class="tl-dot ${cls}" data-i="${i}" title="Hop ${i + 1}: ${esc(h.url)}"></button>`;
      })
      .join('');

    $$('.tl-dot', this.timeline).forEach((d) => d.addEventListener('click', () => this.jumpTo(+d.dataset.i)));
    this.playBtn.addEventListener('click', () => (this.playing ? this.pause() : this.play()));
    $('[data-act="prev"]', this.root).addEventListener('click', () => this.jumpTo(Math.max(0, this.index - 1)));
    $('[data-act="next"]', this.root).addEventListener('click', () => this.jumpTo(Math.min(this.hops.length - 1, this.index + 1)));
    $('[data-act="replay"]', this.root).addEventListener('click', () => {
      this.index = -1;
      this.play();
    });
    $('.speed-select', this.root).addEventListener('change', (e) => {
      this.speed = parseFloat(e.target.value) || 1;
    });
  }

  updateTimeline() {
    $$('.tl-dot', this.timeline).forEach((d, i) => {
      d.classList.toggle('current', i === this.index);
      d.classList.toggle('done', i < this.index);
    });
  }

  setProgress(pct) {
    this.progress.style.width = `${Math.max(0, Math.min(100, pct))}%`;
  }

  setStatus(msg, net, ok) {
    this.statusMsg.textContent = msg || '';
    this.statusMsg.className = `status-msg ${ok ? 'ok' : ''}`;
    this.statusNet.textContent = net || '';
  }

  setUrlbar(text) {
    this.urlText.textContent = text;
    this.lock.textContent = '🔒';
    this.lock.classList.remove('insecure');
    if (text.startsWith('http://')) {
      this.lock.textContent = '⚠';
      this.lock.classList.add('insecure');
    }
  }

  static hopSlide(h, i, hops) {
    const meta = [];
    if (h.host) meta.push(`<span class="chip cyan">${esc(h.host)}</span>`);
    if (h.ip) meta.push(`<span class="chip">IP ${esc(h.ip)}</span>`);
    if (h.server) meta.push(`<span class="chip">${esc(h.server)}</span>`);
    if (h.contentType) meta.push(`<span class="chip">${esc(h.contentType)}</span>`);
    if (h.ms) meta.push(`<span class="chip">${h.ms} ms</span>`);
    if (h.secure === false) meta.push('<span class="chip amber">⚠ insecure (http)</span>');
    if (h.isIpHost) meta.push('<span class="chip amber">raw IP address host</span>');
    if (h.page && h.page.hasPasswordInput) meta.push('<span class="chip red">password login form</span>');
    if (h.page && h.page.metaRefreshTarget) meta.push('<span class="chip amber">client-side redirect (meta-refresh)</span>');

    if (h.error) {
      return `
        <div class="hop-slide">
          <div class="hop-head">
            <span class="hop-code err">✕</span>
            <div><div class="hop-title">Connection failed</div><div class="hop-sub">Hop ${i + 1} of ${hops.length}</div></div>
          </div>
          <div class="hop-box"><div class="label">Requested URL</div><div class="hop-url-line">${esc(h.url)}</div></div>
          <div class="notice red" style="margin:0">${esc(h.error)}</div>
        </div>`;
    }

    if (h.redirectTo) {
      return `
        <div class="hop-slide">
          <div class="hop-head">
            <span class="hop-code s3">${h.status}</span>
            <div><div class="hop-title">${esc(h.statusText || 'Redirect')} — server responded with a redirect</div><div class="hop-sub">Hop ${i + 1} of ${hops.length} · following Location header…</div></div>
          </div>
          <div class="hop-box"><div class="label">Requested</div><div class="hop-url-line">${esc(h.url)}</div></div>
          <div class="redirect-arrow"><span class="tag">→ redirect</span><span class="line"></span><span class="tag">↓</span></div>
          <div class="hop-box"><div class="label">Location</div><div class="hop-url-line">${esc(h.redirectTo)}</div></div>
          <div class="hop-meta">${meta.join('')}</div>
        </div>`;
    }

    const p = h.page || {};
    const fav = p.favicon
      ? `<img src="${esc(p.favicon)}" alt="" data-fallback="${esc((h.host || '?')[0] || '?').toUpperCase()}" />`
      : esc((h.host || '?')[0] || '?').toUpperCase();
    const pageBlock = h.page
      ? `
        <div class="hop-box">
          <div class="page-preview">
            <div class="page-fav">${fav}</div>
            <div style="min-width:0">
              <p class="page-title">${esc(p.title || h.url)}</p>
              ${p.description ? `<p class="page-desc">${esc(truncateMiddle(p.description, 220))}</p>` : ''}
            </div>
          </div>
        </div>`
      : `<div class="hop-box"><div class="label">Content</div><div class="hop-url-line">${
          h.contentType ? `Non-HTML content (${esc(h.contentType)}) — no page preview.` : 'No readable page content.'
        }</div></div>`;

    return `
      <div class="hop-slide">
        <div class="hop-head">
          <span class="hop-code ${h.status >= 500 ? 's5' : h.status >= 400 ? 's4' : 's2'}">${h.status}</span>
          <div><div class="hop-title">${esc(h.statusText || 'OK')} — final destination</div><div class="hop-sub">Hop ${i + 1} of ${hops.length} · page loaded</div></div>
        </div>
        <div class="hop-box"><div class="label">Final URL</div><div class="hop-url-line">${esc(h.url)}</div></div>
        ${pageBlock}
        <div class="hop-meta">${meta.join('')}</div>
      </div>`;
  }

  /* wire CSP-safe fallbacks for favicon images inside a hop slide */
  wireSlideImages() {
    $$('img[data-fallback]', this.viewport).forEach((img) => {
      if (img.complete && img.naturalWidth === 0) {
        img.parentNode.textContent = img.dataset.fallback || '?';
      } else {
        img.addEventListener('error', () => {
          img.parentNode.textContent = img.dataset.fallback || '?';
        });
      }
    });
  }

  renderHop(i) {
    if (!this.hops.length) return;
    const h = this.hops[i];
    this.index = i;
    this.setUrlbar(h.url);
    this.viewport.innerHTML = TracePlayer.hopSlide(h, i, this.hops);
    this.wireSlideImages();
    this.setProgress(100);
    this.updateTimeline();
    if (h.error) this.setStatus(`Connection failed: ${h.error}`, '', false);
    else if (h.redirectTo) this.setStatus(`Redirecting to ${truncateMiddle(h.redirectTo, 50)}…`, `${h.status} ${h.statusText || ''}`);
    else this.setStatus('Done', `${h.status} ${h.statusText || 'OK'} · loaded`, true);
  }

  async typewrite(text, ms, token) {
    const total = Math.max(250, ms);
    const step = Math.max(1, Math.ceil(text.length / (total / 16)));
    this.caret.hidden = false;
    for (let i = 0; i <= text.length; i += step) {
      if (this.runId !== token) return;
      this.urlText.textContent = text.slice(0, i);
      await sleep(16);
    }
    if (this.runId !== token) return;
    this.urlText.textContent = text;
    this.caret.hidden = true;
  }

  async animateHop(i, token) {
    const h = this.hops[i];
    this.index = i;
    this.updateTimeline();
    this.viewport.innerHTML = '';
    this.setProgress(0);
    this.setStatus(`Connecting to ${h.host}${h.ip ? ` (${h.ip})` : ''}…`, h.secure ? '🔒 TLS' : '⚠ no TLS');

    await this.typewrite(h.url, 900 / this.speed, token);
    if (this.runId !== token) return;

    const t0 = performance.now();
    const dur = 700 / this.speed;
    await new Promise((resolve) => {
      const tick = () => {
        if (this.runId !== token) return resolve();
        const p = Math.min(100, ((performance.now() - t0) / dur) * 100);
        this.setProgress(p);
        if (p < 100) requestAnimationFrame(tick);
        else resolve();
      };
      requestAnimationFrame(tick);
    });
    if (this.runId !== token) return;

    this.viewport.innerHTML = TracePlayer.hopSlide(h, i, this.hops);
    this.wireSlideImages();
    if (h.error) this.setStatus(`Connection failed: ${h.error}`, '');
    else if (h.redirectTo) this.setStatus(`Redirecting to ${truncateMiddle(h.redirectTo, 50)}…`, `${h.status} ${h.statusText || ''}`);
    else this.setStatus('Done', `${h.status} ${h.statusText || 'OK'} · loaded`, true);

    await sleep((h.redirectTo ? 1300 : 700) / this.speed);
  }

  start() {
    if (this.hops.length === 0) {
      this.mount.innerHTML = '<div class="notice amber"><strong>No hops traced.</strong> ' + esc(this.trace.error || 'The trace returned nothing.') + '</div>';
      return;
    }
    this.renderHop(0);
  }

  setPlaying(playing) {
    this.playing = playing;
    this.playBtn.innerHTML = playing ? '❚❚ Pause' : '▶ Play';
  }

  async play() {
    const token = ++this.runId;
    this.setPlaying(true);
    let start = this.index < 0 ? 0 : this._justJumped ? this.index + 1 : this.index;
    this._justJumped = false;
    if (start >= this.hops.length) {
      start = 0;
      this.index = -1;
    }
    for (let i = start; i < this.hops.length; i++) {
      if (this.runId !== token) return;
      await this.animateHop(i, token);
      if (this.runId !== token) return;
    }
    this.setPlaying(false);
    this.setStatus(`Done — ${this.hops.length} hop${this.hops.length === 1 ? '' : 's'} replayed`, '', true);
  }

  pause() {
    this.runId++;
    this.setPlaying(false);
    this.setStatus('Paused');
  }

  jumpTo(i) {
    this.runId++;
    this.setPlaying(false);
    this._justJumped = true;
    this.renderHop(i);
  }
}

/* ================================================================== *
 *  IMAGE SCANNER
 * ================================================================== */

const dz = $('#dropzone');
const fileInput = $('#fileInput');
let currentFile = null;

dz.addEventListener('click', () => fileInput.click());
dz.addEventListener('keydown', (e) => {
  if (e.key === 'Enter' || e.key === ' ') {
    e.preventDefault();
    fileInput.click();
  }
});
['dragenter', 'dragover'].forEach((ev) => dz.addEventListener(ev, (e) => {
  e.preventDefault();
  dz.classList.add('dragover');
}));
['dragleave', 'drop'].forEach((ev) => dz.addEventListener(ev, (e) => {
  e.preventDefault();
  dz.classList.remove('dragover');
}));
dz.addEventListener('drop', (e) => {
  const f = e.dataTransfer.files && e.dataTransfer.files[0];
  if (f) acceptFile(f);
});
fileInput.addEventListener('change', () => {
  if (fileInput.files[0]) acceptFile(fileInput.files[0]);
});

function acceptFile(f) {
  if (!f.type.startsWith('image/')) {
    setStatus('#imageStatus', `"${f.name}" is not an image.`, 'error');
    return;
  }
  if (f.size > CONFIG.maxUploadMb * 1024 * 1024) {
    setStatus('#imageStatus', `Image is ${(f.size / 1048576).toFixed(1)} MB — limit is ${CONFIG.maxUploadMb} MB.`, 'error');
    return;
  }
  currentFile = f;
  const reader = new FileReader();
  reader.onload = () => {
    imageDataUrl = reader.result;
    $('#imageUrlInput').value = '';
    renderDropzonePreview(f);
    $('#imageScanBtn').disabled = false;
    setStatus('#imageStatus', `Loaded ${f.name} — ready to analyze.`);
  };
  reader.onerror = () => setStatus('#imageStatus', 'Could not read the file.', 'error');
  reader.readAsDataURL(f);
}

function renderDropzonePreview(f) {
  dz.innerHTML = `
    <div class="dz-preview">
      <img src="${imageDataUrl}" alt="Selected image preview" />
      <div class="dz-preview-meta">
        <span class="chip">${f.name.length > 28 ? esc(f.name.slice(0, 25)) + '…' : esc(f.name)}</span>
        <span class="chip cyan">${(f.size / 1024).toFixed(0)} KB</span>
        <span class="chip">${esc(f.type)}</span>
      </div>
      <div><span class="chip" style="cursor:pointer">↻ Choose a different image</span></div>
    </div>`;
}

const urlInput = $('#imageUrlInput');
urlInput.addEventListener('input', () => {
  $('#imageScanBtn').disabled = !(urlInput.value.trim() || imageDataUrl);
});
$('#imageScanBtn').addEventListener('click', scanImage);

async function scanImage() {
  const imageUrl = urlInput.value.trim();
  const useUrl = /^https?:\/\//i.test(imageUrl) || (!imageDataUrl && imageUrl);
  if (!useUrl && !imageDataUrl) {
    urlInput.focus();
    return;
  }
  setBusy($('#imageScanBtn'), true, 'Analyzing…');
  $('#imageResults').hidden = true;
  setStatus('#imageStatus', 'Running image analysis and web-presence search…');

  try {
    const r = await fetch('/api/scan/image', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ image: useUrl ? imageUrl : imageDataUrl }),
    });
    const data = await r.json();
    if (!r.ok) throw new Error(data.error || `Server error ${r.status}`);
    lastImageReport = data;
    renderImageResults(data, useUrl ? imageUrl : imageDataUrl);
    setStatus('#imageStatus', 'Image analysis complete.');
  } catch (err) {
    setStatus('#imageStatus', err.message, 'error');
  } finally {
    setBusy($('#imageScanBtn'), false);
  }
}

function renderImageResults(data, imgSrc) {
  /* preview card */
  $('#imagePreviewBody').innerHTML = `
    <div class="image-preview-box">
      <img src="${esc(imgSrc)}" alt="Analyzed image" />
      <div class="dz-preview-meta" style="margin-top:12px">
        <span class="chip cyan">${(data.image.bytes / 1024).toFixed(0)} KB</span>
        <span class="chip">${esc(data.image.mime || 'image')}</span>
        ${data.image.sourceUrl ? `<span class="chip">remote</span>` : ''}
      </div>
    </div>`;

  renderAnalysis(data.analysis);
  renderImageWeb(data.web);
  $('#imageResults').hidden = false;
  $('#imageResults').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

/* ---------------------------- analysis card ---------------------------- */

/* model-attribution labels (generic — no provider names) */
const MODEL_LABELS = {
  primary: { label: 'Model 1', short: 'M1', title: 'Primary AI model — strong general analysis' },
  secondary: { label: 'Model 2', short: 'M2', title: 'Secondary AI model — strong multilingual/Sinhala transcription' },
};

function renderAnalysis(ps) {
  const body = $('#analysisBody');
  if (!ps || ps.error) {
    body.innerHTML = `<div class="notice amber"><strong>Image analysis unavailable.</strong> ${esc(ps ? ps.error : 'no data')}</div>`;
    return;
  }

  const rating = String(ps.safety.rating || 'unknown').toLowerCase();
  const badge = { safe: '✔ Safe', suspicious: '⚠ Suspicious', unsafe: '⛔ Unsafe' }[rating] || '? Unknown';

  // ---- dual-model status strip ----
  const models = ps.models || {};
  const dual = models.primary || models.secondary;
  let modelsStrip = '';
  if (dual) {
    const chipFor = (key) => {
      const m = MODEL_LABELS[key];
      const status = models[key];
      if (!status) return '';
      if (status === 'ok') return `<span class="chip green" title="${esc(m.title)}">✓ ${esc(m.label)}</span>`;
      // "skipped" = not configured; anything else = an error message
      if (status === 'skipped') return `<span class="chip" title="${esc(m.title)}">○ ${esc(m.label)} not configured</span>`;
      return `<span class="chip amber" title="${esc(status)}">⚠ ${esc(m.label)} failed</span>`;
    };
    modelsStrip = `<div class="model-strip">${chipFor('primary')}${chipFor('secondary')}${
      ps.sinhalaDetected ? `<span class="chip cyan" title="Sinhala script detected — transcriptions favor the stronger multilingual model">සිංහල Sinhala detected</span>` : ''
    }</div>`;
  }

  // ---- OCR list with per-entry source attribution ----
  const ocrMeta = (t) => {
    const bits = [];
    if (t.confirmed) bits.push(`<span class="chip green" title="both models read this text">✓ both</span>`);
    if (t.source === 'secondary') bits.push(`<span class="chip cyan" title="transcribed by the multilingual model">${esc(MODEL_LABELS.secondary.short)}</span>`);
    if (t.source === 'primary' && !t.confirmed) bits.push(`<span class="chip" title="transcribed by the primary model">${esc(MODEL_LABELS.primary.short)}</span>`);
    if (t.location || t.notes) bits.push(`<span class="ocr-loc">${esc([t.location, t.notes].filter(Boolean).join(' · '))}</span>`);
    return bits.length ? `<div class="ocr-meta">${bits.join(' ')}</div>` : '';
  };

  body.innerHTML = `
    ${modelsStrip}
    <div class="safety-box ${esc(rating)}">
      <div class="safety-head"><span>${badge}</span><span class="chip ${rating === 'safe' ? 'green' : rating === 'unknown' ? '' : 'red'}">content check${dual && models.primary === 'ok' && models.secondary === 'ok' ? ' · both models' : ''}</span></div>
      ${ps.safety.notes ? `<div class="safety-notes">${esc(ps.safety.notes)}</div>` : ''}
      ${
        Object.keys(ps.safety.categories).length
          ? `<div class="safety-cats">${Object.entries(ps.safety.categories)
              .map(([k, v]) => `<div class="safety-cat"><b>${esc(k)}:</b><span>${esc(String(v))}</span></div>`)
              .join('')}</div>`
          : ''
      }
    </div>
    <div class="section-label">Scene description${ps.descriptionSecondary ? ' — primary model' : ''}</div>
    <p style="margin:0;font-size:0.9rem">${esc(ps.description || '—')}</p>
    ${
      ps.descriptionSecondary
        ? `<details class="secondary-desc"><summary>Scene description — second model</summary><p style="margin:8px 0 0;font-size:0.88rem">${esc(ps.descriptionSecondary)}</p></details>`
        : ''
    }
    ${
      ps.ocr.length
        ? `<div class="section-label">Extracted text (OCR) — ${ps.ocr.length} item${ps.ocr.length === 1 ? '' : 's'}${dual ? ' · merged from both models' : ''}</div>
           ${ps.ocr
             .map((t) => `<div class="ocr-item"><div class="ocr-text">${esc(t.content)}</div>${ocrMeta(t)}</div>`)
             .join('')}`
        : '<div class="section-label">Extracted text (OCR)</div><p class="empty-note">No visible text detected.</p>'
    }
    ${
      ps.tags.length
        ? `<div class="section-label">Objects &amp; tags${dual ? ' · merged' : ''}</div><div class="tag-cloud">${ps.tags.map((t) => `<span class="chip cyan">${esc(t)}</span>`).join('')}</div>`
        : ''
    }
  `;
}

/* ---------------------------- web presence card ---------------------------- */

function renderImageWeb(w) {
  const body = $('#visionBody');
  if (w && w.error) {
    const msg = w.error;
    const inner = /^reverse-image search|^web[- ]presence search|^web search/i.test(msg) ? esc(msg) : `<strong>Reverse-image search unavailable.</strong> ${esc(msg)}`;
    body.innerHTML = `<div class="notice amber">${inner}</div>`;
    return;
  }
  if (!w || !w.available) {
    body.innerHTML = '<div class="notice amber"><strong>Reverse-image search unavailable.</strong> Not configured on this deployment.</div>';
    return;
  }

  const matches = w.exactMatches || [];
  if (!matches.length) {
    body.innerHTML = '<p class="empty-note">No pages found using this image — it may be rare or original content.</p>';
    return;
  }

  const shown = matches.slice(0, 20);
  const hiddenCount = matches.length - shown.length;
  body.innerHTML = `
    <p class="muted small" style="margin:0 0 12px">
      <strong class="mono" style="color:var(--cyan)">${w.matchCount || matches.length}</strong> page${(w.matchCount || matches.length) === 1 ? '' : 's'} use this image${hiddenCount > 0 ? ` — showing the first ${shown.length}` : ''}:
    </p>
    ${shown
      .map(
        (m) => `<a class="page-hit" href="${esc(m.link || '#')}" target="_blank" rel="noopener noreferrer">
          <img src="https://icons.duckduckgo.com/ip3/${esc(m.domain || hostOf(m.link))}.ico" alt="" data-hide-on-error="1" />
          <div class="ph-text">
            <div class="ph-title">${esc(m.title || m.link || 'Match')}</div>
            <div class="ph-url">${esc(m.domain || m.source || m.link)}</div>
            ${m.date || m.imageSize ? `<div class="web-desc">${esc([m.date, m.imageSize].filter(Boolean).join(' · '))}</div>` : ''}
          </div>
        </a>`
      )
      .join('')}
  `;

  // CSP-safe favicon fallback
  $$('img[data-hide-on-error]', body).forEach((img) => {
    const hide = () => (img.style.display = 'none');
    if (img.complete && img.naturalWidth === 0) hide();
    else img.addEventListener('error', hide);
  });
}

/* ---------------------------- export buttons ---------------------------- */

async function copyJson(data, btn) {
  try {
    await navigator.clipboard.writeText(JSON.stringify(data, null, 2));
    const old = btn.textContent;
    btn.textContent = '✓ Copied';
    setTimeout(() => (btn.textContent = old), 1600);
  } catch {
    btn.textContent = '✕ Clipboard blocked';
  }
}
$('#urlExportBtn').addEventListener('click', (e) => lastUrlReport && copyJson(lastUrlReport, e.target));
$('#imageExportBtn').addEventListener('click', (e) => lastImageReport && copyJson(lastImageReport, e.target));
