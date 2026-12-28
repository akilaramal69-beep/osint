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

let CONFIG = { aiVerdict: false, securityEngines: false, imageAnalysis: true, webSearch: false, lensUpload: false, maxUploadMb: 15, maxHops: 10 };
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
  if (!CONFIG.securityEngines || !CONFIG.aiVerdict || !CONFIG.webSearch) $('#urlLimitedWarning').hidden = false;
  if (!CONFIG.webSearch) $('#imageKeyWarning').hidden = false;
  $('#dzHint').textContent = CONFIG.webSearch
    ? `PNG · JPG · WebP · GIF · up to ${CONFIG.maxUploadMb} MB — reverse-image search${CONFIG.lensUpload ? ' included' : ' works best when you paste a public image URL'} below`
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

async function scanUrl() {
  const url = $('#urlInput').value.trim();
  if (!url) {
    $('#urlInput').focus();
    return;
  }
  setBusy($('#urlScanBtn'), true, 'Scanning…');
  $('#urlResults').hidden = true;
  setStatus('#urlStatus', 'Scanning security engines, tracing the link path like a browser, and forming the AI verdict…');
  $('#urlInput').value = url;

  try {
    const r = await fetch('/api/scan/url', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url }),
    });
    const data = await r.json();
    if (!r.ok) throw new Error(data.error || `Server error ${r.status}`);
    lastUrlReport = data;
    renderUrlResults(data);
    setStatus('#urlStatus', `Scan complete — traced ${data.trace.hopCount} hop${data.trace.hopCount === 1 ? '' : 's'}.`);
  } catch (err) {
    setStatus('#urlStatus', err.message, 'error');
  } finally {
    setBusy($('#urlScanBtn'), false);
  }
}

function renderUrlResults(data) {
  renderAi(data.ai);
  renderVerdict(data.engines);
  renderTargetSummary(data.trace);
  renderWebResults(data.web);
  const player = new TracePlayer(data.trace, $('#playerMount'));
  player.start();
  renderPathDiagram(data.trace);
  $('#hopCountLabel').textContent = `${data.trace.hopCount} hop${data.trace.hopCount === 1 ? '' : 's'}${data.trace.truncated ? ' (limit reached)' : ''}`;
  $('#urlResults').hidden = false;
  $('#urlResults').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

/* ---------------------------- AI verdict card ---------------------------- */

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
    ${riskMeter}
    ${factorsBlock}
    <p class="muted small" style="margin:14px 0 0">The AI verdict is an advisory layer over the scan report — always weigh it together with the engine results below.</p>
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

/* ---------------------------- web results (what the web says) ---------------------------- */

function renderWebResults(w) {
  const body = $('#webResultsBody');
  const countLabel = $('#webResultsCount');
  countLabel.textContent = '';

  if (!w || w.error) {
    body.innerHTML = `<div class="notice amber"><strong>Web results unavailable.</strong> ${esc(w ? w.error : 'no data')}</div>`;
    return;
  }
  if (!w.results || !w.results.length) {
    body.innerHTML = '<p class="empty-note">No web results found for this domain.</p>';
    return;
  }
  countLabel.textContent = `${w.resultCount || w.results.length} results`;
  body.innerHTML = w.results
    .map(
      (r) => `<a class="web-hit" href="${esc(r.link)}" target="_blank" rel="noopener noreferrer">
        <span class="web-rank">${r.rank || '·'}</span>
        <span class="ph-text">
          <span class="ph-title">${esc(r.title || r.link)}</span>
          <span class="web-src">${esc(r.source || hostOf(r.link))}</span>
          ${r.description ? `<span class="web-desc">${esc(truncateMiddle(r.description, 180))}</span>` : ''}
        </span>
      </a>`
    )
    .join('');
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

function renderAnalysis(ps) {
  const body = $('#analysisBody');
  if (!ps || ps.error) {
    body.innerHTML = `<div class="notice amber"><strong>Image analysis unavailable.</strong> ${esc(ps ? ps.error : 'no data')}</div>`;
    return;
  }

  const rating = String(ps.safety.rating || 'unknown').toLowerCase();
  const badge = { safe: '✔ Safe', suspicious: '⚠ Suspicious', unsafe: '⛔ Unsafe' }[rating] || '? Unknown';

  body.innerHTML = `
    <div class="safety-box ${esc(rating)}">
      <div class="safety-head"><span>${badge}</span><span class="chip ${rating === 'safe' ? 'green' : rating === 'unknown' ? '' : 'red'}">content check</span></div>
      ${ps.safety.notes ? `<div class="safety-notes">${esc(ps.safety.notes)}</div>` : ''}
      ${
        Object.keys(ps.safety.categories).length
          ? `<div class="safety-cats">${Object.entries(ps.safety.categories)
              .map(([k, v]) => `<div class="safety-cat"><b>${esc(k)}:</b><span>${esc(String(v))}</span></div>`)
              .join('')}</div>`
          : ''
      }
    </div>
    <div class="section-label">Scene description</div>
    <p style="margin:0;font-size:0.9rem">${esc(ps.description || '—')}</p>
    ${
      ps.ocr.length
        ? `<div class="section-label">Extracted text (OCR) — ${ps.ocr.length} item${ps.ocr.length === 1 ? '' : 's'}</div>
           ${ps.ocr
             .map(
               (t) =>
                 `<div class="ocr-item"><div class="ocr-text">${esc(t.content)}</div>${
                   t.location || t.notes ? `<div class="ocr-meta">${esc([t.location, t.notes].filter(Boolean).join(' · '))}</div>` : ''
                 }</div>`
             )
             .join('')}`
        : '<div class="section-label">Extracted text (OCR)</div><p class="empty-note">No visible text detected.</p>'
    }
    ${
      ps.tags.length
        ? `<div class="section-label">Objects &amp; tags</div><div class="tag-cloud">${ps.tags.map((t) => `<span class="chip cyan">${esc(t)}</span>`).join('')}</div>`
        : ''
    }
  `;
}

/* ---------------------------- web presence card ---------------------------- */

function renderImageWeb(w) {
  const body = $('#visionBody');
  if (w && w.error) {
    const msg = w.error;
    const inner = /^web[- ]presence search|^web search/i.test(msg) ? esc(msg) : `<strong>Web-presence search unavailable.</strong> ${esc(msg)}`;
    body.innerHTML = `<div class="notice amber">${inner}</div>`;
    return;
  }
  if (!w || !w.available) {
    body.innerHTML = '<div class="notice amber"><strong>Web-presence search unavailable.</strong> Not configured on this deployment.</div>';
    return;
  }

  const exact = w.exactMatches || [];
  const visual = w.visualMatches || [];
  if (!exact.length && !visual.length) {
    body.innerHTML = '<p class="empty-note">No web references found for this image — it may be rare or original content.</p>';
    return;
  }

  const matchBlock = (matches) =>
    matches.length
      ? `<div class="lens-grid">${matches
          .map((m) => {
            const link = m.link
              ? `class="lens-card" href="${esc(m.link)}" target="_blank" rel="noopener noreferrer"`
              : 'class="lens-card nolink" aria-disabled="true"';
            return `<a ${link}>
            ${m.image ? `<img src="${esc(m.image)}" alt="" loading="lazy" data-host="${esc(m.source || hostOf(m.link) || 'match')}" />` : `<div class="m-fallback">${esc(m.source || 'match')}</div>`}
            <span class="lens-text">
              <span class="lens-title">${esc(m.title || m.link || 'Match')}</span>
              <span class="m-host">${esc(m.source || hostOf(m.link))}</span>
            </span>
          </a>`;
          })
          .join('')}</div>`
      : '<p class="empty-note">None found.</p>';

  body.innerHTML = `
    <div class="match-tabs">
      <button class="f-btn ${exact.length ? 'active' : ''}" data-m="exact">Exact matches (${exact.length})</button>
      <button class="f-btn ${exact.length ? '' : 'active'}" data-m="visual">Visual matches (${visual.length})</button>
    </div>
    <div class="match-panels">
      <div data-panel="exact" ${exact.length ? '' : 'hidden'}>${matchBlock(exact)}</div>
      <div data-panel="visual" ${exact.length ? 'hidden' : ''}>${matchBlock(visual)}</div>
    </div>
  `;

  // CSP-safe fallback for thumbnails that fail to load
  $$('img[data-host]', body).forEach((img) => {
    const fallback = () => {
      const fb = document.createElement('div');
      fb.className = 'm-fallback';
      fb.textContent = img.dataset.host || 'unavailable';
      img.replaceWith(fb);
    };
    if (img.complete && img.naturalWidth === 0) fallback();
    else img.addEventListener('error', fallback);
  });

  $$('.f-btn[data-m]', body).forEach((b) =>
    b.addEventListener('click', () => {
      $$('.f-btn[data-m]', body).forEach((x) => x.classList.toggle('active', x === b));
      $$('[data-panel]', body).forEach((p) => (p.hidden = p.dataset.panel !== b.dataset.m));
    })
  );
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
