/* PhishGuard frontend logic */
(() => {
  'use strict';

  const isLocalHost = ['localhost', '127.0.0.1'].includes(location.hostname);
  const API_BASE =
    window.PHISHGUARD_API ||
    (location.protocol === 'file:' || (isLocalHost && location.port !== '8000')
      ? 'http://localhost:8000'
      : '');

  const $ = (id) => document.getElementById(id);

  const els = {
    form: $('scan-form'),
    input: $('url-input'),
    scanBtn: $('scan-btn'),
    btnLabel: $('scan-btn-label'),
    spinner: $('scan-spinner'),
    dropzone: $('dropzone'),
    fileInput: $('qr-file'),
    qrStatus: $('qr-status'),
    resultSection: $('result-section'),
    gauge: $('gauge'),
    scoreValue: $('score-value'),
    verdictBadge: $('verdict-badge'),
    finalUrl: $('final-url'),
    statRedirects: $('stat-redirects'),
    statHttps: $('stat-https'),
    statSsl: $('stat-ssl'),
    statAge: $('stat-age'),
    aiSummary: $('ai-summary'),
    reasons: $('reasons-list'),
    feed: $('feed'),
    refreshFeed: $('refresh-feed'),
    statusDot: $('api-status-dot'),
    statusText: $('api-status-text'),
  };

  const VERDICT_META = {
    SAFE: { color: '#34d399', badge: 'badge-safe' },
    SUSPICIOUS: { color: '#fbbf24', badge: 'badge-suspicious' },
    DANGEROUS: { color: '#f87171', badge: 'badge-dangerous' },
  };

  /* ------------------------------------------------------------------ */
  /* Helpers                                                             */
  /* ------------------------------------------------------------------ */

  const escapeHtml = (value) =>
    String(value ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');

  const setLoading = (loading) => {
    els.scanBtn.disabled = loading;
    els.btnLabel.textContent = loading ? 'Scanning…' : 'Scan Link';
    els.spinner.classList.toggle('hidden', !loading);
  };

  const animateNumber = (node, target) => {
    const start = performance.now();
    const duration = 800;
    const from = 0;
    const step = (now) => {
      const t = Math.min((now - start) / duration, 1);
      const eased = 1 - Math.pow(1 - t, 3);
      node.textContent = Math.round(from + (target - from) * eased);
      if (t < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  };

  /* ------------------------------------------------------------------ */
  /* Health check                                                        */
  /* ------------------------------------------------------------------ */

  async function checkHealth() {
    try {
      const res = await fetch(`${API_BASE}/api/health`, { cache: 'no-store' });
      if (!res.ok) throw new Error('bad status');
      const data = await res.json();
      els.statusDot.className = 'h-2 w-2 rounded-full bg-mint';
      els.statusDot.style.boxShadow = '0 0 8px rgba(52,211,153,0.8)';
      els.statusText.textContent = data.ai ? 'Online · AI ready' : 'Online';
    } catch (err) {
      els.statusDot.className = 'h-2 w-2 rounded-full bg-danger';
      els.statusText.textContent = 'Backend offline';
    }
  }

  /* ------------------------------------------------------------------ */
  /* Scan                                                                */
  /* ------------------------------------------------------------------ */

  function renderResult(data) {
    const meta = VERDICT_META[data.verdict] || VERDICT_META.SAFE;

    els.resultSection.classList.remove('hidden');
    els.resultSection.classList.remove('fade-up');
    // Force reflow so the animation can replay.
    void els.resultSection.offsetWidth;
    els.resultSection.classList.add('fade-up');

    els.gauge.style.setProperty('--score', data.risk_score);
    els.gauge.style.setProperty('--gauge-color', meta.color);
    animateNumber(els.scoreValue, data.risk_score);

    els.verdictBadge.textContent = data.verdict;
    els.verdictBadge.className = `badge ${meta.badge}`;
    els.gauge.classList.toggle('pulse-danger', data.verdict === 'DANGEROUS');

    els.finalUrl.textContent = data.final_url || '—';
    els.statRedirects.textContent = data.redirects ?? 0;

    els.statHttps.textContent = data.https ? 'Yes' : 'No';
    els.statHttps.style.color = data.https ? '#34d399' : '#f87171';

    els.statSsl.textContent = data.ssl_valid ? 'Valid' : 'Invalid';
    els.statSsl.style.color = data.ssl_valid ? '#34d399' : '#f87171';

    els.statAge.textContent =
      data.domain_age_days === null || data.domain_age_days === undefined
        ? 'Unknown'
        : `${data.domain_age_days} days`;

    els.aiSummary.textContent = data.ai_summary || 'No summary available.';

    els.reasons.innerHTML = '';
    (data.reasons || []).forEach((reason) => {
      const li = document.createElement('li');
      li.className = 'reason-item';
      li.textContent = reason;
      els.reasons.appendChild(li);
    });

    els.resultSection.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  async function scanUrl(url) {
    setLoading(true);
    try {
      const res = await fetch(`${API_BASE}/api/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.detail || `Scan failed (${res.status})`);
      }
      const data = await res.json();
      renderResult(data);
      loadFeed();
    } catch (err) {
      showError(err.message || 'Something went wrong while scanning.');
    } finally {
      setLoading(false);
    }
  }

  function showError(message) {
    els.resultSection.classList.remove('hidden');
    els.resultSection.classList.add('fade-up');
    els.gauge.style.setProperty('--score', 0);
    els.gauge.style.setProperty('--gauge-color', '#64748b');
    els.scoreValue.textContent = '!';
    els.verdictBadge.textContent = 'ERROR';
    els.verdictBadge.className = 'badge badge-neutral';
    els.finalUrl.textContent = '—';
    els.statRedirects.textContent = '—';
    els.statHttps.textContent = '—';
    els.statSsl.textContent = '—';
    els.statAge.textContent = '—';
    els.aiSummary.textContent = message;
    els.reasons.innerHTML = '';
  }

  els.form.addEventListener('submit', (event) => {
    event.preventDefault();
    const url = els.input.value.trim();
    if (!url) {
      els.input.focus();
      return;
    }
    scanUrl(url);
  });

  /* ------------------------------------------------------------------ */
  /* QR decoding                                                         */
  /* ------------------------------------------------------------------ */

  function decodeQrFile(file) {
    if (!file || !file.type.startsWith('image/')) {
      els.qrStatus.textContent = 'Please choose a valid image file.';
      els.qrStatus.className = 'text-xs font-medium text-danger';
      els.qrStatus.classList.remove('hidden');
      return;
    }
    if (typeof jsQR !== 'function') {
      els.qrStatus.textContent = 'QR decoder failed to load. Check your connection.';
      els.qrStatus.className = 'text-xs font-medium text-danger';
      els.qrStatus.classList.remove('hidden');
      return;
    }

    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const canvas = document.createElement('canvas');
        canvas.width = img.naturalWidth;
        canvas.height = img.naturalHeight;
        const ctx = canvas.getContext('2d', { willReadFrequently: true });
        ctx.drawImage(img, 0, 0);
        const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const code = jsQR(imageData.data, canvas.width, canvas.height, {
          inversionAttempts: 'dontInvert',
        });

        if (code && code.data) {
          els.input.value = code.data;
          els.qrStatus.textContent = `QR decoded: ${code.data.slice(0, 60)}${code.data.length > 60 ? '…' : ''}`;
          els.qrStatus.className = 'text-xs font-medium text-mint break-all';
          els.qrStatus.classList.remove('hidden');
          scanUrl(code.data);
        } else {
          els.qrStatus.textContent = 'No QR code found in that image. Try a clearer photo.';
          els.qrStatus.className = 'text-xs font-medium text-amber';
          els.qrStatus.classList.remove('hidden');
        }
      };
      img.onerror = () => {
        els.qrStatus.textContent = 'Could not read that image.';
        els.qrStatus.className = 'text-xs font-medium text-danger';
        els.qrStatus.classList.remove('hidden');
      };
      img.src = reader.result;
    };
    reader.onerror = () => {
      els.qrStatus.textContent = 'Could not read that file.';
      els.qrStatus.className = 'text-xs font-medium text-danger';
      els.qrStatus.classList.remove('hidden');
    };
    reader.readAsDataURL(file);
  }

  els.dropzone.addEventListener('click', () => els.fileInput.click());
  els.dropzone.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      els.fileInput.click();
    }
  });
  els.fileInput.addEventListener('change', (event) => {
    if (event.target.files && event.target.files[0]) {
      decodeQrFile(event.target.files[0]);
    }
  });

  ['dragenter', 'dragover'].forEach((type) => {
    els.dropzone.addEventListener(type, (event) => {
      event.preventDefault();
      els.dropzone.classList.add('dragover');
    });
  });
  ['dragleave', 'drop'].forEach((type) => {
    els.dropzone.addEventListener(type, (event) => {
      event.preventDefault();
      els.dropzone.classList.remove('dragover');
    });
  });
  els.dropzone.addEventListener('drop', (event) => {
    const file = event.dataTransfer?.files?.[0];
    if (file) decodeQrFile(file);
  });

  /* ------------------------------------------------------------------ */
  /* Recent feed                                                         */
  /* ------------------------------------------------------------------ */

  const verdictBadgeClass = (verdict) =>
    ({
      SAFE: 'badge-safe',
      SUSPICIOUS: 'badge-suspicious',
      DANGEROUS: 'badge-dangerous',
    })[verdict] || 'badge-neutral';

  function renderFeed(items) {
    if (!items || !items.length) {
      els.feed.innerHTML =
        '<div class="p-6 text-center text-sm text-slate-500">No community scans yet. Be the first to scan a link above.</div>';
      return;
    }

    els.feed.innerHTML = items
      .map((item) => {
        const badge = verdictBadgeClass(item.verdict);
        const score = Number.isFinite(item.risk_score) ? item.risk_score : 0;
        const host = item.final_url || item.submitted_url || '';
        const when = item.created_at
          ? new Date(item.created_at).toLocaleString(undefined, {
              month: 'short',
              day: 'numeric',
              hour: '2-digit',
              minute: '2-digit',
            })
          : '';
        return `
          <div class="feed-row">
            <span class="badge ${badge} shrink-0">${escapeHtml(item.verdict || 'UNKNOWN')}</span>
            <div class="min-w-0 flex-1">
              <p class="truncate font-mono text-xs text-slate-300">${escapeHtml(host)}</p>
              <p class="mt-0.5 text-[11px] text-slate-500">${escapeHtml(when)} · risk ${score}/100</p>
            </div>
            <span class="shrink-0 font-mono text-sm font-semibold" style="color: ${
              VERDICT_META[item.verdict]?.color || '#94a3b8'
            }">${score}</span>
          </div>`;
      })
      .join('');
  }

  async function loadFeed() {
    try {
      const res = await fetch(`${API_BASE}/api/scans/recent?limit=15`, { cache: 'no-store' });
      if (!res.ok) throw new Error('feed failed');
      const data = await res.json();
      if (data.supabase === false) {
        els.feed.innerHTML =
          '<div class="p-6 text-center text-sm text-slate-500">Community feed is disabled. Add Supabase credentials to <span class="font-mono text-cyan">.env</span> to enable it.</div>';
        return;
      }
      renderFeed(data.items);
    } catch (err) {
      els.feed.innerHTML =
        '<div class="p-6 text-center text-sm text-slate-500">Could not load recent scans right now.</div>';
    }
  }

  els.refreshFeed.addEventListener('click', loadFeed);

  /* ------------------------------------------------------------------ */
  /* Init                                                                */
  /* ------------------------------------------------------------------ */

  checkHealth();
  loadFeed();
})();
