(() => {
  const form = document.getElementById('scanForm');
  const targetUrlInput = document.getElementById('targetUrl');
  const scanBtn = document.getElementById('scanBtn');
  const demoBtn = document.getElementById('demoBtn');
  const loadingPanel = document.getElementById('loadingPanel');
  const clientErrorBanner = document.getElementById('clientErrorBanner');
  const reportRoot = document.getElementById('reportRoot');

  const searchInput = document.getElementById('searchInput');
  const severityFilter = document.getElementById('severityFilter');
  const categoryFilter = document.getElementById('categoryFilter');
  const toggleAllBtn = document.getElementById('toggleAllBtn');

  let currentReport = null;
  let allExpanded = false;

  function escapeHtml(value) {
    return String(value ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function getScanOptions() {
    return {
      checkTls: document.getElementById('optTls').checked,
      checkHeaders: document.getElementById('optHeaders').checked,
      checkCookies: document.getElementById('optCookies').checked,
      checkCors: document.getElementById('optCors').checked,
      checkHtml: document.getElementById('optHtml').checked,
      checkWellKnown: document.getElementById('optWellKnown').checked,
      followRedirects: document.getElementById('optRedirects').checked,
    };
  }

  function setBusy(busy) {
    scanBtn.disabled = busy;
    demoBtn.disabled = busy;
    loadingPanel.classList.toggle('hidden', !busy);
  }

  function showClientError(message) {
    clientErrorBanner.innerHTML = `<strong>Request Error:</strong> ${escapeHtml(message)}`;
    clientErrorBanner.classList.remove('hidden');
  }

  function clearClientError() {
    clientErrorBanner.classList.add('hidden');
    clientErrorBanner.textContent = '';
  }

  function switchTab(tabName) {
    document.querySelectorAll('.tab-btn').forEach((btn) => {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', String(active));
    });
    document.querySelectorAll('.tab-panel').forEach((panel) => {
      const active = panel.id === `tab-${tabName}`;
      panel.classList.toggle('active', active);
      panel.classList.toggle('hidden', !active);
    });
  }

  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  document.getElementById('jumpErrorsTabBtn').addEventListener('click', () => {
    switchTab('errors');
  });

  async function runScan(urlValue) {
    clearClientError();
    setBusy(true);

    try {
      const res = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url: urlValue,
          options: getScanOptions(),
        }),
      });

      const data = await res.json();
      if (!res.ok && !data.findings) {
        showClientError(data.error || `API returned HTTP ${res.status}`);
        setBusy(false);
        return;
      }

      currentReport = data;
      allExpanded = false;
      toggleAllBtn.textContent = 'Expand All';
      renderReport(data);
      reportRoot.classList.remove('hidden');
    } catch (err) {
      showClientError(`Failed to reach audit backend: ${err.message}`);
    } finally {
      setBusy(false);
    }
  }

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const url = targetUrlInput.value.trim();
    if (!url) {
      showClientError('Please enter a target URL to audit.');
      return;
    }
    runScan(url);
  });

  demoBtn.addEventListener('click', () => {
    targetUrlInput.value = 'demo://vulnerable-app';
    runScan('demo://vulnerable-app');
  });

  function renderReport(report) {
    // Score ring & metadata
    const ring = document.getElementById('scoreRing');
    ring.className = 'score-ring';
    if (report.score >= 80) ring.classList.add('grade-good');
    else if (report.score >= 60) ring.classList.add('grade-warn');
    else ring.classList.add('grade-bad');

    document.getElementById('gradeValue').textContent = report.grade || '-';
    document.getElementById('scoreValue').textContent = `${report.score}/100`;

    const t = report.target || {};
    document.getElementById('metaFinalUrl').textContent = t.finalUrl || t.inputUrl || 'N/A';
    document.getElementById('metaIp').textContent = t.resolvedIp || 'Unavailable (DNS/Blocked)';
    document.getElementById('metaStatus').textContent = t.statusCode
      ? `${t.statusCode} ${t.statusMessage || ''} (${t.responseTimeMs ?? '-'}ms)`
      : 'No HTTP response';
    document.getElementById('metaDuration').textContent = `${report.durationMs}ms`;

    // Severity tiles
    const s = report.summary || {};
    const tilesEl = document.getElementById('severityTiles');
    const tileDefs = [
      { key: 'critical', label: 'Critical', count: s.critical || 0 },
      { key: 'high', label: 'High', count: s.high || 0 },
      { key: 'medium', label: 'Medium', count: s.medium || 0 },
      { key: 'low', label: 'Low', count: s.low || 0 },
      { key: 'info', label: 'Info', count: s.info || 0 },
      { key: 'errors', label: 'Errors', count: (report.errors || []).length },
    ];

    tilesEl.innerHTML = tileDefs
      .map(
        (tile) => `
        <button type="button" class="sev-tile ${tile.key}" data-filter-key="${tile.key}">
          <span class="count">${tile.count}</span>
          <span class="label">${tile.label}</span>
        </button>
      `
      )
      .join('');

    tilesEl.querySelectorAll('.sev-tile').forEach((btn) => {
      btn.addEventListener('click', () => {
        const key = btn.dataset.filterKey;
        if (key === 'errors') {
          switchTab('errors');
        } else {
          severityFilter.value = key;
          renderFindings();
          switchTab('findings');
        }
      });
    });

    // Redirect chain
    const redirectBox = document.getElementById('redirectChainBox');
    if (t.redirectChain && t.redirectChain.length > 0) {
      redirectBox.classList.remove('hidden');
      redirectBox.innerHTML = `<strong>Redirect Chain (${t.redirectChain.length} hop(s)):</strong> ${t.redirectChain
        .map((r) => `${escapeHtml(r.from)} --[${r.statusCode}]--> ${escapeHtml(r.to)}`)
        .join(' | ')}`;
    } else {
      redirectBox.classList.add('hidden');
      redirectBox.textContent = '';
    }

    // Errors panels
    const errs = report.errors || [];
    document.getElementById('tabCountErrors').textContent = errs.length;
    document.getElementById('errorCountInline').textContent = errs.length;
    const errorsHighlight = document.getElementById('errorsHighlightPanel');
    errorsHighlight.classList.toggle('hidden', errs.length === 0);

    document.getElementById('errorsQuickList').innerHTML = renderErrorItems(errs.slice(0, 4));
    document.getElementById('errorsFullList').innerHTML =
      errs.length > 0
        ? renderErrorItems(errs)
        : '<p class="muted">No transport, DNS, TLS handshake, HTTP, or parser errors were encountered.</p>';

    // Populate category dropdown
    const categories = Array.from(new Set((report.findings || []).map((f) => f.category))).sort();
    categoryFilter.innerHTML =
      '<option value="all">All Categories</option>' +
      categories.map((c) => `<option value="${escapeHtml(c)}">${escapeHtml(c)}</option>`).join('');

    document.getElementById('tabCountFindings').textContent = (report.findings || []).length;

    renderFindings();
    renderTlsTab(report.tls);
    renderHeadersAndCookiesTab(report.cookies || [], report.headers || {});
  }

  function renderErrorItems(errors) {
    return errors
      .map((err) => {
        const detailsStr = err.details ? JSON.stringify(err.details) : '';
        return `
          <div class="error-item ${err.recoverable ? 'recoverable' : ''}">
            <div class="error-item-head">
              <span class="pill pill-critical">${escapeHtml(err.code || 'ERROR')}</span>
              <span class="pill pill-stage">${escapeHtml(err.stage || 'unknown')}</span>
              <span class="pill ${err.recoverable ? 'pill-medium' : 'pill-critical'}">
                ${err.recoverable ? 'Recoverable' : 'Fatal / Blocking'}
              </span>
            </div>
            <div>${escapeHtml(err.message)}</div>
            ${detailsStr ? `<div class="mono muted" style="margin-top:0.35rem">${escapeHtml(detailsStr)}</div>` : ''}
          </div>
        `;
      })
      .join('');
  }

  function getFilteredFindings() {
    if (!currentReport) return [];
    const q = searchInput.value.trim().toLowerCase();
    const sev = severityFilter.value;
    const cat = categoryFilter.value;

    return (currentReport.findings || []).filter((f) => {
      if (sev !== 'all' && f.severity !== sev) return false;
      if (cat !== 'all' && f.category !== cat) return false;
      if (q) {
        const haystack = [f.title, f.description, f.evidence, f.remediation, f.cwe, f.owasp, f.category]
          .filter(Boolean)
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(q)) return false;
      }
      return true;
    });
  }

  function renderFindings() {
    const listEl = document.getElementById('findingsList');
    const items = getFilteredFindings();

    if (items.length === 0) {
      listEl.innerHTML =
        '<div class="card muted">No findings match the current filter criteria.</div>';
      return;
    }

    listEl.innerHTML = items
      .map(
        (f, idx) => `
        <article class="finding-card">
          <button type="button" class="finding-header" data-idx="${idx}" aria-expanded="${allExpanded}">
            <div class="finding-title-group">
              <span class="pill pill-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
              <span class="pill pill-stage">${escapeHtml(f.category)}</span>
              ${f.cwe ? `<span class="pill pill-stage">${escapeHtml(f.cwe)}</span>` : ''}
              <span class="finding-title">${escapeHtml(f.title)}</span>
            </div>
            <span class="muted">${allExpanded ? 'Hide' : 'Details'}</span>
          </button>
          <div class="finding-body ${allExpanded ? '' : 'hidden'}">
            <div>
              <div class="detail-label">Description</div>
              <div>${escapeHtml(f.description)}</div>
            </div>
            ${
              f.owasp
                ? `<div><div class="detail-label">OWASP Mapping</div><div>${escapeHtml(f.owasp)}</div></div>`
                : ''
            }
            ${
              f.evidence
                ? `<div><div class="detail-label">Observed Evidence</div><pre class="code-block">${escapeHtml(f.evidence)}</pre></div>`
                : ''
            }
            ${
              f.remediation
                ? `<div><div class="detail-label">Remediation Guidance</div><div>${escapeHtml(f.remediation)}</div></div>`
                : ''
            }
            ${
              f.codeSnippet
                ? `<div><div class="detail-label">Recommended Fix Snippet</div><pre class="code-block">${escapeHtml(f.codeSnippet)}</pre></div>`
                : ''
            }
          </div>
        </article>
      `
      )
      .join('');

    listEl.querySelectorAll('.finding-header').forEach((btn) => {
      btn.addEventListener('click', () => {
        const body = btn.nextElementSibling;
        const isHidden = body.classList.toggle('hidden');
        btn.setAttribute('aria-expanded', String(!isHidden));
        btn.lastElementChild.textContent = isHidden ? 'Details' : 'Hide';
      });
    });
  }

  searchInput.addEventListener('input', renderFindings);
  severityFilter.addEventListener('change', renderFindings);
  categoryFilter.addEventListener('change', renderFindings);

  toggleAllBtn.addEventListener('click', () => {
    allExpanded = !allExpanded;
    toggleAllBtn.textContent = allExpanded ? 'Collapse All' : 'Expand All';
    renderFindings();
  });

  function renderTlsTab(tls) {
    const el = document.getElementById('tlsDetailsContainer');
    if (!tls) {
      el.innerHTML =
        '<h3>TLS &amp; Certificate Details</h3><p class="muted">No TLS summary available (target uses unencrypted HTTP or TLS handshake failed).</p>';
      return;
    }

    const cert = tls.certificate || {};
    const formatParty = (obj) =>
      obj ? Object.entries(obj).map(([k, v]) => `${k}=${v}`).join(', ') : 'N/A';

    el.innerHTML = `
      <h3>TLS Handshake &amp; Leaf Certificate Inspector</h3>
      <table class="data-table">
        <tbody>
          <tr><th>Negotiated Protocol</th><td class="mono">${escapeHtml(tls.protocol || 'Unknown')}</td></tr>
          <tr><th>Cipher Suite</th><td class="mono">${escapeHtml(tls.cipher ? `${tls.cipher.name} (${tls.cipher.standardName || ''})` : 'Unknown')}</td></tr>
          <tr><th>Trust Verification</th><td>${
            tls.authorized
              ? '<span class="pill pill-ok">Trusted</span>'
              : `<span class="pill pill-critical">Untrusted (${escapeHtml(tls.authorizationError || 'Invalid')})</span>`
          }</td></tr>
          <tr><th>Subject</th><td class="mono">${escapeHtml(formatParty(cert.subject))}</td></tr>
          <tr><th>Issuer</th><td class="mono">${escapeHtml(formatParty(cert.issuer))}</td></tr>
          <tr><th>Valid From</th><td class="mono">${escapeHtml(cert.validFrom || 'N/A')}</td></tr>
          <tr><th>Valid To</th><td class="mono">${escapeHtml(cert.validTo || 'N/A')} (${cert.daysRemaining ?? '?'} days remaining)</td></tr>
          <tr><th>Public Key</th><td class="mono">${escapeHtml(cert.bits ? `${cert.bits} bits` : 'N/A')} ${cert.curve ? `(${escapeHtml(cert.curve)})` : ''}</td></tr>
          <tr><th>Subject Alt Names</th><td class="mono">${escapeHtml(cert.subjectAltName || 'N/A')}</td></tr>
          <tr><th>SHA-256 Fingerprint</th><td class="mono">${escapeHtml(cert.fingerprint256 || 'N/A')}</td></tr>
        </tbody>
      </table>
    `;
  }

  function renderHeadersAndCookiesTab(cookies, headers) {
    const cookiesEl = document.getElementById('cookiesContainer');
    if (cookies.length === 0) {
      cookiesEl.innerHTML = '<p class="muted">No Set-Cookie headers were returned by the target.</p>';
    } else {
      cookiesEl.innerHTML = `
        <table class="data-table">
          <thead>
            <tr>
              <th>Cookie Name</th>
              <th>HttpOnly</th>
              <th>Secure</th>
              <th>SameSite</th>
              <th>Path / Domain</th>
            </tr>
          </thead>
          <tbody>
            ${cookies
              .map(
                (c) => `
              <tr>
                <td class="mono">${escapeHtml(c.name)}</td>
                <td>${c.httpOnly ? '<span class="pill pill-ok">Yes</span>' : '<span class="pill pill-high">No</span>'}</td>
                <td>${c.secure ? '<span class="pill pill-ok">Yes</span>' : '<span class="pill pill-high">No</span>'}</td>
                <td class="mono">${escapeHtml(c.sameSite || '<missing>')}</td>
                <td class="mono">${escapeHtml(`${c.path || '/'} ${c.domain ? `(${c.domain})` : ''}`)}</td>
              </tr>
            `
              )
              .join('')}
          </tbody>
        </table>
      `;
    }

    const headersEl = document.getElementById('rawHeadersContainer');
    const entries = Object.entries(headers || {});
    if (entries.length === 0) {
      headersEl.innerHTML = '<p class="muted">No HTTP response headers captured.</p>';
    } else {
      headersEl.innerHTML = `
        <table class="data-table">
          <thead>
            <tr><th>Header</th><th>Value</th></tr>
          </thead>
          <tbody>
            ${entries
              .map(
                ([k, v]) => `
              <tr>
                <td class="mono">${escapeHtml(k)}</td>
                <td class="mono">${escapeHtml(Array.isArray(v) ? v.join('\n') : v)}</td>
              </tr>
            `
              )
              .join('')}
          </tbody>
        </table>
      `;
    }
  }

  // Export Helpers
  function downloadBlob(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function safeCsvCell(value) {
    let str = String(value ?? '');
    if (/^[=+\-@\t\r]/.test(str)) {
      str = "'" + str;
    }
    return `"${str.replace(/"/g, '""')}"`;
  }

  document.getElementById('exportJsonBtn').addEventListener('click', () => {
    if (!currentReport) return;
    downloadBlob(
      `sentinel-audit-${Date.now()}.json`,
      JSON.stringify(currentReport, null, 2),
      'application/json'
    );
  });

  document.getElementById('exportCsvBtn').addEventListener('click', () => {
    if (!currentReport) return;
    const rows = [['RecordType', 'Severity/Code', 'Category/Stage', 'Title/Message', 'CWE', 'Evidence', 'Remediation']];

    for (const err of currentReport.errors || []) {
      rows.push([
        'ERROR',
        err.code || 'ERROR',
        err.stage || '',
        err.message || '',
        '',
        err.details ? JSON.stringify(err.details) : '',
        err.recoverable ? 'Recoverable' : 'Fatal',
      ]);
    }

    for (const f of currentReport.findings || []) {
      rows.push([
        'FINDING',
        f.severity,
        f.category,
        f.title,
        f.cwe || '',
        f.evidence || '',
        f.remediation || '',
      ]);
    }

    const csv = rows.map((r) => r.map(safeCsvCell).join(',')).join('\r\n');
    downloadBlob(`sentinel-audit-${Date.now()}.csv`, csv, 'text/csv;charset=utf-8');
  });

  document.getElementById('exportHtmlBtn').addEventListener('click', () => {
    if (!currentReport) return;
    const r = currentReport;
    const htmlDoc = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>Sentinel Audit Report — ${escapeHtml(r.target?.finalUrl || r.target?.inputUrl)}</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 2rem; color: #111827; line-height: 1.5; }
  h1, h2 { border-bottom: 1px solid #e5e7eb; padding-bottom: 0.4rem; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-weight: 700; font-size: 12px; text-transform: uppercase; }
  .critical { background: #fee2e2; color: #991b1b; }
  .high { background: #ffedd5; color: #9a3412; }
  .medium { background: #fef9c3; color: #854d0e; }
  .low { background: #e0f2fe; color: #075985; }
  .info { background: #f1f5f9; color: #334155; }
  .card { border: 1px solid #d1d5db; border-radius: 8px; padding: 1rem; margin-bottom: 1rem; }
  pre { background: #f8fafc; padding: 0.75rem; border-radius: 6px; overflow-x: auto; white-space: pre-wrap; }
</style>
</head>
<body>
  <h1>Sentinel Passive Security Audit Report</h1>
  <p><strong>Target:</strong> ${escapeHtml(r.target?.finalUrl || r.target?.inputUrl)} | <strong>Score:</strong> ${r.score}/100 (${escapeHtml(r.grade)}) | <strong>Scanned At:</strong> ${escapeHtml(r.scannedAt)}</p>
  <h2>Diagnostic Errors (${(r.errors || []).length})</h2>
  ${(r.errors || []).length === 0 ? '<p>None.</p>' : (r.errors || []).map((e) => `<div class="card"><span class="badge critical">${escapeHtml(e.code)}</span> <strong>[${escapeHtml(e.stage)}]</strong> ${escapeHtml(e.message)}</div>`).join('')}
  <h2>Security Findings (${(r.findings || []).length})</h2>
  ${(r.findings || []).map((f) => `<div class="card"><span class="badge ${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span> <strong>${escapeHtml(f.title)}</strong><p>${escapeHtml(f.description)}</p>${f.evidence ? `<pre>${escapeHtml(f.evidence)}</pre>` : ''}${f.remediation ? `<p><strong>Remediation:</strong> ${escapeHtml(f.remediation)}</p>` : ''}</div>`).join('')}
</body>
</html>`;
    downloadBlob(`sentinel-audit-report-${Date.now()}.html`, htmlDoc, 'text/html;charset=utf-8');
  });
})();
