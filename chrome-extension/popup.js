(() => {
  const A = window.SentinelAnalyzers;

  const targetUrlInput = document.getElementById('targetUrl');
  const scanForm = document.getElementById('scanForm');
  const scanActiveBtn = document.getElementById('scanActiveBtn');
  const scanCustomBtn = document.getElementById('scanCustomBtn');
  const demoBtn = document.getElementById('demoBtn');
  const openFullTabBtn = document.getElementById('openFullTabBtn');
  const useBackendChk = document.getElementById('useBackendChk');
  const backendUrlInput = document.getElementById('backendUrl');

  const loadingPanel = document.getElementById('loadingPanel');
  const bannerError = document.getElementById('bannerError');
  const reportRoot = document.getElementById('reportRoot');
  const searchInput = document.getElementById('searchInput');
  const severityFilter = document.getElementById('severityFilter');

  let currentReport = null;

  if (new URLSearchParams(window.location.search).get('full') === '1') {
    document.body.classList.add('full-tab');
    openFullTabBtn.classList.add('hidden');
  }

  function escapeHtml(value) {
    return String(value ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function setBusy(busy) {
    scanActiveBtn.disabled = busy;
    scanCustomBtn.disabled = busy;
    demoBtn.disabled = busy;
    loadingPanel.classList.toggle('hidden', !busy);
  }

  function showBanner(msg) {
    bannerError.innerHTML = `<strong>Error:</strong> ${escapeHtml(msg)}`;
    bannerError.classList.remove('hidden');
  }

  function clearBanner() {
    bannerError.classList.add('hidden');
    bannerError.textContent = '';
  }

  function switchTab(tabName) {
    document.querySelectorAll('.tab-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.tab === tabName);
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

  openFullTabBtn.addEventListener('click', () => {
    chrome.tabs.create({ url: chrome.runtime.getURL('popup.html?full=1') });
  });

  // Load saved backend settings & active tab URL
  chrome.storage.local.get(['useBackend', 'backendUrl'], (res) => {
    useBackendChk.checked = Boolean(res.useBackend);
    backendUrlInput.value = res.backendUrl || 'http://127.0.0.1:3000';
  });

  function saveBackendPrefs() {
    chrome.storage.local.set({
      useBackend: useBackendChk.checked,
      backendUrl: backendUrlInput.value.trim() || 'http://127.0.0.1:3000',
    });
  }
  useBackendChk.addEventListener('change', saveBackendPrefs);
  backendUrlInput.addEventListener('change', saveBackendPrefs);

  async function getActiveTab() {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    return tabs && tabs[0] ? tabs[0] : null;
  }

  getActiveTab().then((tab) => {
    if (tab && tab.url && /^https?:\/\//i.test(tab.url)) {
      targetUrlInput.value = tab.url;
    }
  });

  async function fetchWithTimeout(url, opts = {}, timeoutMs = 8000) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      return await fetch(url, { ...opts, signal: controller.signal });
    } finally {
      clearTimeout(timer);
    }
  }

  function headersFromFetch(headersObj) {
    const out = {};
    headersObj.forEach((v, k) => {
      out[k.toLowerCase()] = v;
    });
    return out;
  }

  async function checkWellKnownBrowser(origin, errors, findings) {
    try {
      const secRes = await fetchWithTimeout(`${origin}/.well-known/security.txt`, {}, 5000);
      const body = await secRes.text();
      const ct = secRes.headers.get('content-type') || '';
      const isText = /text\/plain/i.test(ct) || !/<html/i.test(body);
      if (!(secRes.status === 200 && isText && /contact\s*:/i.test(body))) {
        findings.push(
          A.createFinding({
            id: 'WELLKNOWN_MISSING_SECURITY_TXT',
            title: 'Missing /.well-known/security.txt Disclosure Policy',
            severity: 'info',
            category: 'Security Policy',
            cwe: 'CWE-1059',
            owasp: 'A05:2021 Security Misconfiguration',
            description: 'No valid /.well-known/security.txt file was found (RFC 9116).',
            evidence: `GET /.well-known/security.txt returned HTTP ${secRes.status}`,
            remediation: 'Publish /.well-known/security.txt with Contact and Expires fields.',
          })
        );
      }
    } catch (err) {
      errors.push(
        A.createDiagnosticError({
          stage: 'well-known',
          code: 'SECURITY_TXT_FETCH_FAILED',
          message: `Failed checking /.well-known/security.txt: ${err.message}`,
          recoverable: true,
        })
      );
    }

    try {
      const robRes = await fetchWithTimeout(`${origin}/robots.txt`, {}, 5000);
      if (robRes.status === 200) {
        const text = await robRes.text();
        const sensitive = text
          .split(/\r?\n/)
          .filter((l) => /^disallow\s*:/i.test(l.trim()) && /(\/admin|\/backup|\/config|\/\.env|\/\.git|\/private|\/internal|\/db|\/phpinfo|\/staging)/i.test(l))
          .slice(0, 10);
        if (sensitive.length > 0) {
          findings.push(
            A.createFinding({
              id: 'WELLKNOWN_ROBOTS_SENSITIVE_PATHS',
              title: 'robots.txt Lists Sensitive-Looking Paths in Disallow',
              severity: 'info',
              category: 'Information Disclosure',
              cwe: 'CWE-200',
              owasp: 'A05:2021 Security Misconfiguration',
              description: '/robots.txt references potentially sensitive endpoints publicly.',
              evidence: sensitive.join('\n'),
              remediation: 'Ensure listed endpoints enforce authentication and avoid exposing internal routes.',
            })
          );
        }
      }
    } catch (err) {
      errors.push(
        A.createDiagnosticError({
          stage: 'well-known',
          code: 'ROBOTS_TXT_FETCH_FAILED',
          message: `Failed checking /robots.txt: ${err.message}`,
          recoverable: true,
        })
      );
    }
  }

  async function runViaBackend(urlStr) {
    const base = (backendUrlInput.value.trim() || 'http://127.0.0.1:3000').replace(/\/+$/, '');
    const res = await fetchWithTimeout(
      `${base}/api/scan`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: urlStr }),
      },
      25000
    );
    const data = await res.json();
    if (!res.ok && !data.findings) {
      throw new Error(data.error || `Backend returned HTTP ${res.status}`);
    }
    data.mode = 'backend-api';
    return data;
  }

  async function auditActiveTab() {
    const start = Date.now();
    const tab = await getActiveTab();
    if (!tab || !tab.url) {
      throw new Error('Could not read active browser tab.');
    }

    if (!/^https?:\/\//i.test(tab.url)) {
      throw new Error(`Active tab URL "${tab.url}" is not an http:// or https:// page.`);
    }

    targetUrlInput.value = tab.url;

    if (useBackendChk.checked) {
      return runViaBackend(tab.url);
    }

    const urlObj = new URL(tab.url);
    const errors = [];
    const findings = [];

    // 1. Captured main_frame headers & network errors from background.js
    const captureResp = await chrome.runtime.sendMessage({
      type: 'GET_TAB_CAPTURE',
      tabId: tab.id,
    });
    const capture = captureResp ? captureResp.capture : null;

    let headers = capture && capture.headers ? capture.headers : {};
    let statusCode = capture ? capture.statusCode : null;
    let statusLine = capture ? capture.statusLine : null;
    const resolvedIp = capture ? capture.ip : null;

    if (capture && Array.isArray(capture.networkErrors)) {
      errors.push(...capture.networkErrors);
    }

    if (statusCode && statusCode >= 400) {
      errors.push(
        A.createDiagnosticError({
          stage: 'http-status',
          code: `HTTP_${statusCode}`,
          message: `Active tab received HTTP ${statusCode} (${statusLine || ''})`.trim(),
          recoverable: true,
        })
      );
    }

    // Fallback fetch if tab was loaded prior to extension activation
    if (Object.keys(headers).length === 0) {
      try {
        const res = await fetchWithTimeout(urlObj.href, { method: 'GET' }, 8000);
        headers = headersFromFetch(res.headers);
        statusCode = res.status;
        statusLine = `${res.status} ${res.statusText}`;
        if (res.status >= 400) {
          errors.push(
            A.createDiagnosticError({
              stage: 'http-status',
              code: `HTTP_${res.status}`,
              message: `Fallback fetch returned HTTP ${res.status} ${res.statusText}`,
              recoverable: true,
            })
          );
        }
      } catch (err) {
        errors.push(
          A.createDiagnosticError({
            stage: 'http-fetch',
            code: 'FETCH_FAILED',
            message: `Could not capture or fetch headers for ${urlObj.href}: ${err.message}`,
            recoverable: true,
          })
        );
      }
    }

    // 2. Cookies via chrome.cookies API
    let cookieList = [];
    try {
      cookieList = await chrome.cookies.getAll({ url: urlObj.href });
    } catch (err) {
      errors.push(
        A.createDiagnosticError({
          stage: 'cookies-api',
          code: 'COOKIES_API_ERROR',
          message: `Failed reading cookies: ${err.message}`,
          recoverable: true,
        })
      );
    }

    // 3. Live DOM inspection via chrome.scripting
    let domSignals = null;
    try {
      const results = await chrome.scripting.executeScript({
        target: { tabId: tab.id },
        func: A.collectDomSignalsFromPage,
        args: [urlObj.href],
      });
      domSignals = results && results[0] ? results[0].result : null;
    } catch (err) {
      errors.push(
        A.createDiagnosticError({
          stage: 'dom-inspection',
          code: 'SCRIPTING_BLOCKED',
          message: `Could not inspect page DOM (chrome:// or restricted page): ${err.message}`,
          recoverable: true,
        })
      );
    }

    // 4. Analyze collected signals
    findings.push(...A.analyzeHeaders(headers, urlObj));
    const cookieRes = A.analyzeCookieObjects(cookieList, urlObj);
    findings.push(...cookieRes.findings);
    findings.push(...A.evaluateCorsHeaders(headers, null));
    findings.push(...A.analyzeDomSignals(domSignals, urlObj));

    await checkWellKnownBrowser(urlObj.origin, errors, findings);

    const sorted = A.sortFindings(findings);
    const { score, grade, summary } = A.calculateScore(sorted, errors);

    return {
      scannedAt: new Date().toISOString(),
      durationMs: Date.now() - start,
      mode: 'chrome-active-tab',
      target: {
        inputUrl: tab.url,
        finalUrl: urlObj.href,
        resolvedIp: resolvedIp || 'Browser Managed',
        statusCode,
        statusLine,
        redirectChain: capture ? capture.redirectChain || [] : [],
      },
      score,
      grade,
      summary,
      findings: sorted,
      errors,
      cookies: cookieRes.cookies,
      headers,
      tls: null,
    };
  }

  async function auditCustomUrl(rawInput) {
    const start = Date.now();
    const trimmed = rawInput.trim();
    if (trimmed.toLowerCase() === 'demo://vulnerable-app') {
      return A.buildDemoReport();
    }

    const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)
      ? trimmed
      : `https://${trimmed}`;
    const urlObj = new URL(withScheme);

    if (urlObj.protocol !== 'http:' && urlObj.protocol !== 'https:') {
      throw new Error(`Unsupported protocol "${urlObj.protocol}". Use http:// or https://.`);
    }

    if (useBackendChk.checked) {
      return runViaBackend(urlObj.href);
    }

    const errors = [];
    const findings = [];
    let headers = {};
    let statusCode = null;
    let statusLine = null;
    let bodyText = '';
    let finalUrl = urlObj.href;

    try {
      const res = await fetchWithTimeout(urlObj.href, { method: 'GET' }, 10000);
      finalUrl = res.url || urlObj.href;
      headers = headersFromFetch(res.headers);
      statusCode = res.status;
      statusLine = `${res.status} ${res.statusText}`;
      if (res.status >= 400) {
        errors.push(
          A.createDiagnosticError({
            stage: 'http-status',
            code: `HTTP_${res.status}`,
            message: `Target returned HTTP ${res.status} ${res.statusText}`,
            recoverable: true,
          })
        );
      }
      bodyText = await res.text();
    } catch (err) {
      errors.push(
        A.createDiagnosticError({
          stage: 'http-fetch',
          code: err.name === 'AbortError' ? 'ETIMEDOUT' : 'FETCH_ERROR',
          message: `Failed fetching ${urlObj.href}: ${err.message}`,
          recoverable: false,
        })
      );
    }

    const finalUrlObj = new URL(finalUrl);
    let cookieList = [];
    try {
      cookieList = await chrome.cookies.getAll({ url: finalUrlObj.href });
    } catch {
      cookieList = [];
    }

    let domSignals = null;
    if (bodyText && /text\/html|<html|<!doctype/i.test(`${headers['content-type'] || ''} ${bodyText.slice(0, 256)}`)) {
      try {
        const doc = new DOMParser().parseFromString(bodyText, 'text/html');
        const activeMixed = [];
        const passiveMixed = [];
        const missingSri = [];
        const insecureForms = [];
        const getPasswordForms = [];
        const tabnabbingLinks = [];
        let inlineHandlerCount = 0;

        const isExt = (u) => {
          if (!u || u.startsWith('/') || u.startsWith('#') || u.startsWith('data:')) return false;
          try {
            return new URL(u, finalUrlObj).origin !== finalUrlObj.origin;
          } catch {
            return false;
          }
        };

        doc.querySelectorAll('script[src], iframe[src], object[data], embed[src]').forEach((el) => {
          const src = (el.getAttribute('src') || el.getAttribute('data') || '').trim();
          if (/^http:\/\//i.test(src)) activeMixed.push(`${el.tagName.toLowerCase()}: ${src}`);
          if (el.tagName === 'SCRIPT' && isExt(src) && !el.getAttribute('integrity')) {
            missingSri.push(`script: ${src}`);
          }
        });
        doc.querySelectorAll('link[rel~="stylesheet"][href]').forEach((el) => {
          const href = (el.getAttribute('href') || '').trim();
          if (/^http:\/\//i.test(href)) activeMixed.push(`link[stylesheet]: ${href}`);
          if (isExt(href) && !el.getAttribute('integrity')) missingSri.push(`stylesheet: ${href}`);
        });
        doc.querySelectorAll('img[src], video[src], audio[src], source[src]').forEach((el) => {
          const src = (el.getAttribute('src') || '').trim();
          if (/^http:\/\//i.test(src)) passiveMixed.push(`${el.tagName.toLowerCase()}: ${src}`);
        });
        doc.querySelectorAll('form').forEach((form) => {
          const action = (form.getAttribute('action') || '').trim();
          const method = (form.getAttribute('method') || 'get').trim().toLowerCase();
          const hasPw = form.querySelector('input[type="password"]') !== null;
          if (/^http:\/\//i.test(action)) insecureForms.push(`action="${action}" (method=${method})`);
          if (hasPw && method === 'get') getPasswordForms.push(`action="${action || '<self>'}" uses GET with password`);
        });
        doc.querySelectorAll('a[target="_blank"]').forEach((a) => {
          const rel = (a.getAttribute('rel') || '').toLowerCase().split(/\s+/);
          const href = a.getAttribute('href') || '';
          if (isExt(href) && !rel.includes('noopener') && !rel.includes('noreferrer')) tabnabbingLinks.push(href);
        });
        doc.querySelectorAll('*').forEach((el) => {
          for (const attr of el.attributes || []) {
            if (/^on[a-z]+$/i.test(attr.name)) inlineHandlerCount += 1;
          }
        });

        const sensitiveComments = [];
        const walker = doc.createTreeWalker(doc, NodeFilter.SHOW_COMMENT);
        let node;
        while ((node = walker.nextNode())) {
          const text = (node.nodeValue || '').trim();
          if (text && A.SENSITIVE_COMMENT_REGEX.test(text)) {
            sensitiveComments.push(text.slice(0, 140).replace(/\s+/g, ' '));
          }
        }
        const genMeta = doc.querySelector('meta[name="generator"]');
        domSignals = {
          activeMixed,
          passiveMixed,
          missingSri,
          insecureForms,
          getPasswordForms,
          tabnabbingLinks,
          inlineHandlerCount,
          jsLinkCount: doc.querySelectorAll('a[href^="javascript:"]').length,
          sensitiveComments,
          generator: genMeta ? genMeta.getAttribute('content') : null,
        };
      } catch (err) {
        errors.push(
          A.createDiagnosticError({
            stage: 'html-parser',
            code: 'DOM_PARSE_ERROR',
            message: err.message,
            recoverable: true,
          })
        );
      }
    }

    if (Object.keys(headers).length > 0) {
      findings.push(...A.analyzeHeaders(headers, finalUrlObj));
      findings.push(...A.evaluateCorsHeaders(headers, null));
    }
    const cookieRes = A.analyzeCookieObjects(cookieList, finalUrlObj);
    findings.push(...cookieRes.findings);
    findings.push(...A.analyzeDomSignals(domSignals, finalUrlObj));
    await checkWellKnownBrowser(finalUrlObj.origin, errors, findings);

    const sorted = A.sortFindings(findings);
    const { score, grade, summary } = A.calculateScore(sorted, errors);

    return {
      scannedAt: new Date().toISOString(),
      durationMs: Date.now() - start,
      mode: 'chrome-url-fetch',
      target: {
        inputUrl: rawInput,
        finalUrl,
        resolvedIp: 'Browser Managed',
        statusCode,
        statusLine,
        redirectChain: [],
      },
      score,
      grade,
      summary,
      findings: sorted,
      errors,
      cookies: cookieRes.cookies,
      headers,
      tls: null,
    };
  }

  async function executeAudit(fn) {
    clearBanner();
    setBusy(true);
    try {
      const report = await fn();
      currentReport = report;
      renderReport(report);
      reportRoot.classList.remove('hidden');
    } catch (err) {
      showBanner(err.message || String(err));
    } finally {
      setBusy(false);
    }
  }

  scanForm.addEventListener('submit', (e) => {
    e.preventDefault();
    executeAudit(auditActiveTab);
  });

  scanCustomBtn.addEventListener('click', () => {
    const val = targetUrlInput.value.trim();
    if (!val) {
      showBanner('Enter a target URL first.');
      return;
    }
    executeAudit(() => auditCustomUrl(val));
  });

  demoBtn.addEventListener('click', () => {
    targetUrlInput.value = 'demo://vulnerable-app';
    executeAudit(async () => A.buildDemoReport());
  });

  function renderReport(r) {
    const ring = document.getElementById('scoreRing');
    ring.className = 'score-ring';
    if (r.score >= 80) ring.classList.add('grade-good');
    else if (r.score >= 60) ring.classList.add('grade-warn');
    else ring.classList.add('grade-bad');

    document.getElementById('gradeValue').textContent = r.grade;
    document.getElementById('scoreValue').textContent = `${r.score}/100`;

    const t = r.target || {};
    document.getElementById('metaUrl').textContent = t.finalUrl || t.inputUrl || 'N/A';
    document.getElementById('metaStatus').textContent = `${t.statusCode || 'N/A'} | ${t.resolvedIp || 'Browser'}`;
    document.getElementById('metaMode').textContent = `${r.mode || 'backend'} (${r.durationMs}ms)`;

    const s = r.summary || {};
    const errs = r.errors || [];
    const tiles = [
      { key: 'critical', label: 'Critical', count: s.critical || 0 },
      { key: 'high', label: 'High', count: s.high || 0 },
      { key: 'medium', label: 'Medium', count: s.medium || 0 },
      { key: 'low', label: 'Low', count: s.low || 0 },
      { key: 'info', label: 'Info', count: s.info || 0 },
      { key: 'errors', label: 'Errors', count: errs.length },
    ];

    const tilesEl = document.getElementById('severityTiles');
    tilesEl.innerHTML = tiles
      .map(
        (tile) => `
        <button type="button" class="sev-tile ${tile.key}" data-key="${tile.key}">
          <span class="count">${tile.count}</span>
          <span class="label">${tile.label}</span>
        </button>
      `
      )
      .join('');

    tilesEl.querySelectorAll('.sev-tile').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (btn.dataset.key === 'errors') {
          switchTab('errors');
        } else {
          severityFilter.value = btn.dataset.key;
          renderFindings();
          switchTab('findings');
        }
      });
    });

    document.getElementById('cntFindings').textContent = (r.findings || []).length;
    document.getElementById('cntErrors').textContent = errs.length;
    document.getElementById('errInlineCount').textContent = errs.length;

    const errPanel = document.getElementById('errorsHighlight');
    errPanel.classList.toggle('hidden', errs.length === 0);
    document.getElementById('errorsQuickList').innerHTML = renderErrorItems(errs.slice(0, 3));
    document.getElementById('errorsFullList').innerHTML =
      errs.length > 0 ? renderErrorItems(errs) : '<p class="muted">No transport, network, or parser errors detected.</p>';

    renderFindings();
    renderCookiesAndHeaders(r.cookies || [], r.headers || {});
    renderTlsInfo(r.tls);
  }

  function renderErrorItems(errs) {
    return errs
      .map(
        (e) => `
      <div class="error-item ${e.recoverable ? 'recoverable' : ''}">
        <div>
          <span class="pill pill-critical">${escapeHtml(e.code)}</span>
          <span class="pill pill-stage">${escapeHtml(e.stage)}</span>
        </div>
        <div style="margin-top:4px">${escapeHtml(e.message)}</div>
      </div>
    `
      )
      .join('');
  }

  function renderFindings() {
    const listEl = document.getElementById('findingsList');
    if (!currentReport) return;
    const q = searchInput.value.trim().toLowerCase();
    const sev = severityFilter.value;

    const items = (currentReport.findings || []).filter((f) => {
      if (sev !== 'all' && f.severity !== sev) return false;
      if (q) {
        const hay = `${f.title} ${f.description} ${f.evidence || ''} ${f.cwe || ''} ${f.category}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (items.length === 0) {
      listEl.innerHTML = '<div class="card muted">No findings match the current filter.</div>';
      return;
    }

    listEl.innerHTML = items
      .map(
        (f) => `
      <article class="finding-card">
        <button type="button" class="finding-header">
          <div class="finding-title-group">
            <span class="pill pill-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
            <span class="pill pill-stage">${escapeHtml(f.category)}</span>
            ${f.cwe ? `<span class="pill pill-stage">${escapeHtml(f.cwe)}</span>` : ''}
            <span class="finding-title">${escapeHtml(f.title)}</span>
          </div>
          <span class="muted">Details</span>
        </button>
        <div class="finding-body hidden">
          <div>${escapeHtml(f.description)}</div>
          ${f.evidence ? `<pre class="code-block">${escapeHtml(f.evidence)}</pre>` : ''}
          ${f.remediation ? `<div><strong>Remediation:</strong> ${escapeHtml(f.remediation)}</div>` : ''}
        </div>
      </article>
    `
      )
      .join('');

    listEl.querySelectorAll('.finding-header').forEach((btn) => {
      btn.addEventListener('click', () => {
        const body = btn.nextElementSibling;
        const hidden = body.classList.toggle('hidden');
        btn.lastElementChild.textContent = hidden ? 'Details' : 'Hide';
      });
    });
  }

  searchInput.addEventListener('input', renderFindings);
  severityFilter.addEventListener('change', renderFindings);

  function renderCookiesAndHeaders(cookies, headers) {
    const cEl = document.getElementById('cookiesContainer');
    cEl.innerHTML =
      cookies.length === 0
        ? '<p class="muted">No cookies found for this URL.</p>'
        : `<table class="data-table"><thead><tr><th>Name</th><th>HttpOnly</th><th>Secure</th><th>SameSite</th></tr></thead><tbody>${cookies
            .map(
              (c) => `<tr><td class="mono">${escapeHtml(c.name)}</td><td>${c.httpOnly ? '<span class="pill pill-ok">Yes</span>' : '<span class="pill pill-high">No</span>'}</td><td>${c.secure ? '<span class="pill pill-ok">Yes</span>' : '<span class="pill pill-high">No</span>'}</td><td class="mono">${escapeHtml(c.sameSite || '<missing>')}</td></tr>`
            )
            .join('')}</tbody></table>`;

    const hEl = document.getElementById('headersContainer');
    const entries = Object.entries(headers || {});
    hEl.innerHTML =
      entries.length === 0
        ? '<p class="muted">No response headers captured yet. Reload the tab while the extension is active or click Scan URL.</p>'
        : `<table class="data-table"><thead><tr><th>Header</th><th>Value</th></tr></thead><tbody>${entries
            .map(([k, v]) => `<tr><td class="mono">${escapeHtml(k)}</td><td class="mono">${escapeHtml(Array.isArray(v) ? v.join('\n') : v)}</td></tr>`)
            .join('')}</tbody></table>`;
  }

  function renderTlsInfo(tls) {
    const el = document.getElementById('tlsContainer');
    if (!tls) {
      el.innerHTML =
        '<h3>TLS Socket &amp; Certificate Details</h3><p class="muted">Browser extensions cannot open raw TLS sockets directly. Chrome network/TLS errors still appear in the All Errors tab, or enable "Use Sentinel Backend API" above for deep cipher/certificate inspection.</p>';
      return;
    }
    const cert = tls.certificate || {};
    el.innerHTML = `
      <h3>TLS Handshake &amp; Certificate</h3>
      <table class="data-table">
        <tbody>
          <tr><th>Protocol</th><td class="mono">${escapeHtml(tls.protocol || 'Unknown')}</td></tr>
          <tr><th>Cipher</th><td class="mono">${escapeHtml(tls.cipher ? tls.cipher.name : 'Unknown')}</td></tr>
          <tr><th>Trusted</th><td>${tls.authorized ? '<span class="pill pill-ok">Trusted</span>' : `<span class="pill pill-critical">${escapeHtml(tls.authorizationError || 'Untrusted')}</span>`}</td></tr>
          <tr><th>Valid To</th><td class="mono">${escapeHtml(cert.validTo || 'N/A')}</td></tr>
          <tr><th>Key Bits</th><td class="mono">${escapeHtml(cert.bits || 'N/A')}</td></tr>
        </tbody>
      </table>
    `;
  }

  // Exports
  function downloadBlob(name, content, type) {
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function safeCsv(v) {
    let s = String(v ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return `"${s.replace(/"/g, '""')}"`;
  }

  document.getElementById('exportJsonBtn').addEventListener('click', () => {
    if (!currentReport) return;
    downloadBlob(`sentinel-chrome-audit-${Date.now()}.json`, JSON.stringify(currentReport, null, 2), 'application/json');
  });

  document.getElementById('exportCsvBtn').addEventListener('click', () => {
    if (!currentReport) return;
    const rows = [['Type', 'Severity/Code', 'Category/Stage', 'Title/Message', 'CWE', 'Evidence', 'Remediation']];
    for (const e of currentReport.errors || []) rows.push(['ERROR', e.code, e.stage, e.message, '', '', '']);
    for (const f of currentReport.findings || []) rows.push(['FINDING', f.severity, f.category, f.title, f.cwe || '', f.evidence || '', f.remediation || '']);
    downloadBlob(`sentinel-chrome-audit-${Date.now()}.csv`, rows.map((r) => r.map(safeCsv).join(',')).join('\r\n'), 'text/csv');
  });

  document.getElementById('exportHtmlBtn').addEventListener('click', () => {
    if (!currentReport) return;
    const r = currentReport;
    const html = `<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Sentinel Audit</title><style>body{font-family:system-ui,sans-serif;margin:2rem}pre{background:#f3f4f6;padding:8px;white-space:pre-wrap}</style></head><body><h1>Sentinel Audit Report</h1><p><strong>Target:</strong> ${escapeHtml(r.target?.finalUrl || r.target?.inputUrl)} | <strong>Score:</strong> ${r.score}/100 (${escapeHtml(r.grade)})</p><h2>Errors (${(r.errors || []).length})</h2>${(r.errors || []).map((e) => `<p><strong>[${escapeHtml(e.code)} / ${escapeHtml(e.stage)}]</strong> ${escapeHtml(e.message)}</p>`).join('')}<h2>Findings (${(r.findings || []).length})</h2>${(r.findings || []).map((f) => `<div><h3>[${escapeHtml(f.severity.toUpperCase())}] ${escapeHtml(f.title)}</h3><p>${escapeHtml(f.description)}</p>${f.evidence ? `<pre>${escapeHtml(f.evidence)}</pre>` : ''}</div>`).join('')}</body></html>`;
    downloadBlob(`sentinel-chrome-audit-${Date.now()}.html`, html, 'text/html');
  });
})();
