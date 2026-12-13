/**
 * Manifest V3 Service Worker for Sentinel Passive Security Audit.
 * Passively observes main_frame response headers, redirects, and network/TLS errors per tab.
 */

const tabCaptures = new Map();

function ensureCapture(tabId) {
  if (!tabCaptures.has(tabId)) {
    tabCaptures.set(tabId, {
      url: null,
      statusCode: null,
      statusLine: null,
      ip: null,
      headers: {},
      redirectChain: [],
      networkErrors: [],
      capturedAt: null,
    });
  }
  return tabCaptures.get(tabId);
}

function headersArrayToMap(responseHeaders = []) {
  const out = {};
  for (const h of responseHeaders) {
    if (!h || !h.name) continue;
    const key = h.name.toLowerCase();
    const val = h.value || '';
    if (Object.prototype.hasOwnProperty.call(out, key)) {
      if (Array.isArray(out[key])) out[key].push(val);
      else out[key] = [out[key], val];
    } else {
      out[key] = val;
    }
  }
  return out;
}

chrome.webRequest.onBeforeRequest.addListener(
  (details) => {
    if (details.tabId < 0) return;
    tabCaptures.set(details.tabId, {
      url: details.url,
      statusCode: null,
      statusLine: null,
      ip: null,
      headers: {},
      redirectChain: [],
      networkErrors: [],
      capturedAt: new Date().toISOString(),
    });
  },
  { urls: ['http://*/*', 'https://*/*'], types: ['main_frame'] }
);

chrome.webRequest.onBeforeRedirect.addListener(
  (details) => {
    if (details.tabId < 0) return;
    const cap = ensureCapture(details.tabId);
    cap.redirectChain.push({
      hop: cap.redirectChain.length + 1,
      from: details.url,
      to: details.redirectUrl,
      statusCode: details.statusCode,
    });
  },
  { urls: ['http://*/*', 'https://*/*'], types: ['main_frame'] }
);

chrome.webRequest.onHeadersReceived.addListener(
  (details) => {
    if (details.tabId < 0) return;
    const cap = ensureCapture(details.tabId);
    cap.url = details.url;
    cap.statusCode = details.statusCode;
    cap.statusLine = details.statusLine;
    cap.ip = details.ip || null;
    cap.headers = headersArrayToMap(details.responseHeaders);
    cap.capturedAt = new Date().toISOString();
  },
  { urls: ['http://*/*', 'https://*/*'], types: ['main_frame'] },
  ['responseHeaders', 'extraHeaders']
);

chrome.webRequest.onErrorOccurred.addListener(
  (details) => {
    if (details.tabId < 0) return;
    const cap = ensureCapture(details.tabId);
    cap.url = details.url;
    cap.networkErrors.push({
      stage: 'chrome-network',
      code: details.error || 'NET_ERROR',
      message: `Browser network/TLS error for ${details.url}: ${details.error}`,
      details: { ip: details.ip || null, fromCache: Boolean(details.fromCache) },
      recoverable: false,
      timestamp: new Date().toISOString(),
    });
  },
  { urls: ['http://*/*', 'https://*/*'], types: ['main_frame'] }
);

chrome.tabs.onRemoved.addListener((tabId) => {
  tabCaptures.delete(tabId);
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg && msg.type === 'GET_TAB_CAPTURE') {
    sendResponse({ capture: tabCaptures.get(msg.tabId) || null });
  }
  return false;
});
