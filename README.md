# Sentinel Passive Audit

A defensive **Website Passive Security & Vulnerability Audit Dashboard** built with Node.js, Express, and a zero-inline-script HTML/CSS/JS client.

## What It Checks (Passive & Read-Only)

- **Transport & TLS/SSL (`src/scanner/tlsAnalyzer.js`)**: Protocol version (TLS 1.0/1.1/1.2/1.3), weak cipher suites, certificate expiration & key strength, trust chain & hostname mismatch, and unencrypted HTTP transport.
- **Security Headers (`src/scanner/headerAnalyzer.js`)**: HSTS, Content-Security-Policy (directives like `'unsafe-inline'`, `'unsafe-eval'`, `*`, `data:`, `object-src`, `base-uri`), `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP/CORP, and server/framework version disclosure (`Server`, `X-Powered-By`, etc.).
- **Cookies (`src/scanner/cookieAnalyzer.js`)**: `HttpOnly`, `Secure`, and `SameSite` attribute checks with automatic secret-value redaction.
- **CORS Policy (`src/scanner/corsAnalyzer.js`)**: Wildcard `*` with credentials, arbitrary `Origin` reflection, `null` origin allowance, and missing `Vary: Origin`.
- **HTML & Client Posture (`src/scanner/htmlAnalyzer.js`)**: Active & passive mixed content, missing Subresource Integrity (`integrity`) on external assets, insecure `http://` or `GET` password forms, reverse tabnabbing (`target="_blank"` without `noopener`), inline event handlers, and sensitive keywords in HTML comments.
- **Well-Known Metadata (`src/scanner/wellKnownAnalyzer.js`)**: `/.well-known/security.txt` (RFC 9116) and `/robots.txt` sensitive path exposure.
- **Full Error Capture (`src/scanner/ssrfGuard.js`, `src/scanner/index.js`)**: Surfaces URL validation, SSRF blocks, DNS failures, timeouts, TLS handshake failures, redirect loops, HTTP 4xx/5xx statuses, and parser errors directly in the diagnostic error log.

## Quick Start

```bash
npm install
npm start
```

Then open `http://127.0.0.1:3000` in your browser. You can enter an authorized domain URL or click **Demo Vulnerable Target** (`demo://vulnerable-app`) to inspect an offline full diagnostic report.

## Chrome Extension (Manifest V3)

The `chrome-extension/` folder is a standalone Manifest V3 Chrome Extension that audits the active browser tab (headers via `chrome.webRequest`, cookies via `chrome.cookies`, live DOM via `chrome.scripting`, `.well-known` checks, and Chrome network/TLS errors), with an optional setting to connect to the Node.js backend for raw TLS socket/certificate inspection.

### Install Unpacked in Chrome
1. Open `chrome://extensions` in Google Chrome.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select `d:\project\chrome-extension`.
4. Pin **Sentinel Passive Audit** to your toolbar and click **Audit Active Tab**.

### Package for Chrome Web Store
```bash
npm run zip:extension
```
This creates `dist/sentinel-chrome-extension.zip` ready to upload in the Chrome Web Store Developer Dashboard.

## Running Tests

```bash
npm test
```
