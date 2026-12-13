/**
 * Browser-compatible Passive Security Analyzers for Sentinel Chrome Extension.
 * Also supports CommonJS export for automated testing in Node.
 */

(function (root) {
  const SEVERITY_ORDER = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
  const SEVERITY_PENALTY = { critical: 25, high: 15, medium: 8, low: 3, info: 0 };
  const SESSION_COOKIE_REGEX = /(sess|sid|auth|token|jwt|login|csrf|xsrf|user|account|connect\.sid|phpsessid|jsessionid|asp\.net_sessionid)/i;
  const SENSITIVE_COMMENT_REGEX = /\b(password|passwd|secret|api[_-]?key|access[_-]?token|private[_-]?key|todo|fixme|hack|staging|internal)\b/i;

  function createFinding({
    id,
    title,
    severity = 'info',
    category = 'General',
    cwe = null,
    owasp = null,
    description,
    evidence = null,
    remediation = null,
    codeSnippet = null,
  }) {
    return {
      id,
      title,
      severity: SEVERITY_ORDER[severity] ? severity : 'info',
      category,
      cwe,
      owasp,
      description,
      evidence,
      remediation,
      codeSnippet,
    };
  }

  function createDiagnosticError({
    stage,
    code = 'UNKNOWN_ERROR',
    message,
    details = null,
    recoverable = false,
  }) {
    return {
      stage,
      code,
      message,
      details,
      recoverable,
      timestamp: new Date().toISOString(),
    };
  }

  function calculateScore(findings = [], errors = []) {
    let penalty = 0;
    for (const f of findings) penalty += SEVERITY_PENALTY[f.severity] || 0;
    for (const err of errors) penalty += err.recoverable ? 3 : 15;

    const score = Math.max(0, Math.min(100, 100 - penalty));
    let grade = 'F';
    if (score >= 95) grade = 'A+';
    else if (score >= 88) grade = 'A';
    else if (score >= 80) grade = 'B+';
    else if (score >= 70) grade = 'B';
    else if (score >= 60) grade = 'C';
    else if (score >= 45) grade = 'D';

    const summary = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
      totalFindings: findings.length,
      totalErrors: errors.length,
    };
    for (const f of findings) {
      if (Object.prototype.hasOwnProperty.call(summary, f.severity)) {
        summary[f.severity] += 1;
      }
    }
    return { score, grade, summary };
  }

  function sortFindings(findings = []) {
    return [...findings].sort(
      (a, b) => (SEVERITY_ORDER[b.severity] || 0) - (SEVERITY_ORDER[a.severity] || 0)
    );
  }

  function normalizeHeaders(raw = {}) {
    const out = {};
    for (const [k, v] of Object.entries(raw || {})) {
      out[k.toLowerCase()] = v;
    }
    return out;
  }

  function getHeader(headers, name) {
    const val = headers[name.toLowerCase()];
    return Array.isArray(val) ? val.join(', ') : val;
  }

  function parseCsp(cspHeader) {
    const directives = new Map();
    if (!cspHeader || typeof cspHeader !== 'string') return directives;
    for (const part of cspHeader.split(';')) {
      const trimmed = part.trim();
      if (!trimmed) continue;
      const tokens = trimmed.split(/\s+/);
      const name = tokens[0].toLowerCase();
      if (!directives.has(name)) directives.set(name, tokens.slice(1));
    }
    return directives;
  }

  function analyzeHeaders(rawHeaders = {}, targetUrl) {
    const headers = normalizeHeaders(rawHeaders);
    const findings = [];
    const isHttps = targetUrl && targetUrl.protocol === 'https:';

    if (targetUrl && targetUrl.protocol === 'http:') {
      findings.push(
        createFinding({
          id: 'HTTPS_NOT_USED',
          title: 'Insecure Unencrypted HTTP Transport',
          severity: 'critical',
          category: 'Transport / TLS',
          cwe: 'CWE-319',
          owasp: 'A02:2021 Cryptographic Failures',
          description: `The page "${targetUrl.href}" uses unencrypted HTTP. Traffic, credentials, and cookies are exposed to eavesdropping and tampering.`,
          evidence: `Protocol: ${targetUrl.protocol}`,
          remediation: 'Serve the site over HTTPS and redirect all HTTP requests to HTTPS.',
        })
      );
    }

    const hsts = getHeader(headers, 'strict-transport-security');
    if (isHttps) {
      if (!hsts) {
        findings.push(
          createFinding({
            id: 'HEADER_MISSING_HSTS',
            title: 'Missing Strict-Transport-Security (HSTS) Header',
            severity: 'medium',
            category: 'Security Headers',
            cwe: 'CWE-319',
            owasp: 'A05:2021 Security Misconfiguration',
            description: 'HSTS is missing over HTTPS, leaving initial navigations exposed to SSL-stripping.',
            evidence: 'Strict-Transport-Security: <missing>',
            remediation: 'Send Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
            codeSnippet: 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
          })
        );
      } else {
        const match = /max-age\s*=\s*(\d+)/i.exec(hsts);
        const maxAge = match ? Number(match[1]) : 0;
        if (!match || maxAge < 31536000) {
          findings.push(
            createFinding({
              id: 'HEADER_HSTS_SHORT_MAX_AGE',
              title: `HSTS max-age Below Recommended 1 Year (${maxAge}s)`,
              severity: maxAge === 0 ? 'medium' : 'low',
              category: 'Security Headers',
              cwe: 'CWE-319',
              owasp: 'A05:2021 Security Misconfiguration',
              description: 'HSTS max-age should be at least 31536000 seconds (365 days).',
              evidence: `Strict-Transport-Security: ${hsts}`,
              remediation: 'Increase HSTS max-age to 31536000 or higher.',
            })
          );
        }
      }
    }

    const csp = getHeader(headers, 'content-security-policy');
    const cspReportOnly = getHeader(headers, 'content-security-policy-report-only');
    const cspDirectives = parseCsp(csp);

    if (!csp) {
      findings.push(
        createFinding({
          id: 'HEADER_MISSING_CSP',
          title: cspReportOnly
            ? 'CSP Only Configured in Report-Only Mode (Not Enforced)'
            : 'Missing Content-Security-Policy (CSP) Header',
          severity: cspReportOnly ? 'low' : 'high',
          category: 'Security Headers',
          cwe: 'CWE-693',
          owasp: 'A05:2021 Security Misconfiguration',
          description: 'Without an enforced Content-Security-Policy, browsers have no script/frame restriction defense against XSS.',
          evidence: cspReportOnly ? `Content-Security-Policy-Report-Only: ${cspReportOnly}` : 'Content-Security-Policy: <missing>',
          remediation: "Add a strict Content-Security-Policy restricting script-src, object-src 'none', base-uri, and frame-ancestors.",
          codeSnippet: "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
        })
      );
    } else {
      const scriptSrc = cspDirectives.get('script-src') || cspDirectives.get('default-src') || [];
      const objectSrc = cspDirectives.get('object-src') || cspDirectives.get('default-src') || [];
      if (scriptSrc.includes("'unsafe-inline'") || scriptSrc.includes("'unsafe-eval'")) {
        findings.push(
          createFinding({
            id: 'HEADER_CSP_UNSAFE_SCRIPT',
            title: "Weak CSP Allows 'unsafe-inline' or 'unsafe-eval'",
            severity: 'medium',
            category: 'Security Headers',
            cwe: 'CWE-693',
            owasp: 'A05:2021 Security Misconfiguration',
            description: "CSP script-src permits 'unsafe-inline' or 'unsafe-eval', weakening XSS protection.",
            evidence: `Content-Security-Policy: ${csp}`,
            remediation: "Use cryptographic nonces or SHA-256 hashes instead of 'unsafe-inline'/'unsafe-eval'.",
          })
        );
      }
      if (scriptSrc.includes('*') || (cspDirectives.get('default-src') || []).includes('*')) {
        findings.push(
          createFinding({
            id: 'HEADER_CSP_WILDCARD',
            title: 'Overly Permissive Wildcard (*) in CSP',
            severity: 'medium',
            category: 'Security Headers',
            cwe: 'CWE-693',
            owasp: 'A05:2021 Security Misconfiguration',
            description: 'Wildcard (*) in script-src or default-src allows loading resources from any origin.',
            evidence: `Content-Security-Policy: ${csp}`,
            remediation: "Replace '*' with explicit trusted origins or 'self'.",
          })
        );
      }
      if (scriptSrc.includes('data:')) {
        findings.push(
          createFinding({
            id: 'HEADER_CSP_DATA_URI',
            title: 'CSP Allows data: URIs in script-src',
            severity: 'medium',
            category: 'Security Headers',
            cwe: 'CWE-693',
            owasp: 'A05:2021 Security Misconfiguration',
            description: 'Allowing data: in script-src lets attackers load base64-encoded scripts if injection occurs.',
            evidence: `Content-Security-Policy: ${csp}`,
            remediation: 'Remove data: from script-src.',
          })
        );
      }
      if (!cspDirectives.has('object-src') || (!objectSrc.includes("'none'") && objectSrc.length > 0)) {
        findings.push(
          createFinding({
            id: 'HEADER_CSP_OBJECT_SRC',
            title: "CSP Missing object-src 'none' Directive",
            severity: 'low',
            category: 'Security Headers',
            cwe: 'CWE-693',
            owasp: 'A05:2021 Security Misconfiguration',
            description: "Setting object-src 'none' blocks legacy plugin elements.",
            evidence: `Content-Security-Policy: ${csp}`,
            remediation: "Add object-src 'none'; to your CSP.",
          })
        );
      }
    }

    const xfo = getHeader(headers, 'x-frame-options');
    if (!xfo && !cspDirectives.has('frame-ancestors')) {
      findings.push(
        createFinding({
          id: 'HEADER_MISSING_CLICKJACKING_PROTECTION',
          title: 'Missing Clickjacking Protection (X-Frame-Options / CSP frame-ancestors)',
          severity: 'medium',
          category: 'Security Headers',
          cwe: 'CWE-1021',
          owasp: 'A05:2021 Security Misconfiguration',
          description: 'External sites can embed this page inside a hidden iframe (clickjacking).',
          evidence: 'X-Frame-Options: <missing>; CSP frame-ancestors: <missing>',
          remediation: "Set X-Frame-Options: SAMEORIGIN and CSP frame-ancestors 'self'.",
        })
      );
    }

    const xcto = getHeader(headers, 'x-content-type-options');
    if (!xcto || xcto.trim().toLowerCase() !== 'nosniff') {
      findings.push(
        createFinding({
          id: 'HEADER_MISSING_XCTO',
          title: 'Missing or Invalid X-Content-Type-Options Header',
          severity: 'medium',
          category: 'Security Headers',
          cwe: 'CWE-16',
          owasp: 'A05:2021 Security Misconfiguration',
          description: 'Browsers may MIME-sniff responses away from their declared Content-Type.',
          evidence: xcto ? `X-Content-Type-Options: ${xcto}` : 'X-Content-Type-Options: <missing>',
          remediation: 'Send X-Content-Type-Options: nosniff.',
        })
      );
    }

    const referrer = getHeader(headers, 'referrer-policy');
    if (!referrer || ['unsafe-url', 'no-referrer-when-downgrade', 'origin'].includes(referrer.trim().toLowerCase())) {
      findings.push(
        createFinding({
          id: referrer ? 'HEADER_WEAK_REFERRER_POLICY' : 'HEADER_MISSING_REFERRER_POLICY',
          title: referrer ? `Permissive Referrer-Policy (${referrer})` : 'Missing Referrer-Policy Header',
          severity: 'low',
          category: 'Security Headers',
          cwe: 'CWE-200',
          owasp: 'A05:2021 Security Misconfiguration',
          description: 'URL paths or query parameters may leak in Referer headers across origins.',
          evidence: referrer ? `Referrer-Policy: ${referrer}` : 'Referrer-Policy: <missing>',
          remediation: 'Set Referrer-Policy: strict-origin-when-cross-origin.',
        })
      );
    }

    if (!getHeader(headers, 'permissions-policy') && !getHeader(headers, 'feature-policy')) {
      findings.push(
        createFinding({
          id: 'HEADER_MISSING_PERMISSIONS_POLICY',
          title: 'Missing Permissions-Policy Header',
          severity: 'low',
          category: 'Security Headers',
          cwe: 'CWE-693',
          owasp: 'A05:2021 Security Misconfiguration',
          description: 'Browser features (camera, microphone, geolocation) are not explicitly restricted.',
          evidence: 'Permissions-Policy: <missing>',
          remediation: 'Add Permissions-Policy: camera=(), microphone=(), geolocation=().',
        })
      );
    }

    for (const hName of ['x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator']) {
      const val = getHeader(headers, hName);
      if (val) {
        findings.push(
          createFinding({
            id: `HEADER_INFO_DISCLOSURE_${hName.toUpperCase().replace(/[^A-Z0-9]/g, '_')}`,
            title: `Server Technology Disclosure via ${hName}`,
            severity: 'low',
            category: 'Information Disclosure',
            cwe: 'CWE-200',
            owasp: 'A05:2021 Security Misconfiguration',
            description: `The "${hName}" header exposes backend technology ("${val}").`,
            evidence: `${hName}: ${val}`,
            remediation: `Remove the "${hName}" response header.`,
          })
        );
      }
    }

    const serverHeader = getHeader(headers, 'server');
    if (serverHeader && /\d+\.\d+/.test(serverHeader)) {
      findings.push(
        createFinding({
          id: 'HEADER_SERVER_VERSION_DISCLOSURE',
          title: 'Web Server Version Disclosed in Server Header',
          severity: 'low',
          category: 'Information Disclosure',
          cwe: 'CWE-200',
          owasp: 'A05:2021 Security Misconfiguration',
          description: `The Server header exposes version numbers ("${serverHeader}").`,
          evidence: `Server: ${serverHeader}`,
          remediation: 'Suppress version tokens (e.g., server_tokens off; in Nginx).',
        })
      );
    }

    return findings;
  }

  function normalizeSameSite(rawSameSite) {
    if (!rawSameSite || rawSameSite === 'unspecified') return null;
    if (rawSameSite === 'no_restriction') return 'none';
    return String(rawSameSite).toLowerCase();
  }

  function analyzeCookieObjects(cookieObjects = [], targetUrl) {
    const findings = [];
    const normalized = [];
    const isHttps = targetUrl && targetUrl.protocol === 'https:';

    for (const c of cookieObjects) {
      const name = c.name;
      if (!name) continue;
      const sameSite = normalizeSameSite(c.sameSite);
      const item = {
        name,
        httpOnly: Boolean(c.httpOnly),
        secure: Boolean(c.secure),
        sameSite,
        domain: c.domain || null,
        path: c.path || '/',
      };
      normalized.push(item);

      const isSessionLike = SESSION_COOKIE_REGEX.test(name);
      const evidence = `${name}=<redacted>; Path=${item.path}; HttpOnly=${item.httpOnly}; Secure=${item.secure}; SameSite=${sameSite || '<missing>'}`;

      if (!item.httpOnly) {
        findings.push(
          createFinding({
            id: `COOKIE_MISSING_HTTPONLY_${name}`,
            title: `Cookie "${name}" Missing HttpOnly Flag`,
            severity: isSessionLike ? 'high' : 'medium',
            category: 'Cookie Security',
            cwe: 'CWE-1004',
            owasp: 'A05:2021 Security Misconfiguration',
            description: `Cookie "${name}" is readable by JavaScript via document.cookie.`,
            evidence,
            remediation: 'Set the HttpOnly flag on sensitive and session cookies.',
          })
        );
      }

      if (!item.secure) {
        findings.push(
          createFinding({
            id: `COOKIE_MISSING_SECURE_${name}`,
            title: `Cookie "${name}" Missing Secure Flag`,
            severity: isHttps || isSessionLike ? 'high' : 'medium',
            category: 'Cookie Security',
            cwe: 'CWE-614',
            owasp: 'A02:2021 Cryptographic Failures',
            description: `Cookie "${name}" may be transmitted over unencrypted HTTP.`,
            evidence,
            remediation: 'Set the Secure flag so the cookie is only sent over HTTPS.',
          })
        );
      }

      if (!sameSite) {
        findings.push(
          createFinding({
            id: `COOKIE_MISSING_SAMESITE_${name}`,
            title: `Cookie "${name}" Missing SameSite Attribute`,
            severity: isSessionLike ? 'medium' : 'low',
            category: 'Cookie Security',
            cwe: 'CWE-352',
            owasp: 'A01:2021 Broken Access Control',
            description: `Cookie "${name}" omits SameSite, reducing CSRF defense-in-depth.`,
            evidence,
            remediation: 'Explicitly set SameSite=Lax or SameSite=Strict.',
          })
        );
      } else if (sameSite === 'none' && !item.secure) {
        findings.push(
          createFinding({
            id: `COOKIE_SAMESITE_NONE_INSECURE_${name}`,
            title: `Cookie "${name}" Uses SameSite=None Without Secure`,
            severity: 'high',
            category: 'Cookie Security',
            cwe: 'CWE-614',
            owasp: 'A05:2021 Security Misconfiguration',
            description: 'Browsers reject SameSite=None cookies that lack the Secure flag.',
            evidence,
            remediation: 'Add Secure or switch to SameSite=Lax.',
          })
        );
      }
    }

    return { findings, cookies: normalized };
  }

  function evaluateCorsHeaders(rawHeaders = {}, probeOrigin = null) {
    const headers = normalizeHeaders(rawHeaders);
    const findings = [];
    const acao = getHeader(headers, 'access-control-allow-origin');
    const acac = getHeader(headers, 'access-control-allow-credentials');
    const vary = getHeader(headers, 'vary') || '';
    if (!acao) return findings;

    const trimmed = acao.trim();
    const creds = String(acac || '').trim().toLowerCase() === 'true';

    if (trimmed === '*' && creds) {
      findings.push(
        createFinding({
          id: 'CORS_WILDCARD_WITH_CREDENTIALS',
          title: 'Dangerous CORS Wildcard (*) Combined with Allow-Credentials',
          severity: 'critical',
          category: 'CORS Policy',
          cwe: 'CWE-942',
          owasp: 'A05:2021 Security Misconfiguration',
          description: 'Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true signals a broken CORS policy.',
          evidence: `Access-Control-Allow-Origin: ${acao}; Access-Control-Allow-Credentials: ${acac}`,
          remediation: 'Use an explicit allowlist of trusted origins.',
        })
      );
    } else if (trimmed === '*') {
      findings.push(
        createFinding({
          id: 'CORS_WILDCARD_ORIGIN',
          title: 'Permissive CORS Wildcard (Access-Control-Allow-Origin: *)',
          severity: 'info',
          category: 'CORS Policy',
          cwe: 'CWE-942',
          owasp: 'A05:2021 Security Misconfiguration',
          description: 'Any site can read responses from this endpoint cross-origin.',
          evidence: 'Access-Control-Allow-Origin: *',
          remediation: 'Confirm only public data is exposed, or restrict to trusted origins.',
        })
      );
    }

    if (probeOrigin && trimmed === probeOrigin) {
      findings.push(
        createFinding({
          id: 'CORS_ARBITRARY_ORIGIN_REFLECTION',
          title: creds
            ? 'CORS Reflects Untrusted Arbitrary Origin with Credentials'
            : 'CORS Reflects Untrusted Arbitrary Origin',
          severity: creds ? 'critical' : 'medium',
          category: 'CORS Policy',
          cwe: 'CWE-942',
          owasp: 'A01:2021 Broken Access Control',
          description: `Server reflected untrusted Origin (${probeOrigin}) in Access-Control-Allow-Origin.`,
          evidence: `Access-Control-Allow-Origin: ${acao}${acac ? `; Access-Control-Allow-Credentials: ${acac}` : ''}`,
          remediation: 'Validate Origin against a strict allowlist instead of echoing it.',
        })
      );
    }

    if (trimmed.toLowerCase() === 'null') {
      findings.push(
        createFinding({
          id: 'CORS_NULL_ORIGIN_ALLOWED',
          title: 'CORS Allows Dangerous "null" Origin',
          severity: creds ? 'high' : 'medium',
          category: 'CORS Policy',
          cwe: 'CWE-942',
          owasp: 'A05:2021 Security Misconfiguration',
          description: 'Access-Control-Allow-Origin: null permits sandboxed iframes to read responses.',
          evidence: `Access-Control-Allow-Origin: ${acao}`,
          remediation: 'Disallow "null" in CORS allowlists.',
        })
      );
    }

    if (trimmed !== '*' && !/\borigin\b/i.test(vary)) {
      findings.push(
        createFinding({
          id: 'CORS_MISSING_VARY_ORIGIN',
          title: 'Dynamic CORS Response Missing "Vary: Origin"',
          severity: 'low',
          category: 'CORS Policy',
          cwe: 'CWE-444',
          owasp: 'A05:2021 Security Misconfiguration',
          description: 'Omitting Vary: Origin on origin-specific CORS responses risks cache poisoning.',
          evidence: `Access-Control-Allow-Origin: ${acao}; Vary: ${vary || '<missing>'}`,
          remediation: 'Add Vary: Origin to CORS responses.',
        })
      );
    }

    return findings;
  }

  function analyzeDomSignals(signals, targetUrl) {
    const findings = [];
    if (!signals) return findings;
    const isHttps = targetUrl && targetUrl.protocol === 'https:';

    if (isHttps && signals.activeMixed && signals.activeMixed.length > 0) {
      findings.push(
        createFinding({
          id: 'HTML_ACTIVE_MIXED_CONTENT',
          title: `Active Mixed Content Detected (${signals.activeMixed.length} resource(s))`,
          severity: 'high',
          category: 'HTML / Transport',
          cwe: 'CWE-311',
          owasp: 'A02:2021 Cryptographic Failures',
          description: 'HTTPS page loads scripts, stylesheets, or iframes over unencrypted http://.',
          evidence: signals.activeMixed.slice(0, 10).join('\n'),
          remediation: 'Upgrade all embedded active resource URLs to https://.',
        })
      );
    }

    if (isHttps && signals.passiveMixed && signals.passiveMixed.length > 0) {
      findings.push(
        createFinding({
          id: 'HTML_PASSIVE_MIXED_CONTENT',
          title: `Passive Mixed Content Detected (${signals.passiveMixed.length} media resource(s))`,
          severity: 'medium',
          category: 'HTML / Transport',
          cwe: 'CWE-311',
          owasp: 'A02:2021 Cryptographic Failures',
          description: 'HTTPS page loads images/audio/video over unencrypted http://.',
          evidence: signals.passiveMixed.slice(0, 10).join('\n'),
          remediation: 'Upgrade media URLs to https://.',
        })
      );
    }

    if (signals.missingSri && signals.missingSri.length > 0) {
      findings.push(
        createFinding({
          id: 'HTML_MISSING_SRI',
          title: `External Scripts/Stylesheets Missing Subresource Integrity (${signals.missingSri.length})`,
          severity: 'medium',
          category: 'HTML / Supply Chain',
          cwe: 'CWE-353',
          owasp: 'A08:2021 Software and Data Integrity Failures',
          description: 'Cross-origin scripts or stylesheets lack an integrity="sha384-..." attribute.',
          evidence: signals.missingSri.slice(0, 10).join('\n'),
          remediation: 'Add integrity and crossorigin="anonymous" attributes to third-party assets.',
        })
      );
    }

    if (signals.insecureForms && signals.insecureForms.length > 0) {
      findings.push(
        createFinding({
          id: 'HTML_INSECURE_FORM_ACTION',
          title: 'Form Submits Data Over Unencrypted HTTP',
          severity: 'high',
          category: 'HTML / Transport',
          cwe: 'CWE-319',
          owasp: 'A02:2021 Cryptographic Failures',
          description: 'A form targets an http:// action URL, transmitting user data in cleartext.',
          evidence: signals.insecureForms.join('\n'),
          remediation: 'Change form action URLs to https://.',
        })
      );
    }

    if (signals.getPasswordForms && signals.getPasswordForms.length > 0) {
      findings.push(
        createFinding({
          id: 'HTML_PASSWORD_FORM_GET',
          title: 'Password Input Submitted via HTTP GET Method',
          severity: 'high',
          category: 'HTML / Authentication',
          cwe: 'CWE-598',
          owasp: 'A07:2021 Identification and Authentication Failures',
          description: 'Password form uses method="GET", exposing passwords in URLs and logs.',
          evidence: signals.getPasswordForms.join('\n'),
          remediation: 'Use method="POST" over HTTPS for authentication forms.',
        })
      );
    }

    if (signals.tabnabbingLinks && signals.tabnabbingLinks.length > 0) {
      findings.push(
        createFinding({
          id: 'HTML_TABNABBING_RISK',
          title: `External target="_blank" Links Missing rel="noopener" (${signals.tabnabbingLinks.length})`,
          severity: 'low',
          category: 'HTML / Client Security',
          cwe: 'CWE-1022',
          owasp: 'A05:2021 Security Misconfiguration',
          description: 'External target="_blank" links without rel="noopener noreferrer" expose window.opener in legacy browsers.',
          evidence: signals.tabnabbingLinks.slice(0, 8).join('\n'),
          remediation: 'Add rel="noopener noreferrer" to external target="_blank" links.',
        })
      );
    }

    if ((signals.inlineHandlerCount || 0) > 0 || (signals.jsLinkCount || 0) > 0) {
      findings.push(
        createFinding({
          id: 'HTML_INLINE_SCRIPT_HANDLERS',
          title: 'Inline Event Handlers or javascript: URIs Found',
          severity: 'info',
          category: 'HTML / Client Security',
          cwe: 'CWE-79',
          owasp: 'A03:2021 Injection',
          description: `Found ${signals.inlineHandlerCount || 0} inline on* handlers and ${signals.jsLinkCount || 0} javascript: URIs, blocking strict CSP.`,
          evidence: `Inline handlers: ${signals.inlineHandlerCount || 0}, javascript: URIs: ${signals.jsLinkCount || 0}`,
          remediation: 'Move inline event handlers to external JS files with addEventListener().',
        })
      );
    }

    if (signals.sensitiveComments && signals.sensitiveComments.length > 0) {
      findings.push(
        createFinding({
          id: 'HTML_SENSITIVE_COMMENTS',
          title: `Potentially Sensitive Keywords in HTML Comments (${signals.sensitiveComments.length})`,
          severity: 'low',
          category: 'Information Disclosure',
          cwe: 'CWE-615',
          owasp: 'A05:2021 Security Misconfiguration',
          description: 'HTML comments contain developer or credential-related keywords (TODO, password, secret, token, internal).',
          evidence: signals.sensitiveComments.slice(0, 5).join('\n---\n'),
          remediation: 'Strip internal comments from production HTML.',
        })
      );
    }

    if (signals.generator) {
      findings.push(
        createFinding({
          id: 'HTML_META_GENERATOR_DISCLOSURE',
          title: 'CMS/Framework Version Disclosed in <meta name="generator">',
          severity: 'info',
          category: 'Information Disclosure',
          cwe: 'CWE-200',
          owasp: 'A05:2021 Security Misconfiguration',
          description: `HTML meta generator exposes "${signals.generator}".`,
          evidence: `<meta name="generator" content="${signals.generator}">`,
          remediation: 'Remove the generator meta tag in production.',
        })
      );
    }

    return findings;
  }

  /**
   * Function injected into the active tab or executed against a parsed Document.
   */
  function collectDomSignalsFromPage(pageHref) {
    const base = new URL(pageHref || window.location.href);
    const isExt = (u) => {
      if (!u || u.startsWith('/') || u.startsWith('#') || u.startsWith('data:')) return false;
      try {
        return new URL(u, base).origin !== base.origin;
      } catch {
        return false;
      }
    };

    const activeMixed = [];
    const passiveMixed = [];
    const missingSri = [];
    const insecureForms = [];
    const getPasswordForms = [];
    const tabnabbingLinks = [];
    let inlineHandlerCount = 0;

    document.querySelectorAll('script[src], iframe[src], object[data], embed[src]').forEach((el) => {
      const src = (el.getAttribute('src') || el.getAttribute('data') || '').trim();
      if (/^http:\/\//i.test(src)) activeMixed.push(`${el.tagName.toLowerCase()}: ${src}`);
      if (el.tagName === 'SCRIPT' && isExt(src) && !el.getAttribute('integrity')) {
        missingSri.push(`script: ${src}`);
      }
    });

    document.querySelectorAll('link[rel~="stylesheet"][href]').forEach((el) => {
      const href = (el.getAttribute('href') || '').trim();
      if (/^http:\/\//i.test(href)) activeMixed.push(`link[stylesheet]: ${href}`);
      if (isExt(href) && !el.getAttribute('integrity')) missingSri.push(`stylesheet: ${href}`);
    });

    document.querySelectorAll('img[src], video[src], audio[src], source[src]').forEach((el) => {
      const src = (el.getAttribute('src') || '').trim();
      if (/^http:\/\//i.test(src)) passiveMixed.push(`${el.tagName.toLowerCase()}: ${src}`);
    });

    document.querySelectorAll('form').forEach((form) => {
      const action = (form.getAttribute('action') || '').trim();
      const method = (form.getAttribute('method') || 'get').trim().toLowerCase();
      const hasPw = form.querySelector('input[type="password"]') !== null;
      if (/^http:\/\//i.test(action)) insecureForms.push(`action="${action}" (method=${method})`);
      if (hasPw && method === 'get') {
        getPasswordForms.push(`action="${action || '<self>'}" uses method="GET" with password input`);
      }
    });

    document.querySelectorAll('a[target="_blank"]').forEach((a) => {
      const rel = (a.getAttribute('rel') || '').toLowerCase().split(/\s+/);
      const href = a.getAttribute('href') || '';
      if (isExt(href) && !rel.includes('noopener') && !rel.includes('noreferrer')) {
        tabnabbingLinks.push(href);
      }
    });

    document.querySelectorAll('*').forEach((el) => {
      for (const attr of el.attributes || []) {
        if (/^on[a-z]+$/i.test(attr.name)) inlineHandlerCount += 1;
      }
    });

    const jsLinkCount = document.querySelectorAll('a[href^="javascript:"]').length;
    const sensitiveComments = [];
    const commentRegex = /\b(password|passwd|secret|api[_-]?key|access[_-]?token|private[_-]?key|todo|fixme|hack|staging|internal)\b/i;
    const walker = document.createTreeWalker(document, NodeFilter.SHOW_COMMENT);
    let node;
    while ((node = walker.nextNode())) {
      const text = (node.nodeValue || '').trim();
      if (text && commentRegex.test(text)) {
        sensitiveComments.push(text.slice(0, 140).replace(/\s+/g, ' '));
      }
    }

    const genMeta = document.querySelector('meta[name="generator"]');
    return {
      title: document.title || null,
      activeMixed,
      passiveMixed,
      missingSri,
      insecureForms,
      getPasswordForms,
      tabnabbingLinks,
      inlineHandlerCount,
      jsLinkCount,
      sensitiveComments,
      generator: genMeta ? genMeta.getAttribute('content') : null,
    };
  }

  function buildDemoReport() {
    const targetUrl = new URL('https://demo-vulnerable.example.test/login');
    const mockHeaders = {
      server: 'nginx/1.18.0 (Ubuntu)',
      'x-powered-by': 'Express 4.17.1',
      'content-type': 'text/html; charset=utf-8',
      'content-security-policy': "default-src *; script-src 'self' 'unsafe-inline' data:",
      'referrer-policy': 'unsafe-url',
      'access-control-allow-origin': 'https://untrusted-audit-check.example',
      'access-control-allow-credentials': 'true',
    };
    const mockCookies = [
      { name: 'SESSIONID', httpOnly: false, secure: false, sameSite: 'unspecified', path: '/' },
      { name: 'prefs', httpOnly: false, secure: false, sameSite: 'no_restriction', path: '/' },
    ];
    const mockSignals = {
      activeMixed: ['script: http://cdn.example.test/analytics.js'],
      passiveMixed: ['img: http://assets.example.test/logo.png'],
      missingSri: ['script: https://cdn.jsdelivr.net/npm/jquery@3.6.0/dist/jquery.min.js'],
      insecureForms: ['action="http://demo-vulnerable.example.test/auth" (method=get)'],
      getPasswordForms: ['action="http://demo-vulnerable.example.test/auth" uses method="GET" with password input'],
      tabnabbingLinks: ['https://partner.example.test/docs'],
      inlineHandlerCount: 1,
      jsLinkCount: 0,
      sensitiveComments: ['TODO: remove temporary admin password fallback before launch'],
      generator: 'LegacyCMS 3.2.1',
    };

    const errors = [
      createDiagnosticError({
        stage: 'chrome-network',
        code: 'net::ERR_CERT_DATE_INVALID',
        message: 'Simulated TLS certificate expiration error from Chrome network stack.',
        recoverable: true,
      }),
      createDiagnosticError({
        stage: 'well-known',
        code: 'HTTP_404',
        message: 'GET /.well-known/security.txt returned HTTP 404 Not Found',
        recoverable: true,
      }),
    ];

    const cookieRes = analyzeCookieObjects(mockCookies, targetUrl);
    const findings = sortFindings([
      ...analyzeHeaders(mockHeaders, targetUrl),
      ...cookieRes.findings,
      ...evaluateCorsHeaders(mockHeaders, 'https://untrusted-audit-check.example'),
      ...analyzeDomSignals(mockSignals, targetUrl),
    ]);
    const { score, grade, summary } = calculateScore(findings, errors);

    return {
      scannedAt: new Date().toISOString(),
      durationMs: 28,
      mode: 'demo',
      target: {
        inputUrl: 'demo://vulnerable-app',
        finalUrl: targetUrl.href,
        resolvedIp: '198.51.100.42 (Demo Fixture)',
        statusCode: 200,
        statusLine: 'HTTP/1.1 200 OK',
        redirectChain: [],
      },
      score,
      grade,
      summary,
      findings,
      errors,
      cookies: cookieRes.cookies,
      headers: mockHeaders,
    };
  }

  const api = {
    createFinding,
    createDiagnosticError,
    calculateScore,
    sortFindings,
    analyzeHeaders,
    analyzeCookieObjects,
    evaluateCorsHeaders,
    analyzeDomSignals,
    collectDomSignalsFromPage,
    buildDemoReport,
    SENSITIVE_COMMENT_REGEX,
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else {
    root.SentinelAnalyzers = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : window);
