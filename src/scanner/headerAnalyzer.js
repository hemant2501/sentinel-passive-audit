/**
 * HTTP Security Header & Information Disclosure Analyzer.
 */

const { createFinding } = require('./findingTypes');

/**
 * Parse a Content-Security-Policy string into a map of directive -> values array.
 */
function parseCsp(cspHeader) {
  const directives = new Map();
  if (!cspHeader || typeof cspHeader !== 'string') return directives;

  const parts = cspHeader.split(';');
  for (const part of parts) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const tokens = trimmed.split(/\s+/);
    const name = tokens[0].toLowerCase();
    const values = tokens.slice(1);
    if (!directives.has(name)) {
      directives.set(name, values);
    }
  }
  return directives;
}

/**
 * Normalize headers object to lowercase keys with string/array values.
 */
function normalizeHeaders(headers = {}) {
  const out = {};
  for (const [k, v] of Object.entries(headers)) {
    out[k.toLowerCase()] = v;
  }
  return out;
}

/**
 * Get a single header string value.
 */
function getHeader(headers, name) {
  const val = headers[name.toLowerCase()];
  if (Array.isArray(val)) return val.join(', ');
  return val;
}

/**
 * Analyze HTTP response headers for missing protections, weak directives, and tech disclosure.
 */
function analyzeHeaders(rawHeaders = {}, targetUrl) {
  const headers = normalizeHeaders(rawHeaders);
  const findings = [];
  const isHttps = targetUrl && targetUrl.protocol === 'https:';

  // 1. Strict-Transport-Security (HSTS)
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
          description:
            'The server did not send a Strict-Transport-Security header over HTTPS. Users could be downgraded to unencrypted HTTP via SSL-stripping attacks on initial navigation.',
          evidence: 'Strict-Transport-Security: <missing>',
          remediation:
            'Add Strict-Transport-Security with max-age of at least 31536000 (1 year) and includeSubDomains.',
          codeSnippet: `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`,
        })
      );
    } else {
      const maxAgeMatch = /max-age\s*=\s*(\d+)/i.exec(hsts);
      const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
      if (!maxAgeMatch || maxAge === 0) {
        findings.push(
          createFinding({
            id: 'HEADER_HSTS_DISABLED',
            title: 'HSTS Effectively Disabled (max-age=0 or Missing)',
            severity: 'medium',
            category: 'Security Headers',
            cwe: 'CWE-319',
            owasp: 'A05:2021 Security Misconfiguration',
            description: 'The HSTS header has max-age=0 or omits max-age, disabling HTTPS pinning.',
            evidence: `Strict-Transport-Security: ${hsts}`,
            remediation: 'Set max-age to at least 31536000 (1 year).',
          })
        );
      } else if (maxAge < 31536000) {
        findings.push(
          createFinding({
            id: 'HEADER_HSTS_SHORT_MAX_AGE',
            title: `HSTS max-age Below Recommended 1 Year (${maxAge}s)`,
            severity: 'low',
            category: 'Security Headers',
            cwe: 'CWE-319',
            owasp: 'A05:2021 Security Misconfiguration',
            description: `HSTS max-age is ${maxAge} seconds, which is shorter than the recommended 31536000 seconds (365 days).`,
            evidence: `Strict-Transport-Security: ${hsts}`,
            remediation: 'Increase HSTS max-age to 31536000 or higher.',
          })
        );
      }

      if (!/includesubdomains/i.test(hsts)) {
        findings.push(
          createFinding({
            id: 'HEADER_HSTS_NO_SUBDOMAINS',
            title: 'HSTS Missing includeSubDomains Directive',
            severity: 'info',
            category: 'Security Headers',
            cwe: 'CWE-319',
            owasp: 'A05:2021 Security Misconfiguration',
            description:
              'HSTS does not include the includeSubDomains directive, leaving subdomains potentially vulnerable to downgrade.',
            evidence: `Strict-Transport-Security: ${hsts}`,
            remediation: 'Append "; includeSubDomains" if all subdomains support HTTPS.',
          })
        );
      }
    }
  }

  // 2. Content-Security-Policy (CSP)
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
        description: cspReportOnly
          ? 'Content-Security-Policy-Report-Only logs violations but does not block XSS or unauthorized script execution.'
          : 'No Content-Security-Policy header is present. Without CSP, the browser has no defense-in-depth restriction against injected scripts, inline execution, or unauthorized frame embedding.',
        evidence: cspReportOnly
          ? `Content-Security-Policy-Report-Only: ${cspReportOnly}`
          : 'Content-Security-Policy: <missing>',
        remediation:
          'Define a strict Content-Security-Policy restricting script-src, object-src, base-uri, and frame-ancestors.',
        codeSnippet: `Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'`,
      })
    );
  } else {
    const scriptSrc = cspDirectives.get('script-src') || cspDirectives.get('default-src') || [];
    const styleSrc = cspDirectives.get('style-src') || cspDirectives.get('default-src') || [];
    const objectSrc = cspDirectives.get('object-src') || cspDirectives.get('default-src') || [];

    if (scriptSrc.includes("'unsafe-inline'") || scriptSrc.includes("'unsafe-eval'")) {
      findings.push(
        createFinding({
          id: 'HEADER_CSP_UNSAFE_SCRIPT',
          title: 'Weak Content-Security-Policy Allows unsafe-inline or unsafe-eval',
          severity: 'medium',
          category: 'Security Headers',
          cwe: 'CWE-693',
          owasp: 'A05:2021 Security Misconfiguration',
          description:
            "The CSP script-src (or fallback default-src) includes 'unsafe-inline' or 'unsafe-eval', significantly weakening XSS mitigation.",
          evidence: `Content-Security-Policy: ${csp}`,
          remediation:
            "Remove 'unsafe-inline' and 'unsafe-eval'; use cryptographic nonces or SHA-256 hashes for inline scripts.",
        })
      );
    }

    if (scriptSrc.includes('*') || (cspDirectives.get('default-src') || []).includes('*')) {
      findings.push(
        createFinding({
          id: 'HEADER_CSP_WILDCARD',
          title: 'Overly Permissive Wildcard (*) in Content-Security-Policy',
          severity: 'medium',
          category: 'Security Headers',
          cwe: 'CWE-693',
          owasp: 'A05:2021 Security Misconfiguration',
          description:
            'CSP uses a wildcard (*) source in script-src or default-src, allowing scripts or resources from any arbitrary origin.',
          evidence: `Content-Security-Policy: ${csp}`,
          remediation: "Replace wildcard '*' with explicit trusted origins or 'self'.",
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
          description: "Allowing data: in script-src permits attackers to load base64-encoded scripts if injection occurs.",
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
          description: "Setting object-src 'none' prevents legacy plugin execution (<object>, <embed>, <applet>).",
          evidence: `Content-Security-Policy: ${csp}`,
          remediation: "Add object-src 'none'; to your Content-Security-Policy.",
        })
      );
    }

    if (!cspDirectives.has('base-uri')) {
      findings.push(
        createFinding({
          id: 'HEADER_CSP_MISSING_BASE_URI',
          title: 'CSP Missing base-uri Directive',
          severity: 'low',
          category: 'Security Headers',
          cwe: 'CWE-693',
          owasp: 'A05:2021 Security Misconfiguration',
          description: 'Without base-uri, injected <base> tags can alter how relative script URLs resolve.',
          evidence: `Content-Security-Policy: ${csp}`,
          remediation: "Add base-uri 'self'; (or 'none') to your CSP.",
        })
      );
    }

    if (/\bhttp:\/\//i.test(csp)) {
      findings.push(
        createFinding({
          id: 'HEADER_CSP_INSECURE_HTTP_SOURCE',
          title: 'CSP Allows Insecure http:// Sources',
          severity: 'low',
          category: 'Security Headers',
          cwe: 'CWE-319',
          owasp: 'A05:2021 Security Misconfiguration',
          description: 'The CSP explicitly permits loading resources over unencrypted http:// URLs.',
          evidence: `Content-Security-Policy: ${csp}`,
          remediation: 'Upgrade all CSP source URLs to https://.',
        })
      );
    }

    if (styleSrc.includes("'unsafe-inline'")) {
      findings.push(
        createFinding({
          id: 'HEADER_CSP_UNSAFE_INLINE_STYLE',
          title: "CSP style-src Uses 'unsafe-inline'",
          severity: 'info',
          category: 'Security Headers',
          cwe: 'CWE-693',
          owasp: 'A05:2021 Security Misconfiguration',
          description: "The CSP allows 'unsafe-inline' for styles, which is common in legacy apps but weakens CSS injection defense.",
          evidence: `Content-Security-Policy: ${csp}`,
          remediation: "Consider using nonces or hashes for inline styles if feasible.",
        })
      );
    }
  }

  // 3. Clickjacking protection (X-Frame-Options & CSP frame-ancestors)
  const xfo = getHeader(headers, 'x-frame-options');
  const hasFrameAncestors = cspDirectives.has('frame-ancestors');

  if (!xfo && !hasFrameAncestors) {
    findings.push(
      createFinding({
        id: 'HEADER_MISSING_CLICKJACKING_PROTECTION',
        title: 'Missing Clickjacking Protection (X-Frame-Options / CSP frame-ancestors)',
        severity: 'medium',
        category: 'Security Headers',
        cwe: 'CWE-1021',
        owasp: 'A05:2021 Security Misconfiguration',
        description:
          'Neither X-Frame-Options nor CSP frame-ancestors is set. External sites can embed this page in a hidden iframe to trick users into clicking unintended actions (clickjacking).',
        evidence: 'X-Frame-Options: <missing>; CSP frame-ancestors: <missing>',
        remediation: 'Set X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors.',
        codeSnippet: `X-Frame-Options: SAMEORIGIN\nContent-Security-Policy: frame-ancestors 'self'`,
      })
    );
  } else if (xfo && /^allow-from/i.test(xfo.trim())) {
    findings.push(
      createFinding({
        id: 'HEADER_DEPRECATED_XFO_ALLOW_FROM',
        title: 'Deprecated X-Frame-Options ALLOW-FROM Directive',
        severity: 'low',
        category: 'Security Headers',
        cwe: 'CWE-1021',
        owasp: 'A05:2021 Security Misconfiguration',
        description: 'ALLOW-FROM in X-Frame-Options is ignored by modern browsers (Chrome, Edge, Firefox, Safari).',
        evidence: `X-Frame-Options: ${xfo}`,
        remediation: "Use CSP frame-ancestors instead of X-Frame-Options: ALLOW-FROM.",
      })
    );
  }

  // 4. X-Content-Type-Options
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
        description:
          'Without X-Content-Type-Options: nosniff, browsers may MIME-sniff responses away from their declared Content-Type and execute uploaded or text files as scripts.',
        evidence: xcto ? `X-Content-Type-Options: ${xcto}` : 'X-Content-Type-Options: <missing>',
        remediation: 'Send X-Content-Type-Options: nosniff on all responses.',
        codeSnippet: `X-Content-Type-Options: nosniff`,
      })
    );
  }

  // 5. Referrer-Policy
  const referrer = getHeader(headers, 'referrer-policy');
  const weakReferrers = new Set(['unsafe-url', 'no-referrer-when-downgrade', 'origin']);
  if (!referrer) {
    findings.push(
      createFinding({
        id: 'HEADER_MISSING_REFERRER_POLICY',
        title: 'Missing Referrer-Policy Header',
        severity: 'low',
        category: 'Security Headers',
        cwe: 'CWE-200',
        owasp: 'A05:2021 Security Misconfiguration',
        description:
          'No Referrer-Policy header is set. Sensitive URL path segments or query parameters could be leaked in Referer headers to third-party origins.',
        evidence: 'Referrer-Policy: <missing>',
        remediation: 'Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer.',
        codeSnippet: `Referrer-Policy: strict-origin-when-cross-origin`,
      })
    );
  } else {
    const normalized = referrer.trim().toLowerCase();
    if (weakReferrers.has(normalized)) {
      findings.push(
        createFinding({
          id: 'HEADER_WEAK_REFERRER_POLICY',
          title: `Permissive Referrer-Policy (${referrer})`,
          severity: 'low',
          category: 'Security Headers',
          cwe: 'CWE-200',
          owasp: 'A05:2021 Security Misconfiguration',
          description: `Referrer-Policy "${referrer}" can expose full URL paths or origins across origins/downgrades.`,
          evidence: `Referrer-Policy: ${referrer}`,
          remediation: 'Use strict-origin-when-cross-origin or no-referrer.',
        })
      );
    }
  }

  // 6. Permissions-Policy
  const permissionsPolicy = getHeader(headers, 'permissions-policy');
  const featurePolicy = getHeader(headers, 'feature-policy');
  if (!permissionsPolicy && !featurePolicy) {
    findings.push(
      createFinding({
        id: 'HEADER_MISSING_PERMISSIONS_POLICY',
        title: 'Missing Permissions-Policy Header',
        severity: 'low',
        category: 'Security Headers',
        cwe: 'CWE-693',
        owasp: 'A05:2021 Security Misconfiguration',
        description:
          'Permissions-Policy is absent, leaving browser APIs (camera, microphone, geolocation, payment, usb) unrestricted by default policy.',
        evidence: 'Permissions-Policy: <missing>',
        remediation: 'Explicitly disable unused browser features via Permissions-Policy.',
        codeSnippet: `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()`,
      })
    );
  } else if (permissionsPolicy && /=\s*\*/.test(permissionsPolicy)) {
    findings.push(
      createFinding({
        id: 'HEADER_PERMISSIVE_PERMISSIONS_POLICY',
        title: 'Overly Permissive Wildcard in Permissions-Policy',
        severity: 'low',
        category: 'Security Headers',
        cwe: 'CWE-693',
        owasp: 'A05:2021 Security Misconfiguration',
        description: 'Permissions-Policy grants (*) access to one or more powerful browser APIs for all embedded origins.',
        evidence: `Permissions-Policy: ${permissionsPolicy}`,
        remediation: 'Restrict sensitive features to () or (self).',
      })
    );
  }

  // 7. Cross-Origin Isolation headers (COOP / CORP)
  const coop = getHeader(headers, 'cross-origin-opener-policy');
  const corp = getHeader(headers, 'cross-origin-resource-policy');
  if (!coop || !corp) {
    findings.push(
      createFinding({
        id: 'HEADER_MISSING_CROSS_ORIGIN_ISOLATION',
        title: 'Missing Cross-Origin Isolation Headers (COOP / CORP)',
        severity: 'info',
        category: 'Security Headers',
        cwe: 'CWE-346',
        owasp: 'A05:2021 Security Misconfiguration',
        description:
          'Cross-Origin-Opener-Policy (COOP) or Cross-Origin-Resource-Policy (CORP) is missing. Adding these protects against Spectre-like side-channel leaks and cross-origin window manipulation.',
        evidence: `COOP: ${coop || '<missing>'} | CORP: ${corp || '<missing>'}`,
        remediation: 'Add Cross-Origin-Opener-Policy: same-origin and Cross-Origin-Resource-Policy: same-origin where compatible.',
      })
    );
  }

  // 8. Technology & Version Information Disclosure
  const disclosureHeaders = [
    'x-powered-by',
    'x-aspnet-version',
    'x-aspnetmvc-version',
    'x-generator',
    'x-drupal-cache',
    'x-runtime',
  ];

  for (const hName of disclosureHeaders) {
    const val = getHeader(headers, hName);
    if (val) {
      findings.push(
        createFinding({
          id: `HEADER_INFO_DISCLOSURE_${hName.toUpperCase().replace(/[^A-Z0-9]/g, '_')}`,
          title: `Server Technology Disclosure via ${hName} Header`,
          severity: 'low',
          category: 'Information Disclosure',
          cwe: 'CWE-200',
          owasp: 'A05:2021 Security Misconfiguration',
          description: `The "${hName}" header reveals backend framework/runtime details ("${val}"), aiding targeted fingerprinting.`,
          evidence: `${hName}: ${val}`,
          remediation: `Strip the "${hName}" header at the application or reverse-proxy layer (e.g., app.disable('x-powered-by') in Express).`,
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
        description: `The Server header exposes specific version numbers ("${serverHeader}"), making it easier to match known version-specific vulnerabilities.`,
        evidence: `Server: ${serverHeader}`,
        remediation: 'Configure your web server or proxy to suppress version tokens (e.g., server_tokens off; in Nginx).',
      })
    );
  }

  return findings;
}

module.exports = {
  parseCsp,
  normalizeHeaders,
  analyzeHeaders,
};
