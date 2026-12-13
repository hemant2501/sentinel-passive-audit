/**
 * Set-Cookie Security Attribute Analyzer.
 */

const { createFinding } = require('./findingTypes');

const SESSION_COOKIE_REGEX = /(sess|sid|auth|token|jwt|login|csrf|xsrf|user|account|connect\.sid|phpsessid|jsessionid|asp\.net_sessionid)/i;

/**
 * Parse a single Set-Cookie header string into name, value, and attributes.
 */
function parseSetCookie(cookieStr) {
  const parts = String(cookieStr).split(';').map((p) => p.trim()).filter(Boolean);
  if (parts.length === 0) return null;

  const [nameVal, ...attrParts] = parts;
  const eqIndex = nameVal.indexOf('=');
  if (eqIndex <= 0) return null;

  const name = nameVal.slice(0, eqIndex).trim();
  const value = nameVal.slice(eqIndex + 1).trim();

  const attrs = {
    httpOnly: false,
    secure: false,
    sameSite: null,
    domain: null,
    path: null,
    maxAge: null,
    expires: null,
  };

  for (const attr of attrParts) {
    const attrEq = attr.indexOf('=');
    const key = (attrEq === -1 ? attr : attr.slice(0, attrEq)).trim().toLowerCase();
    const val = attrEq === -1 ? '' : attr.slice(attrEq + 1).trim();

    if (key === 'httponly') attrs.httpOnly = true;
    else if (key === 'secure') attrs.secure = true;
    else if (key === 'samesite') attrs.sameSite = val.toLowerCase();
    else if (key === 'domain') attrs.domain = val;
    else if (key === 'path') attrs.path = val;
    else if (key === 'max-age') attrs.maxAge = Number(val);
    else if (key === 'expires') attrs.expires = val;
  }

  return { name, valueLength: value.length, attrs, raw: cookieStr };
}

/**
 * Redact cookie value before putting into evidence strings.
 */
function redactCookieEvidence(rawCookie) {
  const parts = String(rawCookie).split(';');
  const first = parts[0] || '';
  const eq = first.indexOf('=');
  if (eq > 0) {
    parts[0] = `${first.slice(0, eq)}=<redacted>`;
  }
  return parts.join(';');
}

/**
 * Analyze all Set-Cookie headers returned by the target.
 */
function analyzeCookies(rawHeaders = {}, targetUrl) {
  const setCookieHeader =
    rawHeaders['set-cookie'] || rawHeaders['Set-Cookie'] || [];
  const cookieList = Array.isArray(setCookieHeader)
    ? setCookieHeader
    : [setCookieHeader].filter(Boolean);

  const findings = [];
  const parsedCookies = [];
  const isHttps = targetUrl && targetUrl.protocol === 'https:';

  for (const raw of cookieList) {
    const parsed = parseSetCookie(raw);
    if (!parsed) continue;
    parsedCookies.push({
      name: parsed.name,
      ...parsed.attrs,
    });

    const evidence = redactCookieEvidence(raw);
    const isSessionLike = SESSION_COOKIE_REGEX.test(parsed.name);

    if (!parsed.attrs.httpOnly) {
      findings.push(
        createFinding({
          id: `COOKIE_MISSING_HTTPONLY_${parsed.name}`,
          title: `Cookie "${parsed.name}" Missing HttpOnly Flag`,
          severity: isSessionLike ? 'high' : 'medium',
          category: 'Cookie Security',
          cwe: 'CWE-1004',
          owasp: 'A05:2021 Security Misconfiguration',
          description: `The cookie "${parsed.name}" does not have the HttpOnly attribute. Client-side JavaScript (including via XSS) can read its value via document.cookie.`,
          evidence,
          remediation: 'Add the HttpOnly attribute to prevent JavaScript access unless the cookie is explicitly required by client scripts.',
          codeSnippet: `Set-Cookie: ${parsed.name}=<value>; Path=/; HttpOnly; Secure; SameSite=Lax`,
        })
      );
    }

    if (!parsed.attrs.secure) {
      findings.push(
        createFinding({
          id: `COOKIE_MISSING_SECURE_${parsed.name}`,
          title: `Cookie "${parsed.name}" Missing Secure Flag`,
          severity: isHttps || isSessionLike ? 'high' : 'medium',
          category: 'Cookie Security',
          cwe: 'CWE-614',
          owasp: 'A02:2021 Cryptographic Failures',
          description: `The cookie "${parsed.name}" lacks the Secure attribute, allowing browsers to transmit it over unencrypted HTTP connections.`,
          evidence,
          remediation: 'Set the Secure flag so the cookie is only sent over HTTPS.',
        })
      );
    }

    if (!parsed.attrs.sameSite) {
      findings.push(
        createFinding({
          id: `COOKIE_MISSING_SAMESITE_${parsed.name}`,
          title: `Cookie "${parsed.name}" Missing SameSite Attribute`,
          severity: isSessionLike ? 'medium' : 'low',
          category: 'Cookie Security',
          cwe: 'CWE-352',
          owasp: 'A01:2021 Broken Access Control',
          description: `The cookie "${parsed.name}" omits the SameSite attribute. Explicitly setting SameSite=Lax or SameSite=Strict helps prevent Cross-Site Request Forgery (CSRF).`,
          evidence,
          remediation: 'Add SameSite=Lax (or SameSite=Strict for sensitive cookies).',
        })
      );
    } else if (parsed.attrs.sameSite === 'none' && !parsed.attrs.secure) {
      findings.push(
        createFinding({
          id: `COOKIE_SAMESITE_NONE_INSECURE_${parsed.name}`,
          title: `Cookie "${parsed.name}" Uses SameSite=None Without Secure`,
          severity: 'high',
          category: 'Cookie Security',
          cwe: 'CWE-614',
          owasp: 'A05:2021 Security Misconfiguration',
          description: 'Modern browsers reject cookies configured with SameSite=None unless the Secure attribute is also set.',
          evidence,
          remediation: 'Include Secure alongside SameSite=None, or switch to SameSite=Lax.',
        })
      );
    }
  }

  return { findings, cookies: parsedCookies };
}

module.exports = {
  parseSetCookie,
  analyzeCookies,
};
