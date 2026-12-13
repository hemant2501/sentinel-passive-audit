/**
 * Passive CORS (Cross-Origin Resource Sharing) Configuration Analyzer.
 */

const { createFinding, createDiagnosticError } = require('./findingTypes');
const { safeFetch } = require('./ssrfGuard');

const PROBE_ORIGIN = 'https://untrusted-audit-check.example';

/**
 * Evaluate CORS headers returned by a response.
 */
function evaluateCorsHeaders(headers = {}, probeOrigin = null) {
  const findings = [];
  const norm = {};
  for (const [k, v] of Object.entries(headers)) {
    norm[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : v;
  }

  const acao = norm['access-control-allow-origin'];
  const acac = norm['access-control-allow-credentials'];
  const vary = norm['vary'] || '';
  const credentialsAllowed = String(acac || '').trim().toLowerCase() === 'true';

  if (!acao) {
    return findings;
  }

  const trimmedAcao = acao.trim();

  if (trimmedAcao === '*' && credentialsAllowed) {
    findings.push(
      createFinding({
        id: 'CORS_WILDCARD_WITH_CREDENTIALS',
        title: 'Dangerous CORS Wildcard (*) Combined with Allow-Credentials',
        severity: 'critical',
        category: 'CORS Policy',
        cwe: 'CWE-942',
        owasp: 'A05:2021 Security Misconfiguration',
        description:
          'The response sets Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true. This violates the Fetch spec and signals a broken/overly permissive CORS configuration.',
        evidence: `Access-Control-Allow-Origin: ${acao}; Access-Control-Allow-Credentials: ${acac}`,
        remediation: 'Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins.',
      })
    );
  } else if (trimmedAcao === '*') {
    findings.push(
      createFinding({
        id: 'CORS_WILDCARD_ORIGIN',
        title: 'Permissive CORS Wildcard (Access-Control-Allow-Origin: *)',
        severity: 'info',
        category: 'CORS Policy',
        cwe: 'CWE-942',
        owasp: 'A05:2021 Security Misconfiguration',
        description:
          'The endpoint allows any website to read its unauthenticated responses via Access-Control-Allow-Origin: *. Verify this endpoint does not serve sensitive or internal data.',
        evidence: `Access-Control-Allow-Origin: *`,
        remediation: 'If responses are not strictly public, replace * with an explicit origin allowlist.',
      })
    );
  }

  if (probeOrigin && trimmedAcao === probeOrigin) {
    findings.push(
      createFinding({
        id: 'CORS_ARBITRARY_ORIGIN_REFLECTION',
        title: credentialsAllowed
          ? 'CORS Reflects Untrusted Arbitrary Origin with Credentials'
          : 'CORS Reflects Untrusted Arbitrary Origin',
        severity: credentialsAllowed ? 'critical' : 'medium',
        category: 'CORS Policy',
        cwe: 'CWE-942',
        owasp: 'A01:2021 Broken Access Control',
        description: credentialsAllowed
          ? `The server echoed an arbitrary untrusted Origin (${probeOrigin}) in Access-Control-Allow-Origin AND set Access-Control-Allow-Credentials: true. Any malicious site can read authenticated user data cross-origin.`
          : `The server echoed an arbitrary untrusted Origin (${probeOrigin}) in Access-Control-Allow-Origin.`,
        evidence: `Sent Origin: ${probeOrigin} -> Received Access-Control-Allow-Origin: ${acao}${acac ? `; Access-Control-Allow-Credentials: ${acac}` : ''}`,
        remediation: 'Validate the Origin header against a strict server-side allowlist instead of reflecting it dynamically.',
        codeSnippet: `// Express safe CORS example\nconst ALLOWED = new Set(['https://app.example.com']);\nif (ALLOWED.has(req.headers.origin)) {\n  res.setHeader('Access-Control-Allow-Origin', req.headers.origin);\n  res.setHeader('Vary', 'Origin');\n}`,
      })
    );
  }

  if (trimmedAcao.toLowerCase() === 'null') {
    findings.push(
      createFinding({
        id: 'CORS_NULL_ORIGIN_ALLOWED',
        title: 'CORS Allows Dangerous "null" Origin',
        severity: credentialsAllowed ? 'high' : 'medium',
        category: 'CORS Policy',
        cwe: 'CWE-942',
        owasp: 'A05:2021 Security Misconfiguration',
        description:
          'Access-Control-Allow-Origin: null permits sandboxed iframes and local files to read cross-origin responses.',
        evidence: `Access-Control-Allow-Origin: ${acao}`,
        remediation: 'Never allow the "null" origin in production CORS policies.',
      })
    );
  }

  if (trimmedAcao !== '*' && !/\borigin\b/i.test(vary)) {
    findings.push(
      createFinding({
        id: 'CORS_MISSING_VARY_ORIGIN',
        title: 'Dynamic CORS Response Missing "Vary: Origin" Header',
        severity: 'low',
        category: 'CORS Policy',
        cwe: 'CWE-444',
        owasp: 'A05:2021 Security Misconfiguration',
        description:
          'When Access-Control-Allow-Origin returns a specific origin, omitting Vary: Origin can cause shared caches/CDNs to poison cached responses across origins.',
        evidence: `Access-Control-Allow-Origin: ${acao}; Vary: ${vary || '<missing>'}`,
        remediation: 'Include "Vary: Origin" on all responses that vary by the Origin request header.',
      })
    );
  }

  return findings;
}

/**
 * Analyze base response CORS headers and run a benign Origin reflection check.
 */
async function analyzeCors(finalUrl, baseHeaders = {}, options = {}) {
  const { probe = true, allowPrivate = false, timeoutMs = 8000 } = options;
  const errors = [];

  const baseFindings = evaluateCorsHeaders(baseHeaders, null);

  if (!probe) {
    return { findings: baseFindings, errors };
  }

  try {
    const probeResult = await safeFetch(finalUrl, {
      method: 'GET',
      headers: { Origin: PROBE_ORIGIN },
      followRedirects: false,
      allowPrivate,
      timeoutMs,
    });

    const probeFindings = evaluateCorsHeaders(probeResult.response.headers, PROBE_ORIGIN);

    // Merge findings deduplicated by id
    const byId = new Map();
    for (const f of [...baseFindings, ...probeFindings]) {
      byId.set(f.id, f);
    }

    return { findings: Array.from(byId.values()), errors };
  } catch (err) {
    errors.push(
      createDiagnosticError({
        stage: 'cors-probe',
        code: err.code || 'CORS_PROBE_FAILED',
        message: `CORS reflection probe failed: ${err.message}`,
        recoverable: true,
      })
    );
    return { findings: baseFindings, errors };
  }
}

module.exports = {
  PROBE_ORIGIN,
  evaluateCorsHeaders,
  analyzeCors,
};
