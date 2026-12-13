/**
 * Passive Well-Known Security Metadata Analyzer (/.well-known/security.txt & /robots.txt).
 */

const { createFinding, createDiagnosticError } = require('./findingTypes');
const { safeFetch } = require('./ssrfGuard');

const SENSITIVE_ROBOTS_REGEX = /(\/admin|\/backup|\/config|\/\.env|\/\.git|\/private|\/internal|\/db|\/phpinfo|\/phpmyadmin|\/staging)/i;

/**
 * Inspect /.well-known/security.txt and /robots.txt passively.
 */
async function analyzeWellKnown(finalUrlObj, options = {}) {
  const { allowPrivate = false, timeoutMs = 6000 } = options;
  const findings = [];
  const errors = [];
  const origin = finalUrlObj.origin;

  // 1. Check /.well-known/security.txt (RFC 9116)
  try {
    const secRes = await safeFetch(`${origin}/.well-known/security.txt`, {
      followRedirects: true,
      allowPrivate,
      timeoutMs,
    });

    const status = secRes.response.statusCode;
    const body = secRes.response.body || '';
    const isText = /text\/plain/i.test(secRes.response.headers['content-type'] || '') || !/<html/i.test(body);

    if (status === 200 && isText && /contact\s*:/i.test(body)) {
      const expiresMatch = /^Expires:\s*(.+)$/im.exec(body);
      if (!expiresMatch) {
        findings.push(
          createFinding({
            id: 'WELLKNOWN_SECURITY_TXT_NO_EXPIRES',
            title: 'security.txt Missing Recommended "Expires" Field (RFC 9116)',
            severity: 'info',
            category: 'Security Policy',
            cwe: 'CWE-1059',
            owasp: 'A05:2021 Security Misconfiguration',
            description: '/.well-known/security.txt exists but omits the Expires field required by RFC 9116.',
            evidence: body.slice(0, 300),
            remediation: 'Add an ISO-8601 "Expires:" timestamp to /.well-known/security.txt.',
          })
        );
      } else {
        const expDate = new Date(expiresMatch[1].trim());
        if (!Number.isNaN(expDate.getTime()) && expDate < new Date()) {
          findings.push(
            createFinding({
              id: 'WELLKNOWN_SECURITY_TXT_EXPIRED',
              title: 'security.txt Has Expired',
              severity: 'low',
              category: 'Security Policy',
              cwe: 'CWE-1059',
              owasp: 'A05:2021 Security Misconfiguration',
              description: `/.well-known/security.txt expired on ${expiresMatch[1].trim()}.`,
              evidence: expiresMatch[0],
              remediation: 'Review and renew the Expires date in /.well-known/security.txt.',
            })
          );
        }
      }
    } else {
      findings.push(
        createFinding({
          id: 'WELLKNOWN_MISSING_SECURITY_TXT',
          title: 'Missing /.well-known/security.txt Disclosure Policy',
          severity: 'info',
          category: 'Security Policy',
          cwe: 'CWE-1059',
          owasp: 'A05:2021 Security Misconfiguration',
          description:
            'No valid /.well-known/security.txt file was found (RFC 9116). Publishing one helps security researchers report vulnerabilities safely.',
          evidence: `GET /.well-known/security.txt returned HTTP ${status}`,
          remediation: 'Publish /.well-known/security.txt with Contact and Expires fields.',
          codeSnippet: `Contact: mailto:security@example.com\nExpires: 2027-12-31T23:59:59.000Z`,
        })
      );
    }
  } catch (err) {
    errors.push(
      createDiagnosticError({
        stage: 'well-known',
        code: err.code || 'SECURITY_TXT_FETCH_FAILED',
        message: `Failed checking /.well-known/security.txt: ${err.message}`,
        recoverable: true,
      })
    );
  }

  // 2. Check /robots.txt for sensitive path disclosure
  try {
    const robotsRes = await safeFetch(`${origin}/robots.txt`, {
      followRedirects: true,
      allowPrivate,
      timeoutMs,
    });

    if (robotsRes.response.statusCode === 200) {
      const lines = (robotsRes.response.body || '').split(/\r?\n/);
      const sensitiveEntries = lines
        .filter((l) => /^disallow\s*:/i.test(l.trim()) && SENSITIVE_ROBOTS_REGEX.test(l))
        .slice(0, 10);

      if (sensitiveEntries.length > 0) {
        findings.push(
          createFinding({
            id: 'WELLKNOWN_ROBOTS_SENSITIVE_PATHS',
            title: 'robots.txt Lists Sensitive-Looking Paths in Disallow',
            severity: 'info',
            category: 'Information Disclosure',
            cwe: 'CWE-200',
            owasp: 'A05:2021 Security Misconfiguration',
            description:
              '/robots.txt contains Disallow entries referencing potentially sensitive endpoints. robots.txt is public and does not enforce access control.',
            evidence: sensitiveEntries.join('\n'),
            remediation:
              'Ensure listed paths require proper authentication/authorization and avoid advertising internal paths in robots.txt.',
          })
        );
      }
    }
  } catch (err) {
    errors.push(
      createDiagnosticError({
        stage: 'well-known',
        code: err.code || 'ROBOTS_TXT_FETCH_FAILED',
        message: `Failed checking /robots.txt: ${err.message}`,
        recoverable: true,
      })
    );
  }

  return { findings, errors };
}

module.exports = {
  analyzeWellKnown,
};
