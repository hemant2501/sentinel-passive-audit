const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');

const {
  isBlockedIp,
  parseAndValidateUrl,
  resolveAndCheckHost,
} = require('../src/scanner/ssrfGuard');
const { analyzeHeaders } = require('../src/scanner/headerAnalyzer');
const { analyzeCookies } = require('../src/scanner/cookieAnalyzer');
const { evaluateCorsHeaders, PROBE_ORIGIN } = require('../src/scanner/corsAnalyzer');
const { analyzeHtml } = require('../src/scanner/htmlAnalyzer');
const { evaluateTlsInfo } = require('../src/scanner/tlsAnalyzer');
const { scanWebsite } = require('../src/scanner');
const { createApp } = require('../src/server');

describe('SSRF Guard & URL Validation', () => {
  it('blocks private, loopback, metadata, and IPv4-mapped IPv6 addresses', () => {
    const blocked = [
      '127.0.0.1',
      '10.0.0.1',
      '172.16.0.1',
      '192.168.1.50',
      '169.254.169.254',
      '0.0.0.0',
      '::1',
      'fc00::1',
      'fe80::1',
      '::ffff:127.0.0.1',
      '::ffff:169.254.169.254',
    ];
    for (const ip of blocked) {
      assert.equal(isBlockedIp(ip), true, `Expected ${ip} to be blocked`);
    }
  });

  it('allows public IPv4 and IPv6 addresses', () => {
    assert.equal(isBlockedIp('93.184.216.34'), false);
    assert.equal(isBlockedIp('1.1.1.1'), false);
    assert.equal(isBlockedIp('2606:2800:220:1:248:1893:25c8:1946'), false);
  });

  it('rejects non-HTTP protocols and embedded credentials', () => {
    assert.throws(() => parseAndValidateUrl('file:///etc/passwd'), (err) => err.code === 'UNSUPPORTED_PROTOCOL');
    assert.throws(() => parseAndValidateUrl('https://user:pass@example.com'), (err) => err.code === 'EMBEDDED_CREDENTIALS');
  });

  it('blocks localhost hostname resolution by default', async () => {
    await assert.rejects(
      () => resolveAndCheckHost('localhost'),
      (err) => err.code === 'BLOCKED_LOCALHOST'
    );
  });
});

describe('Header Analyzer', () => {
  const httpsUrl = new URL('https://example.com');

  it('flags missing security headers and tech disclosures', () => {
    const findings = analyzeHeaders(
      {
        server: 'nginx/1.18.0',
        'x-powered-by': 'Express',
      },
      httpsUrl
    );
    const ids = new Set(findings.map((f) => f.id));
    assert.ok(ids.has('HEADER_MISSING_HSTS'));
    assert.ok(ids.has('HEADER_MISSING_CSP'));
    assert.ok(ids.has('HEADER_MISSING_CLICKJACKING_PROTECTION'));
    assert.ok(ids.has('HEADER_MISSING_XCTO'));
    assert.ok(ids.has('HEADER_SERVER_VERSION_DISCLOSURE'));
    assert.ok(ids.has('HEADER_INFO_DISCLOSURE_X_POWERED_BY'));
  });

  it('reports zero high/medium/low findings for hardened headers', () => {
    const findings = analyzeHeaders(
      {
        'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
        'content-security-policy': "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'",
        'x-frame-options': 'DENY',
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'strict-origin-when-cross-origin',
        'permissions-policy': 'camera=(), microphone=()',
        'cross-origin-opener-policy': 'same-origin',
        'cross-origin-resource-policy': 'same-origin',
      },
      httpsUrl
    );
    const actionable = findings.filter((f) => f.severity !== 'info');
    assert.equal(actionable.length, 0);
  });
});

describe('Cookie Analyzer', () => {
  it('flags missing flags and redacts cookie values in evidence', () => {
    const res = analyzeCookies(
      { 'set-cookie': ['session_id=supersecret123; Path=/'] },
      new URL('https://example.com')
    );
    const ids = new Set(res.findings.map((f) => f.id));
    assert.ok(ids.has('COOKIE_MISSING_HTTPONLY_session_id'));
    assert.ok(ids.has('COOKIE_MISSING_SECURE_session_id'));
    assert.ok(ids.has('COOKIE_MISSING_SAMESITE_session_id'));
    for (const f of res.findings) {
      assert.equal(f.evidence.includes('supersecret123'), false);
    }
  });
});

describe('CORS Analyzer', () => {
  it('detects arbitrary origin reflection with credentials', () => {
    const findings = evaluateCorsHeaders(
      {
        'access-control-allow-origin': PROBE_ORIGIN,
        'access-control-allow-credentials': 'true',
      },
      PROBE_ORIGIN
    );
    const reflection = findings.find((f) => f.id === 'CORS_ARBITRARY_ORIGIN_REFLECTION');
    assert.ok(reflection);
    assert.equal(reflection.severity, 'critical');
  });
});

describe('HTML Analyzer', () => {
  it('detects mixed content, missing SRI, insecure forms, and sensitive comments', () => {
    const html = `
      <html>
        <body>
          <!-- TODO: remove hardcoded password -->
          <script src="http://insecure.example.com/a.js"></script>
          <script src="https://cdn.example.com/lib.js"></script>
          <form action="http://example.com/login" method="GET">
            <input type="password" name="pw" />
          </form>
          <a href="https://other.example.com" target="_blank">Out</a>
        </body>
      </html>
    `;
    const res = analyzeHtml(html, 'text/html', new URL('https://example.com'));
    const ids = new Set(res.findings.map((f) => f.id));
    assert.ok(ids.has('HTML_ACTIVE_MIXED_CONTENT'));
    assert.ok(ids.has('HTML_MISSING_SRI'));
    assert.ok(ids.has('HTML_INSECURE_FORM_ACTION'));
    assert.ok(ids.has('HTML_PASSWORD_FORM_GET'));
    assert.ok(ids.has('HTML_TABNABBING_RISK'));
    assert.ok(ids.has('HTML_SENSITIVE_COMMENTS'));
  });
});

describe('TLS Evaluator', () => {
  it('flags expired cert, deprecated TLSv1.1, weak cipher, and weak key', () => {
    const res = evaluateTlsInfo(
      {
        protocol: 'TLSv1.1',
        cipher: { name: 'DES-CBC3-SHA' },
        authorized: false,
        authorizationError: 'CERT_HAS_EXPIRED',
        cert: {
          valid_from: 'Jan 01 00:00:00 2023 GMT',
          valid_to: 'Jan 01 00:00:00 2024 GMT',
          bits: 1024,
        },
      },
      new URL('https://example.com')
    );
    const ids = new Set(res.findings.map((f) => f.id));
    assert.ok(ids.has('TLS_CERT_UNTRUSTED'));
    assert.ok(ids.has('TLS_DEPRECATED_PROTOCOL'));
    assert.ok(ids.has('TLS_WEAK_CIPHER'));
    assert.ok(ids.has('TLS_WEAK_KEY_SIZE'));
  });
});

describe('End-to-End Scanner & Express API', () => {
  it('runs demo://vulnerable-app through the real pipeline', async () => {
    const report = await scanWebsite('demo://vulnerable-app');
    assert.equal(report.isDemo, true);
    assert.ok(report.findings.length >= 10);
    assert.ok(report.errors.length >= 1);
    assert.ok(report.score < 50);
  });

  it('captures SSRF blocks cleanly in API response errors[]', async () => {
    const app = createApp();
    const server = await new Promise((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    const { port } = server.address();

    try {
      const res = await fetch(`http://127.0.0.1:${port}/api/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: 'http://127.0.0.1:9999' }),
      });
      assert.equal(res.status, 200);
      const data = await res.json();
      assert.equal(data.errors[0].code, 'BLOCKED_PRIVATE_IP');
    } finally {
      server.close();
    }
  });

  it('scans a live mock vulnerable HTTP target and reports all findings & errors', async () => {
    const mockTarget = http.createServer((req, res) => {
      if (req.url === '/robots.txt') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('User-agent: *\nDisallow: /admin\n');
        return;
      }
      if (req.url === '/.well-known/security.txt') {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('Not found');
        return;
      }
      const origin = req.headers.origin;
      const headers = {
        'Content-Type': 'text/html',
        'X-Powered-By': 'PHP/7.4.0',
        'Set-Cookie': ['sid=abc123; Path=/'],
      };
      if (origin) {
        headers['Access-Control-Allow-Origin'] = origin;
        headers['Access-Control-Allow-Credentials'] = 'true';
      }
      res.writeHead(200, headers);
      res.end('<html><body><form action="http://127.0.0.1/go" method="GET"><input type="password" name="p"/></form></body></html>');
    });

    await new Promise((resolve) => mockTarget.listen(0, '127.0.0.1', resolve));
    const targetPort = mockTarget.address().port;

    const app = createApp({ allowPrivateForTesting: true });
    const apiServer = await new Promise((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    const apiPort = apiServer.address().port;

    try {
      const res = await fetch(`http://127.0.0.1:${apiPort}/api/scan`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: `http://127.0.0.1:${targetPort}` }),
      });
      assert.equal(res.status, 200);
      const report = await res.json();
      const ids = new Set(report.findings.map((f) => f.id));

      assert.ok(ids.has('HTTPS_NOT_USED'));
      assert.ok(ids.has('HEADER_MISSING_CSP'));
      assert.ok(ids.has('HEADER_INFO_DISCLOSURE_X_POWERED_BY'));
      assert.ok(ids.has('COOKIE_MISSING_HTTPONLY_sid'));
      assert.ok(ids.has('CORS_ARBITRARY_ORIGIN_REFLECTION'));
      assert.ok(ids.has('HTML_PASSWORD_FORM_GET'));
      assert.ok(ids.has('WELLKNOWN_ROBOTS_SENSITIVE_PATHS'));
      assert.ok(ids.has('WELLKNOWN_MISSING_SECURITY_TXT'));
    } finally {
      mockTarget.close();
      apiServer.close();
    }
  });
});
