/**
 * Offline Demo Target Fixture that runs through the real passive analyzer pipeline
 * so users can inspect every finding & error category safely without hitting external sites.
 */

const { evaluateTlsInfo } = require('./tlsAnalyzer');
const { analyzeHeaders } = require('./headerAnalyzer');
const { analyzeCookies } = require('./cookieAnalyzer');
const { evaluateCorsHeaders, PROBE_ORIGIN } = require('./corsAnalyzer');
const { analyzeHtml } = require('./htmlAnalyzer');
const { createDiagnosticError, calculateScore, sortFindings } = require('./findingTypes');

function runDemoAudit() {
  const startTime = Date.now();
  const targetUrl = new URL('https://demo-vulnerable.example.test/login');

  const mockHeaders = {
    server: 'nginx/1.18.0 (Ubuntu)',
    'x-powered-by': 'Express 4.17.1',
    'content-type': 'text/html; charset=utf-8',
    'content-security-policy': "default-src *; script-src 'self' 'unsafe-inline' data:",
    'referrer-policy': 'unsafe-url',
    'access-control-allow-origin': PROBE_ORIGIN,
    'access-control-allow-credentials': 'true',
    'set-cookie': [
      'SESSIONID=demo_session_value; Path=/',
      'prefs=dark; Path=/; SameSite=None',
    ],
  };

  const mockHtml = `<!DOCTYPE html>
<html>
<head>
  <title>Demo Portal - Login</title>
  <meta name="generator" content="LegacyCMS 3.2.1" />
  <script src="http://cdn.example.test/analytics.js"></script>
  <script src="https://cdn.jsdelivr.net/npm/jquery@3.6.0/dist/jquery.min.js"></script>
  <link rel="stylesheet" href="https://fonts.example.test/styles.css" />
</head>
<body>
  <!-- TODO: remove temporary admin password fallback before launch -->
  <form action="http://demo-vulnerable.example.test/auth" method="GET">
    <input type="text" name="user" />
    <input type="password" name="pass" />
    <button type="submit" onclick="submitLogin()">Login</button>
  </form>
  <img src="http://assets.example.test/logo.png" />
  <a href="https://partner.example.test/docs" target="_blank">Partner Docs</a>
</body>
</html>`;

  const mockTls = {
    protocol: 'TLSv1.1',
    cipher: { name: 'ECDHE-RSA-DES-CBC3-SHA', standardName: 'TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA' },
    authorized: false,
    authorizationError: 'CERT_HAS_EXPIRED',
    cert: {
      subject: { CN: 'demo-vulnerable.example.test' },
      issuer: { CN: 'Demo Self-Signed Root' },
      valid_from: 'Jan 01 00:00:00 2024 GMT',
      valid_to: 'Jan 01 00:00:00 2025 GMT',
      subjectaltname: 'DNS:demo-vulnerable.example.test',
      bits: 1024,
      fingerprint256: 'AA:BB:CC:DD:EE:FF:00:11:22:33',
      serialNumber: '01AB23CD',
    },
  };

  const errors = [
    createDiagnosticError({
      stage: 'tls-verification',
      code: 'CERT_HAS_EXPIRED',
      message: `Strict TLS certificate verification failed for ${targetUrl.origin}: certificate has expired`,
      details: { url: targetUrl.href, demo: true },
      recoverable: true,
    }),
    createDiagnosticError({
      stage: 'well-known',
      code: 'HTTP_404',
      message: 'GET /.well-known/security.txt returned HTTP 404 Not Found',
      recoverable: true,
    }),
  ];

  const tlsResult = evaluateTlsInfo(mockTls, targetUrl);
  const headerFindings = analyzeHeaders(mockHeaders, targetUrl);
  const cookieResult = analyzeCookies(mockHeaders, targetUrl);
  const corsFindings = evaluateCorsHeaders(mockHeaders, PROBE_ORIGIN);
  const htmlResult = analyzeHtml(mockHtml, mockHeaders['content-type'], targetUrl);

  const allFindings = sortFindings([
    ...tlsResult.findings,
    ...headerFindings,
    ...cookieResult.findings,
    ...corsFindings,
    ...htmlResult.findings,
  ]);

  const { score, grade, summary } = calculateScore(allFindings, errors);

  return {
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - startTime,
    isDemo: true,
    target: {
      inputUrl: 'demo://vulnerable-app',
      finalUrl: targetUrl.href,
      resolvedIp: '198.51.100.42 (Demo Fixture)',
      statusCode: 200,
      statusMessage: 'OK',
      responseTimeMs: 42,
      contentType: mockHeaders['content-type'],
      redirectChain: [
        {
          hop: 1,
          from: 'http://demo-vulnerable.example.test/login',
          to: 'https://demo-vulnerable.example.test/login',
          statusCode: 302,
          responseTimeMs: 18,
        },
      ],
    },
    score,
    grade,
    summary,
    findings: allFindings,
    errors,
    tls: tlsResult.summary,
    cookies: cookieResult.cookies,
    headers: mockHeaders,
    htmlStats: htmlResult.stats,
  };
}

module.exports = {
  runDemoAudit,
};
