/**
 * Main Passive Security & Vulnerability Audit Orchestrator.
 */

const { parseAndValidateUrl, safeFetch } = require('./ssrfGuard');
const { analyzeTls } = require('./tlsAnalyzer');
const { analyzeHeaders } = require('./headerAnalyzer');
const { analyzeCookies } = require('./cookieAnalyzer');
const { analyzeCors } = require('./corsAnalyzer');
const { analyzeHtml } = require('./htmlAnalyzer');
const { analyzeWellKnown } = require('./wellKnownAnalyzer');
const { runDemoAudit } = require('./demoFixture');
const {
  createDiagnosticError,
  calculateScore,
  sortFindings,
} = require('./findingTypes');

/**
 * Run a complete passive security audit for a given URL and options.
 * Never throws uncaught transport/analyzer errors — instead captures all errors in `report.errors`.
 */
async function scanWebsite(rawUrl, userOptions = {}) {
  const startTime = Date.now();

  if (typeof rawUrl === 'string' && rawUrl.trim().toLowerCase() === 'demo://vulnerable-app') {
    return runDemoAudit();
  }

  const options = {
    checkTls: userOptions.checkTls !== false,
    checkHeaders: userOptions.checkHeaders !== false,
    checkCookies: userOptions.checkCookies !== false,
    checkCors: userOptions.checkCors !== false,
    checkHtml: userOptions.checkHtml !== false,
    checkWellKnown: userOptions.checkWellKnown !== false,
    followRedirects: userOptions.followRedirects !== false,
    allowPrivate: Boolean(userOptions.allowPrivate),
    timeoutMs: Math.min(Math.max(Number(userOptions.timeoutMs) || 10000, 2000), 25000),
  };

  const findings = [];
  const errors = [];

  let parsedInput;
  try {
    parsedInput = parseAndValidateUrl(rawUrl);
  } catch (err) {
    errors.push(
      err.stage
        ? err
        : createDiagnosticError({
            stage: 'url-validation',
            code: err.code || 'INVALID_URL',
            message: err.message,
          })
    );
    const { score, grade, summary } = calculateScore(findings, errors);
    return {
      scannedAt: new Date().toISOString(),
      durationMs: Date.now() - startTime,
      target: { inputUrl: rawUrl, finalUrl: null },
      score,
      grade,
      summary,
      findings,
      errors,
      tls: null,
      cookies: [],
      headers: {},
      htmlStats: null,
    };
  }

  let fetchResult;
  try {
    fetchResult = await safeFetch(parsedInput.href, {
      followRedirects: options.followRedirects,
      allowPrivate: options.allowPrivate,
      timeoutMs: options.timeoutMs,
    });
  } catch (err) {
    errors.push(
      err.stage
        ? err
        : createDiagnosticError({
            stage: 'http-transport',
            code: err.code || 'FETCH_FAILED',
            message: err.message,
          })
    );

    // Even if HTTP failed (e.g., HTTP 500 or TLS handshake error), still attempt TLS check if HTTPS
    let tlsSummary = null;
    if (options.checkTls && parsedInput.protocol === 'https:' && err.stage !== 'ssrf-guard' && err.stage !== 'dns') {
      const tlsRes = await analyzeTls(parsedInput, {
        allowPrivate: options.allowPrivate,
        timeoutMs: options.timeoutMs,
      });
      findings.push(...tlsRes.findings);
      errors.push(...tlsRes.errors);
      tlsSummary = tlsRes.summary;
    }

    const sorted = sortFindings(findings);
    const { score, grade, summary } = calculateScore(sorted, errors);
    return {
      scannedAt: new Date().toISOString(),
      durationMs: Date.now() - startTime,
      target: {
        inputUrl: parsedInput.href,
        finalUrl: null,
      },
      score,
      grade,
      summary,
      findings: sorted,
      errors,
      tls: tlsSummary,
      cookies: [],
      headers: {},
      htmlStats: null,
    };
  }

  errors.push(...fetchResult.errors);
  const finalUrlObj = new URL(fetchResult.finalUrl);
  const response = fetchResult.response;

  // Run TLS inspection on final URL
  let tlsSummary = null;
  if (options.checkTls) {
    const tlsRes = await analyzeTls(finalUrlObj, {
      allowPrivate: options.allowPrivate,
      timeoutMs: options.timeoutMs,
    });
    findings.push(...tlsRes.findings);
    errors.push(...tlsRes.errors);
    tlsSummary = tlsRes.summary;
  }

  // Run Header analysis
  if (options.checkHeaders) {
    try {
      findings.push(...analyzeHeaders(response.headers, finalUrlObj));
    } catch (err) {
      errors.push(
        createDiagnosticError({
          stage: 'header-analyzer',
          code: 'HEADER_ANALYSIS_ERROR',
          message: err.message,
          recoverable: true,
        })
      );
    }
  }

  // Run Cookie analysis
  let parsedCookies = [];
  if (options.checkCookies) {
    try {
      const cookieRes = analyzeCookies(response.headers, finalUrlObj);
      findings.push(...cookieRes.findings);
      parsedCookies = cookieRes.cookies;
    } catch (err) {
      errors.push(
        createDiagnosticError({
          stage: 'cookie-analyzer',
          code: 'COOKIE_ANALYSIS_ERROR',
          message: err.message,
          recoverable: true,
        })
      );
    }
  }

  // Run CORS analysis (with benign Origin probe)
  if (options.checkCors) {
    const corsRes = await analyzeCors(finalUrlObj.href, response.headers, {
      probe: true,
      allowPrivate: options.allowPrivate,
      timeoutMs: options.timeoutMs,
    });
    findings.push(...corsRes.findings);
    errors.push(...corsRes.errors);
  }

  // Run HTML passive inspection
  let htmlStats = null;
  if (options.checkHtml) {
    const htmlRes = analyzeHtml(
      response.body,
      response.headers['content-type'] || '',
      finalUrlObj
    );
    findings.push(...htmlRes.findings);
    errors.push(...htmlRes.errors);
    htmlStats = htmlRes.stats;
  }

  // Run Well-Known checks
  if (options.checkWellKnown) {
    const wkRes = await analyzeWellKnown(finalUrlObj, {
      allowPrivate: options.allowPrivate,
      timeoutMs: options.timeoutMs,
    });
    findings.push(...wkRes.findings);
    errors.push(...wkRes.errors);
  }

  const sortedFindings = sortFindings(findings);
  const { score, grade, summary } = calculateScore(sortedFindings, errors);

  return {
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - startTime,
    isDemo: false,
    target: {
      inputUrl: parsedInput.href,
      finalUrl: finalUrlObj.href,
      resolvedIp: fetchResult.resolvedIp,
      statusCode: response.statusCode,
      statusMessage: response.statusMessage,
      responseTimeMs: response.responseTimeMs,
      contentType: response.headers['content-type'] || null,
      redirectChain: fetchResult.redirectChain,
    },
    score,
    grade,
    summary,
    findings: sortedFindings,
    errors,
    tls: tlsSummary,
    cookies: parsedCookies,
    headers: response.headers,
    htmlStats,
  };
}

module.exports = {
  scanWebsite,
};
