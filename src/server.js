/**
 * Express Web Server for Sentinel Passive Security & Vulnerability Audit Dashboard.
 */

const path = require('path');
const express = require('express');
const { scanWebsite } = require('./scanner');
const { createDiagnosticError } = require('./scanner/findingTypes');

const DEFAULT_PORT = Number(process.env.PORT) || 3000;
const DEFAULT_HOST = process.env.HOST || '127.0.0.1';

/**
 * Simple in-memory sliding-window rate limiter per client IP.
 */
function createRateLimiter({ windowMs = 60_000, maxRequests = 20 } = {}) {
  const hits = new Map();

  return (req, res, next) => {
    const now = Date.now();
    const ip = req.ip || req.socket?.remoteAddress || 'unknown';
    const timestamps = (hits.get(ip) || []).filter((ts) => now - ts < windowMs);

    if (timestamps.length >= maxRequests) {
      return res.status(429).json({
        error: 'Rate limit exceeded. Please wait before running another audit.',
        errors: [
          createDiagnosticError({
            stage: 'rate-limit',
            code: 'RATE_LIMITED',
            message: `Exceeded ${maxRequests} scans per ${Math.round(windowMs / 1000)}s.`,
          }),
        ],
      });
    }

    timestamps.push(now);
    hits.set(ip, timestamps);
    return next();
  };
}

function createApp(config = {}) {
  const app = express();
  app.disable('x-powered-by');

  // Defensive security headers for the audit dashboard itself
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    );
    next();
  });

  app.use(express.json({ limit: '64kb' }));

  app.use((err, _req, res, next) => {
    if (err instanceof SyntaxError && err.status === 400 && 'body' in err) {
      return res.status(400).json({
        error: 'Malformed JSON request body.',
        errors: [
          createDiagnosticError({
            stage: 'api-input',
            code: 'MALFORMED_JSON',
            message: err.message,
          }),
        ],
      });
    }
    return next(err);
  });

  app.use(express.static(path.join(__dirname, '..', 'public')));

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, service: 'sentinel-passive-audit', version: '1.0.0' });
  });

  const rateLimiter = createRateLimiter(config.rateLimit);

  app.post('/api/scan', rateLimiter, async (req, res) => {
    const { url, options } = req.body || {};

    if (!url || typeof url !== 'string' || !url.trim()) {
      return res.status(400).json({
        error: 'Please enter a valid target URL (e.g., https://example.com).',
        errors: [
          createDiagnosticError({
            stage: 'api-input',
            code: 'MISSING_URL',
            message: 'Request body must include a non-empty "url" string.',
          }),
        ],
      });
    }

    const sanitizedOptions = {
      checkTls: options?.checkTls !== false,
      checkHeaders: options?.checkHeaders !== false,
      checkCookies: options?.checkCookies !== false,
      checkCors: options?.checkCors !== false,
      checkHtml: options?.checkHtml !== false,
      checkWellKnown: options?.checkWellKnown !== false,
      followRedirects: options?.followRedirects !== false,
      // Never allow SSRF override from HTTP API
      allowPrivate: Boolean(config.allowPrivateForTesting),
    };

    try {
      const report = await scanWebsite(url.trim(), sanitizedOptions);
      return res.json(report);
    } catch (err) {
      return res.status(500).json({
        error: 'Unexpected scanner failure.',
        errors: [
          createDiagnosticError({
            stage: 'server',
            code: err.code || 'INTERNAL_ERROR',
            message: err.message || 'Unknown error during audit.',
          }),
        ],
      });
    }
  });

  return app;
}

if (require.main === module) {
  const app = createApp();
  app.listen(DEFAULT_PORT, DEFAULT_HOST, () => {
    console.log(`Sentinel Passive Audit Dashboard running at http://${DEFAULT_HOST}:${DEFAULT_PORT}`);
  });
}

module.exports = {
  createApp,
};
