/**
 * SSRF protection, DNS pinning, and safe HTTP/HTTPS transport fetcher.
 */

const dns = require('dns').promises;
const http = require('http');
const https = require('https');
const net = require('net');
const { createDiagnosticError } = require('./findingTypes');

const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB cap for passive HTML inspection
const DEFAULT_TIMEOUT_MS = 10000;
const MAX_REDIRECTS = 6;

/**
 * Convert an IPv4 string to a 32-bit unsigned integer.
 */
function ipv4ToInt(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return null;
  }
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

/**
 * Check if an IPv4 address falls inside private, loopback, link-local, or reserved ranges.
 */
function isPrivateOrReservedIPv4(ip) {
  const num = ipv4ToInt(ip);
  if (num === null) return true;

  const ranges = [
    ['0.0.0.0', 8],       // Current network
    ['10.0.0.0', 8],      // RFC 1918
    ['100.64.0.0', 10],   // CGNAT
    ['127.0.0.0', 8],     // Loopback
    ['169.254.0.0', 16],  // Link-local / Cloud metadata
    ['172.16.0.0', 12],   // RFC 1918
    ['192.0.0.0', 24],    // IETF protocol assignments
    ['192.0.2.0', 24],    // TEST-NET-1
    ['192.168.0.0', 16],  // RFC 1918
    ['198.18.0.0', 15],   // Benchmarking
    ['198.51.100.0', 24], // TEST-NET-2
    ['203.0.113.0', 24],  // TEST-NET-3
    ['224.0.0.0', 4],     // Multicast
    ['240.0.0.0', 4],     // Reserved / Broadcast
  ];

  for (const [base, prefix] of ranges) {
    const baseInt = ipv4ToInt(base);
    const mask = prefix === 0 ? 0 : (~((1 << (32 - prefix)) - 1) >>> 0);
    if ((num & mask) === (baseInt & mask)) {
      return true;
    }
  }
  return false;
}

/**
 * Check if an IPv6 address is loopback, unspecified, link-local, ULA, multicast, or IPv4-mapped private.
 */
function isPrivateOrReservedIPv6(ip) {
  const lower = ip.toLowerCase().split('%')[0];

  if (lower === '::' || lower === '::1') return true;

  // Handle IPv4-mapped IPv6 like ::ffff:127.0.0.1 or ::ffff:7f00:1
  if (lower.startsWith('::ffff:')) {
    const rest = lower.slice(7);
    if (net.isIPv4(rest)) {
      return isPrivateOrReservedIPv4(rest);
    }
    const hexParts = rest.split(':');
    if (hexParts.length === 2) {
      const hi = parseInt(hexParts[0], 16);
      const lo = parseInt(hexParts[1], 16);
      if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
        const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
        return isPrivateOrReservedIPv4(ipv4);
      }
    }
  }

  // Expand first hextet for prefix checks
  const firstHextet = parseInt(lower.split(':')[0] || '0', 16);
  if (Number.isNaN(firstHextet)) return true;

  // fc00::/7 (Unique Local Address)
  if ((firstHextet & 0xfe00) === 0xfc00) return true;
  // fe80::/10 (Link-local)
  if ((firstHextet & 0xffc0) === 0xfe80) return true;
  // ff00::/8 (Multicast)
  if ((firstHextet & 0xff00) === 0xff00) return true;
  // 2001:db8::/32 (Documentation)
  if (lower.startsWith('2001:db8:')) return true;

  return false;
}

/**
 * Check whether an IP (v4 or v6) is private/reserved.
 */
function isBlockedIp(ip) {
  const version = net.isIP(ip);
  if (version === 4) return isPrivateOrReservedIPv4(ip);
  if (version === 6) return isPrivateOrReservedIPv6(ip);
  return true;
}

/**
 * Validate and normalize a user-provided target URL.
 */
function parseAndValidateUrl(rawInput) {
  if (!rawInput || typeof rawInput !== 'string') {
    throw createDiagnosticError({
      stage: 'url-validation',
      code: 'INVALID_INPUT',
      message: 'Target URL is required and must be a non-empty string.',
    });
  }

  const trimmed = rawInput.trim();
  const withScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;

  let parsed;
  try {
    parsed = new URL(withScheme);
  } catch (err) {
    throw createDiagnosticError({
      stage: 'url-validation',
      code: 'MALFORMED_URL',
      message: `Malformed URL: "${trimmed}"`,
      details: err.message,
    });
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw createDiagnosticError({
      stage: 'url-validation',
      code: 'UNSUPPORTED_PROTOCOL',
      message: `Unsupported protocol "${parsed.protocol}". Only http: and https: are allowed.`,
    });
  }

  if (parsed.username || parsed.password) {
    throw createDiagnosticError({
      stage: 'url-validation',
      code: 'EMBEDDED_CREDENTIALS',
      message: 'URLs containing embedded username/password credentials are not allowed.',
    });
  }

  if (!parsed.hostname) {
    throw createDiagnosticError({
      stage: 'url-validation',
      code: 'MISSING_HOSTNAME',
      message: 'Target URL does not include a valid hostname.',
    });
  }

  return parsed;
}

/**
 * Resolve hostname and enforce SSRF rules on all returned IP addresses.
 */
async function resolveAndCheckHost(hostname, { allowPrivate = false } = {}) {
  const cleanHost = hostname.replace(/^\[|\]$/g, '');

  if (net.isIP(cleanHost)) {
    if (!allowPrivate && isBlockedIp(cleanHost)) {
      throw createDiagnosticError({
        stage: 'ssrf-guard',
        code: 'BLOCKED_PRIVATE_IP',
        message: `Blocked connection to private, loopback, or reserved IP address (${cleanHost}).`,
      });
    }
    return [{ address: cleanHost, family: net.isIP(cleanHost) }];
  }

  if (
    !allowPrivate &&
    (cleanHost.toLowerCase() === 'localhost' || cleanHost.toLowerCase().endsWith('.local'))
  ) {
    throw createDiagnosticError({
      stage: 'ssrf-guard',
      code: 'BLOCKED_LOCALHOST',
      message: `Blocked connection to local hostname "${cleanHost}".`,
    });
  }

  let records;
  try {
    records = await dns.lookup(cleanHost, { all: true });
  } catch (err) {
    throw createDiagnosticError({
      stage: 'dns',
      code: err.code || 'DNS_LOOKUP_FAILED',
      message: `DNS resolution failed for "${cleanHost}": ${err.message}`,
      details: { hostname: cleanHost, errno: err.errno },
    });
  }

  if (!records || records.length === 0) {
    throw createDiagnosticError({
      stage: 'dns',
      code: 'DNS_NO_RECORDS',
      message: `DNS resolution returned no A/AAAA records for "${cleanHost}".`,
    });
  }

  for (const rec of records) {
    if (!allowPrivate && isBlockedIp(rec.address)) {
      throw createDiagnosticError({
        stage: 'ssrf-guard',
        code: 'BLOCKED_RESOLVED_PRIVATE_IP',
        message: `Hostname "${cleanHost}" resolved to blocked private/reserved IP (${rec.address}).`,
        details: { hostname: cleanHost, address: rec.address },
      });
    }
  }

  return records;
}

/**
 * Perform a single HTTP/HTTPS request pinned to a verified IP address.
 */
function executePinnedRequest(urlObj, pinnedRecord, options = {}) {
  const {
    method = 'GET',
    headers = {},
    timeoutMs = DEFAULT_TIMEOUT_MS,
    rejectUnauthorized = true,
  } = options;

  return new Promise((resolve, reject) => {
    const isHttps = urlObj.protocol === 'https:';
    const transport = isHttps ? https : http;
    const startTime = Date.now();

    const reqOptions = {
      protocol: urlObj.protocol,
      hostname: urlObj.hostname,
      port: urlObj.port || (isHttps ? 443 : 80),
      path: `${urlObj.pathname}${urlObj.search}`,
      method,
      headers: {
        'User-Agent': 'SentinelPassiveAudit/1.0 (+defensive-security-audit)',
        Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        ...headers,
      },
      timeout: timeoutMs,
      lookup: (_hostname, _opts, cb) => {
        cb(null, pinnedRecord.address, pinnedRecord.family);
      },
      ...(isHttps ? { rejectUnauthorized } : {}),
    };

    const req = transport.request(reqOptions, (res) => {
      const chunks = [];
      let totalBytes = 0;
      let truncated = false;

      res.on('data', (chunk) => {
        if (totalBytes + chunk.length > MAX_BODY_BYTES) {
          const remaining = MAX_BODY_BYTES - totalBytes;
          if (remaining > 0) {
            chunks.push(chunk.subarray(0, remaining));
            totalBytes += remaining;
          }
          truncated = true;
          res.destroy();
          return;
        }
        chunks.push(chunk);
        totalBytes += chunk.length;
      });

      res.on('close', () => {
        if (truncated) {
          resolve({
            statusCode: res.statusCode,
            statusMessage: res.statusMessage,
            headers: res.headers,
            rawHeaders: res.rawHeaders,
            body: Buffer.concat(chunks).toString('utf8'),
            truncated: true,
            responseTimeMs: Date.now() - startTime,
            remoteAddress: pinnedRecord.address,
          });
        }
      });

      res.on('end', () => {
        resolve({
          statusCode: res.statusCode,
          statusMessage: res.statusMessage,
          headers: res.headers,
          rawHeaders: res.rawHeaders,
          body: Buffer.concat(chunks).toString('utf8'),
          truncated,
          responseTimeMs: Date.now() - startTime,
          remoteAddress: pinnedRecord.address,
        });
      });
    });

    req.on('timeout', () => {
      req.destroy(
        Object.assign(new Error(`Request timed out after ${timeoutMs}ms`), {
          code: 'ETIMEDOUT',
        })
      );
    });

    req.on('error', (err) => {
      reject(err);
    });

    req.end();
  });
}

/**
 * Safely fetch a URL following redirects with per-hop SSRF verification.
 * Captures strict TLS failures and optionally retries with rejectUnauthorized: false
 * so downstream passive header/HTML analyzers can still report all misconfigurations.
 */
async function safeFetch(rawUrl, options = {}) {
  const {
    followRedirects = true,
    allowPrivate = false,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    method = 'GET',
    headers = {},
  } = options;

  const errors = [];
  const redirectChain = [];
  const visited = new Set();

  let currentUrl = parseAndValidateUrl(rawUrl);
  let tlsStrictFailed = false;

  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    const records = await resolveAndCheckHost(currentUrl.hostname, { allowPrivate });
    const pinned = records[0];

    let response;
    try {
      response = await executePinnedRequest(currentUrl, pinned, {
        method,
        headers,
        timeoutMs,
        rejectUnauthorized: true,
      });
    } catch (err) {
      const isTlsError =
        err.code &&
        (err.code.startsWith('CERT_') ||
          err.code.startsWith('ERR_TLS_') ||
          err.code.includes('SELF_SIGNED') ||
          err.code === 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' ||
          err.code === 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY');

      if (isTlsError && currentUrl.protocol === 'https:') {
        tlsStrictFailed = true;
        errors.push(
          createDiagnosticError({
            stage: 'tls-verification',
            code: err.code || 'TLS_VERIFICATION_FAILED',
            message: `Strict TLS certificate verification failed for ${currentUrl.origin}: ${err.message}`,
            details: { url: currentUrl.href },
            recoverable: true,
          })
        );

        try {
          response = await executePinnedRequest(currentUrl, pinned, {
            method,
            headers,
            timeoutMs,
            rejectUnauthorized: false,
          });
        } catch (fallbackErr) {
          throw createDiagnosticError({
            stage: 'http-transport',
            code: fallbackErr.code || 'TRANSPORT_ERROR',
            message: `Failed to connect to ${currentUrl.href}: ${fallbackErr.message}`,
            details: { url: currentUrl.href },
          });
        }
      } else {
        throw createDiagnosticError({
          stage: 'http-transport',
          code: err.code || 'TRANSPORT_ERROR',
          message: `HTTP request to ${currentUrl.href} failed: ${err.message}`,
          details: { url: currentUrl.href, errno: err.errno },
        });
      }
    }

    const isRedirect =
      response.statusCode >= 300 &&
      response.statusCode < 400 &&
      response.headers.location;

    if (isRedirect && followRedirects) {
      let nextUrl;
      try {
        nextUrl = new URL(response.headers.location, currentUrl);
      } catch (err) {
        errors.push(
          createDiagnosticError({
            stage: 'redirect',
            code: 'INVALID_REDIRECT_URL',
            message: `Server returned malformed Location header: "${response.headers.location}"`,
            recoverable: true,
          })
        );
        return {
          finalUrl: currentUrl.href,
          resolvedIp: pinned.address,
          redirectChain,
          response,
          tlsStrictFailed,
          errors,
        };
      }

      if (nextUrl.protocol !== 'http:' && nextUrl.protocol !== 'https:') {
        throw createDiagnosticError({
          stage: 'ssrf-guard',
          code: 'BLOCKED_REDIRECT_PROTOCOL',
          message: `Blocked redirect to unsupported protocol "${nextUrl.protocol}" (${nextUrl.href}).`,
        });
      }

      redirectChain.push({
        hop: hop + 1,
        from: currentUrl.href,
        to: nextUrl.href,
        statusCode: response.statusCode,
        responseTimeMs: response.responseTimeMs,
      });

      if (visited.has(nextUrl.href)) {
        errors.push(
          createDiagnosticError({
            stage: 'redirect',
            code: 'REDIRECT_LOOP',
            message: `Redirect loop detected pointing back to ${nextUrl.href}`,
            recoverable: false,
          })
        );
        return {
          finalUrl: currentUrl.href,
          resolvedIp: pinned.address,
          redirectChain,
          response,
          tlsStrictFailed,
          errors,
        };
      }

      visited.add(currentUrl.href);
      currentUrl = nextUrl;

      if (hop === MAX_REDIRECTS) {
        errors.push(
          createDiagnosticError({
            stage: 'redirect',
            code: 'TOO_MANY_REDIRECTS',
            message: `Exceeded maximum redirect limit (${MAX_REDIRECTS}) at ${currentUrl.href}`,
            recoverable: false,
          })
        );
        return {
          finalUrl: currentUrl.href,
          resolvedIp: pinned.address,
          redirectChain,
          response,
          tlsStrictFailed,
          errors,
        };
      }

      continue;
    }

    if (response.truncated) {
      errors.push(
        createDiagnosticError({
          stage: 'http-body',
          code: 'BODY_TRUNCATED',
          message: `Response body exceeded ${MAX_BODY_BYTES / (1024 * 1024)} MB limit and was truncated for passive HTML analysis.`,
          recoverable: true,
        })
      );
    }

    if (response.statusCode >= 400) {
      errors.push(
        createDiagnosticError({
          stage: 'http-status',
          code: `HTTP_${response.statusCode}`,
          message: `Target returned HTTP ${response.statusCode} ${response.statusMessage || ''}`.trim(),
          details: { url: currentUrl.href, statusCode: response.statusCode },
          recoverable: true,
        })
      );
    }

    return {
      finalUrl: currentUrl.href,
      resolvedIp: pinned.address,
      redirectChain,
      response,
      tlsStrictFailed,
      errors,
    };
  }
}

module.exports = {
  isPrivateOrReservedIPv4,
  isPrivateOrReservedIPv6,
  isBlockedIp,
  parseAndValidateUrl,
  resolveAndCheckHost,
  executePinnedRequest,
  safeFetch,
};
