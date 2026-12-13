/**
 * Passive SSL/TLS & Certificate Posture Analyzer.
 */

const tls = require('tls');
const { createFinding, createDiagnosticError } = require('./findingTypes');
const { resolveAndCheckHost } = require('./ssrfGuard');

/**
 * Inspect TLS handshake metadata and leaf certificate details without sending HTTP payloads.
 */
async function inspectTlsSocket(urlObj, options = {}) {
  const { allowPrivate = false, timeoutMs = 8000 } = options;
  const records = await resolveAndCheckHost(urlObj.hostname, { allowPrivate });
  const pinned = records[0];
  const port = Number(urlObj.port) || 443;

  return new Promise((resolve, reject) => {
    let settled = false;

    const socket = tls.connect(
      {
        host: pinned.address,
        port,
        servername: urlObj.hostname,
        rejectUnauthorized: false,
      },
      () => {
        if (settled) return;
        settled = true;

        try {
          const protocol = socket.getProtocol();
          const cipher = socket.getCipher();
          const cert = socket.getPeerCertificate(true);
          const authorized = socket.authorized;
          const authorizationError = socket.authorizationError || null;
          const ephemeralKeyInfo =
            typeof socket.getEphemeralKeyInfo === 'function'
              ? socket.getEphemeralKeyInfo()
              : null;

          socket.end();
          resolve({
            protocol,
            cipher,
            cert,
            authorized,
            authorizationError,
            ephemeralKeyInfo,
            remoteAddress: pinned.address,
          });
        } catch (err) {
          socket.destroy();
          reject(err);
        }
      }
    );

    socket.setTimeout(timeoutMs, () => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(
        Object.assign(new Error(`TLS handshake timed out after ${timeoutMs}ms`), {
          code: 'ETIMEDOUT',
        })
      );
    });

    socket.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

/**
 * Evaluate TLS info (either from live socket or pre-populated fixture for testing/demo).
 */
function evaluateTlsInfo(tlsInfo, targetUrl) {
  const findings = [];
  const errors = [];

  if (!tlsInfo) {
    return { findings, errors, summary: null };
  }

  const { protocol, cipher, cert, authorized, authorizationError, ephemeralKeyInfo } = tlsInfo;

  // 1. Certificate trust & hostname validation
  if (!authorized && authorizationError) {
    const errStr = String(authorizationError);
    let title = 'Untrusted or Invalid TLS Certificate';
    let severity = 'critical';
    let remediation =
      'Install a valid TLS certificate issued by a trusted Certificate Authority (e.g., Let\'s Encrypt, DigiCert) matching the domain name.';

    if (errStr.includes('CERT_HAS_EXPIRED')) {
      title = 'TLS Certificate Has Expired';
      remediation = 'Renew the expired TLS certificate immediately and reload the web server.';
    } else if (errStr.includes('DEPTH_ZERO_SELF_SIGNED_CERT') || errStr.includes('SELF_SIGNED_CERT_IN_CHAIN')) {
      title = 'Self-Signed TLS Certificate Detected';
      remediation = 'Replace the self-signed certificate with a certificate signed by a publicly trusted CA.';
    } else if (errStr.includes('ERR_TLS_CERT_ALTNAME_INVALID') || errStr.includes('HOSTNAME_MISMATCH')) {
      title = 'TLS Certificate Hostname Mismatch';
      remediation = `Ensure the certificate Subject Alternative Name (SAN) covers "${targetUrl.hostname}".`;
    } else if (errStr.includes('UNABLE_TO_VERIFY_LEAF_SIGNATURE') || errStr.includes('UNABLE_TO_GET_ISSUER_CERT')) {
      title = 'Incomplete TLS Certificate Chain';
      severity = 'high';
      remediation = 'Configure the server to serve the full intermediate certificate chain alongside the leaf certificate.';
    }

    findings.push(
      createFinding({
        id: 'TLS_CERT_UNTRUSTED',
        title,
        severity,
        category: 'TLS / Certificate',
        cwe: 'CWE-295',
        owasp: 'A02:2021 Cryptographic Failures',
        description: `TLS certificate validation failed with error "${errStr}". Browsers will block or warn users with security errors.`,
        evidence: `authorizationError: ${errStr}`,
        remediation,
      })
    );
  }

  // 2. Protocol version check
  if (protocol === 'TLSv1' || protocol === 'TLSv1.1' || protocol === 'SSLv3' || protocol === 'SSLv2') {
    findings.push(
      createFinding({
        id: 'TLS_DEPRECATED_PROTOCOL',
        title: `Deprecated TLS/SSL Protocol Negotiated (${protocol})`,
        severity: 'high',
        category: 'TLS / Protocol',
        cwe: 'CWE-326',
        owasp: 'A02:2021 Cryptographic Failures',
        description: `The server negotiated ${protocol}, which has known cryptographic weaknesses and is deprecated by RFC 8996.`,
        evidence: `Negotiated protocol: ${protocol}`,
        remediation: 'Disable SSLv3, TLS 1.0, and TLS 1.1. Enable only TLS 1.2 and TLS 1.3.',
        codeSnippet: `# Nginx\nssl_protocols TLSv1.2 TLSv1.3;\nssl_prefer_server_ciphers off;`,
      })
    );
  } else if (protocol === 'TLSv1.2') {
    findings.push(
      createFinding({
        id: 'TLS_1_3_RECOMMENDED',
        title: 'TLS 1.3 Not Negotiated (Server Used TLS 1.2)',
        severity: 'info',
        category: 'TLS / Protocol',
        cwe: 'CWE-326',
        owasp: 'A02:2021 Cryptographic Failures',
        description: 'The server negotiated TLS 1.2. While acceptable with strong ciphers, enabling TLS 1.3 improves both security and handshake latency.',
        evidence: `Negotiated protocol: ${protocol}`,
        remediation: 'Enable TLS 1.3 alongside TLS 1.2 on your web server or CDN.',
      })
    );
  }

  // 3. Cipher suite checks
  if (cipher && cipher.name) {
    const weakCipherMatch = /(RC4|DES|3DES|MD5|NULL|EXPORT|ANON|ADH|AECDH)/i.exec(cipher.name);
    if (weakCipherMatch) {
      findings.push(
        createFinding({
          id: 'TLS_WEAK_CIPHER',
          title: `Weak TLS Cipher Suite Negotiated (${cipher.name})`,
          severity: 'high',
          category: 'TLS / Cipher',
          cwe: 'CWE-327',
          owasp: 'A02:2021 Cryptographic Failures',
          description: `The negotiated cipher suite "${cipher.name}" uses deprecated/weak cryptography (${weakCipherMatch[1]}).`,
          evidence: JSON.stringify(cipher),
          remediation: 'Restrict server cipher suites to modern AEAD ciphers (AES-GCM, ChaCha20-Poly1305) with ECDHE key exchange.',
        })
      );
    }
  }

  // 4. Certificate expiration & key strength checks
  let certSummary = null;
  if (cert && Object.keys(cert).length > 0) {
    const validFrom = cert.valid_from ? new Date(cert.valid_from) : null;
    const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
    const now = new Date();
    const daysRemaining = validTo ? Math.floor((validTo.getTime() - now.getTime()) / 86400000) : null;

    if (validFrom && validFrom > now) {
      findings.push(
        createFinding({
          id: 'TLS_CERT_NOT_YET_VALID',
          title: 'TLS Certificate Not Yet Valid',
          severity: 'critical',
          category: 'TLS / Certificate',
          cwe: 'CWE-295',
          owasp: 'A02:2021 Cryptographic Failures',
          description: `The certificate validity period starts in the future (${cert.valid_from}).`,
          evidence: `valid_from: ${cert.valid_from}`,
          remediation: 'Check server clock synchronization (NTP) and issue a currently valid certificate.',
        })
      );
    }

    if (daysRemaining !== null && daysRemaining >= 0 && daysRemaining <= 14) {
      findings.push(
        createFinding({
          id: 'TLS_CERT_EXPIRING_SOON',
          title: `TLS Certificate Expiring Soon (${daysRemaining} day(s) left)`,
          severity: 'high',
          category: 'TLS / Certificate',
          cwe: 'CWE-298',
          owasp: 'A02:2021 Cryptographic Failures',
          description: `The leaf TLS certificate will expire on ${cert.valid_to} (${daysRemaining} days remaining).`,
          evidence: `valid_to: ${cert.valid_to}`,
          remediation: 'Renew the TLS certificate immediately and configure automated renewal (e.g., ACME/Certbot).',
        })
      );
    } else if (daysRemaining !== null && daysRemaining > 14 && daysRemaining <= 30) {
      findings.push(
        createFinding({
          id: 'TLS_CERT_EXPIRING_WARNING',
          title: `TLS Certificate Expires Within 30 Days (${daysRemaining} days left)`,
          severity: 'medium',
          category: 'TLS / Certificate',
          cwe: 'CWE-298',
          owasp: 'A02:2021 Cryptographic Failures',
          description: `The certificate expires on ${cert.valid_to}.`,
          evidence: `valid_to: ${cert.valid_to}`,
          remediation: 'Schedule certificate renewal or verify automated renewal is active.',
        })
      );
    }

    if (cert.bits && !cert.asn1Curve && !cert.nistCurve && cert.bits < 2048) {
      findings.push(
        createFinding({
          id: 'TLS_WEAK_KEY_SIZE',
          title: `Weak Certificate Public Key Size (${cert.bits} bits)`,
          severity: 'high',
          category: 'TLS / Certificate',
          cwe: 'CWE-326',
          owasp: 'A02:2021 Cryptographic Failures',
          description: `The certificate uses a ${cert.bits}-bit RSA/DSA key, which is below the 2048-bit minimum standard.`,
          evidence: `Key bits: ${cert.bits}`,
          remediation: 'Re-issue the certificate with at least a 2048-bit RSA key or a 256-bit ECDSA (P-256) key.',
        })
      );
    }

    certSummary = {
      subject: cert.subject || null,
      issuer: cert.issuer || null,
      validFrom: cert.valid_from || null,
      validTo: cert.valid_to || null,
      daysRemaining,
      subjectAltName: cert.subjectaltname || null,
      bits: cert.bits || null,
      curve: cert.nistCurve || cert.asn1Curve || null,
      fingerprint256: cert.fingerprint256 || null,
      serialNumber: cert.serialNumber || null,
    };
  }

  return {
    findings,
    errors,
    summary: {
      protocol: protocol || null,
      cipher: cipher || null,
      authorized: Boolean(authorized),
      authorizationError: authorizationError || null,
      ephemeralKeyInfo: ephemeralKeyInfo || null,
      certificate: certSummary,
    },
  };
}

/**
 * Full TLS analysis entry point for a target URL.
 */
async function analyzeTls(urlObj, options = {}) {
  if (urlObj.protocol !== 'https:') {
    return {
      findings: [
        createFinding({
          id: 'HTTPS_NOT_USED',
          title: 'Insecure Unencrypted HTTP Transport',
          severity: 'critical',
          category: 'TLS / Transport',
          cwe: 'CWE-319',
          owasp: 'A02:2021 Cryptographic Failures',
          description: `The target URL "${urlObj.href}" uses plain HTTP without TLS encryption. All traffic, credentials, and cookies are exposed to eavesdropping and tampering.`,
          evidence: `Protocol: ${urlObj.protocol}`,
          remediation: 'Serve the site exclusively over HTTPS with a valid TLS certificate and redirect all HTTP requests to HTTPS.',
          codeSnippet: `# Nginx HTTP -> HTTPS redirect\nserver {\n  listen 80;\n  return 301 https://$host$request_uri;\n}`,
        }),
      ],
      errors: [],
      summary: null,
    };
  }

  try {
    const tlsInfo = await inspectTlsSocket(urlObj, options);
    return evaluateTlsInfo(tlsInfo, urlObj);
  } catch (err) {
    return {
      findings: [],
      errors: [
        createDiagnosticError({
          stage: 'tls-inspection',
          code: err.code || 'TLS_INSPECTION_FAILED',
          message: `Could not complete TLS inspection for ${urlObj.hostname}: ${err.message}`,
          details: { host: urlObj.hostname, port: urlObj.port || 443 },
          recoverable: true,
        }),
      ],
      summary: null,
    };
  }
}

module.exports = {
  inspectTlsSocket,
  evaluateTlsInfo,
  analyzeTls,
};
