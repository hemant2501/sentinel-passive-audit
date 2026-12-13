/**
 * Passive HTML & Client-Side Posture Analyzer (using Cheerio).
 */

const cheerio = require('cheerio');
const { createFinding, createDiagnosticError } = require('./findingTypes');

const SENSITIVE_COMMENT_REGEX = /\b(password|passwd|secret|api[_-]?key|access[_-]?token|private[_-]?key|todo|fixme|hack|staging|internal)\b/i;

/**
 * Determine if a URL attribute points to a different origin than the target page.
 */
function isExternalOrigin(attrUrl, baseUrl) {
  if (!attrUrl || attrUrl.startsWith('/') || attrUrl.startsWith('#') || attrUrl.startsWith('data:')) {
    return false;
  }
  try {
    const resolved = new URL(attrUrl, baseUrl);
    return resolved.origin !== baseUrl.origin;
  } catch {
    return false;
  }
}

/**
 * Analyze HTML body passively for mixed content, missing SRI, insecure forms, tabnabbing, and disclosures.
 */
function analyzeHtml(htmlBody, contentType = '', targetUrl) {
  const findings = [];
  const errors = [];

  if (!htmlBody || typeof htmlBody !== 'string') {
    return { findings, errors, stats: null };
  }

  const isHtmlContentType =
    !contentType ||
    /text\/html|application\/xhtml\+xml/i.test(contentType) ||
    /<html[\s>]|<!doctype\s+html/i.test(htmlBody.slice(0, 512));

  if (!isHtmlContentType) {
    return { findings, errors, stats: null };
  }

  let $;
  try {
    $ = cheerio.load(htmlBody);
  } catch (err) {
    errors.push(
      createDiagnosticError({
        stage: 'html-parser',
        code: 'HTML_PARSE_ERROR',
        message: `Failed to parse HTML document: ${err.message}`,
        recoverable: true,
      })
    );
    return { findings, errors, stats: null };
  }

  const isHttps = targetUrl && targetUrl.protocol === 'https:';

  // 1. Mixed Content checks (on HTTPS pages)
  if (isHttps) {
    const activeMixed = [];
    const passiveMixed = [];

    $('script[src], iframe[src], object[data], embed[src]').each((_, el) => {
      const src = $(el).attr('src') || $(el).attr('data') || '';
      if (/^http:\/\//i.test(src.trim())) {
        activeMixed.push(`${el.tagName}: ${src.trim()}`);
      }
    });

    $('link[rel~="stylesheet"][href]').each((_, el) => {
      const href = $(el).attr('href') || '';
      if (/^http:\/\//i.test(href.trim())) {
        activeMixed.push(`link[stylesheet]: ${href.trim()}`);
      }
    });

    $('img[src], video[src], audio[src], source[src]').each((_, el) => {
      const src = $(el).attr('src') || '';
      if (/^http:\/\//i.test(src.trim())) {
        passiveMixed.push(`${el.tagName}: ${src.trim()}`);
      }
    });

    if (activeMixed.length > 0) {
      findings.push(
        createFinding({
          id: 'HTML_ACTIVE_MIXED_CONTENT',
          title: `Active Mixed Content Detected (${activeMixed.length} resource(s))`,
          severity: 'high',
          category: 'HTML / Transport',
          cwe: 'CWE-311',
          owasp: 'A02:2021 Cryptographic Failures',
          description:
            'The HTTPS page loads active resources (scripts, stylesheets, or iframes) over unencrypted http:// URLs, enabling network MitM script tampering.',
          evidence: activeMixed.slice(0, 10).join('\n'),
          remediation: 'Update all external script, stylesheet, and iframe URLs to https://.',
        })
      );
    }

    if (passiveMixed.length > 0) {
      findings.push(
        createFinding({
          id: 'HTML_PASSIVE_MIXED_CONTENT',
          title: `Passive Mixed Content Detected (${passiveMixed.length} media resource(s))`,
          severity: 'medium',
          category: 'HTML / Transport',
          cwe: 'CWE-311',
          owasp: 'A02:2021 Cryptographic Failures',
          description:
            'The HTTPS page references images/audio/video over unencrypted http:// URLs, triggering mixed-content browser warnings.',
          evidence: passiveMixed.slice(0, 10).join('\n'),
          remediation: 'Serve all embedded media over https:// or upgrade-insecure-requests.',
        })
      );
    }
  }

  // 2. Missing Subresource Integrity (SRI) on cross-origin scripts/stylesheets
  const missingSri = [];
  $('script[src]').each((_, el) => {
    const src = ($(el).attr('src') || '').trim();
    if (isExternalOrigin(src, targetUrl) && !$(el).attr('integrity')) {
      missingSri.push(`script: ${src}`);
    }
  });
  $('link[rel~="stylesheet"][href]').each((_, el) => {
    const href = ($(el).attr('href') || '').trim();
    if (isExternalOrigin(href, targetUrl) && !$(el).attr('integrity')) {
      missingSri.push(`stylesheet: ${href}`);
    }
  });

  if (missingSri.length > 0) {
    findings.push(
      createFinding({
        id: 'HTML_MISSING_SRI',
        title: `External Scripts/Stylesheets Missing Subresource Integrity (${missingSri.length})`,
        severity: 'medium',
        category: 'HTML / Supply Chain',
        cwe: 'CWE-353',
        owasp: 'A08:2021 Software and Data Integrity Failures',
        description:
          'Third-party scripts or stylesheets are loaded without an integrity="sha384-..." attribute. If the external CDN is compromised, malicious code can execute in your origin.',
        evidence: missingSri.slice(0, 10).join('\n'),
        remediation:
          'Add integrity="sha384-<hash>" and crossorigin="anonymous" to third-party <script> and <link> tags, or self-host the assets.',
      })
    );
  }

  // 3. Insecure Form Actions & Password Fields
  const insecureForms = [];
  const getPasswordForms = [];

  $('form').each((_, formEl) => {
    const $form = $(formEl);
    const action = ($form.attr('action') || '').trim();
    const method = ($form.attr('method') || 'get').trim().toLowerCase();
    const hasPassword = $form.find('input[type="password"]').length > 0;

    if (/^http:\/\//i.test(action)) {
      insecureForms.push(`action="${action}" (method=${method})`);
    }
    if (hasPassword && method === 'get') {
      getPasswordForms.push(`action="${action || '<self>'}" uses method="GET" with password input`);
    }
  });

  if (insecureForms.length > 0) {
    findings.push(
      createFinding({
        id: 'HTML_INSECURE_FORM_ACTION',
        title: 'Form Submits Data Over Unencrypted HTTP',
        severity: 'high',
        category: 'HTML / Transport',
        cwe: 'CWE-319',
        owasp: 'A02:2021 Cryptographic Failures',
        description: 'One or more <form> elements target an http:// action URL, transmitting user input in cleartext.',
        evidence: insecureForms.join('\n'),
        remediation: 'Change form action URLs to https://.',
      })
    );
  }

  if (getPasswordForms.length > 0) {
    findings.push(
      createFinding({
        id: 'HTML_PASSWORD_FORM_GET',
        title: 'Password Input Submitted via HTTP GET Method',
        severity: 'high',
        category: 'HTML / Authentication',
        cwe: 'CWE-598',
        owasp: 'A07:2021 Identification and Authentication Failures',
        description:
          'A form containing a password input uses method="GET", causing passwords to be appended to URLs, browser history, and server access logs.',
        evidence: getPasswordForms.join('\n'),
        remediation: 'Always use method="POST" over HTTPS for authentication and password forms.',
      })
    );
  }

  // 4. Reverse Tabnabbing (<a target="_blank"> without rel="noopener")
  const tabnabbingLinks = [];
  $('a[target="_blank"]').each((_, el) => {
    const rel = ($(el).attr('rel') || '').toLowerCase();
    const tokens = rel.split(/\s+/).filter(Boolean);
    if (!tokens.includes('noopener') && !tokens.includes('noreferrer')) {
      const href = $(el).attr('href') || '<no-href>';
      if (isExternalOrigin(href, targetUrl)) {
        tabnabbingLinks.push(href);
      }
    }
  });

  if (tabnabbingLinks.length > 0) {
    findings.push(
      createFinding({
        id: 'HTML_TABNABBING_RISK',
        title: `External target="_blank" Links Missing rel="noopener" (${tabnabbingLinks.length})`,
        severity: 'low',
        category: 'HTML / Client Security',
        cwe: 'CWE-1022',
        owasp: 'A05:2021 Security Misconfiguration',
        description:
          'External links opening in a new tab without rel="noopener noreferrer" can grant legacy browsers access to window.opener.',
        evidence: tabnabbingLinks.slice(0, 8).join('\n'),
        remediation: 'Add rel="noopener noreferrer" to external target="_blank" links.',
      })
    );
  }

  // 5. Inline event handlers / javascript: URIs
  let inlineHandlerCount = 0;
  $('*').each((_, el) => {
    const attribs = el.attribs || {};
    for (const key of Object.keys(attribs)) {
      if (/^on[a-z]+$/i.test(key)) {
        inlineHandlerCount += 1;
      }
    }
  });
  const jsLinks = $('a[href^="javascript:"]').length;

  if (inlineHandlerCount > 0 || jsLinks > 0) {
    findings.push(
      createFinding({
        id: 'HTML_INLINE_SCRIPT_HANDLERS',
        title: 'Inline Event Handlers or javascript: URIs Found',
        severity: 'info',
        category: 'HTML / Client Security',
        cwe: 'CWE-79',
        owasp: 'A03:2021 Injection',
        description: `Detected ${inlineHandlerCount} inline on* event attribute(s) and ${jsLinks} javascript: link(s). These prevent adopting a strict Content-Security-Policy without 'unsafe-inline'.`,
        evidence: `Inline handlers: ${inlineHandlerCount}, javascript: URIs: ${jsLinks}`,
        remediation: 'Move inline event handlers into external JS modules using addEventListener().',
      })
    );
  }

  // 6. Sensitive HTML comments
  const commentMatches = [];
  const commentRegex = /<!--([\s\S]*?)-->/g;
  let match;
  while ((match = commentRegex.exec(htmlBody)) !== null) {
    const text = match[1].trim();
    if (text && SENSITIVE_COMMENT_REGEX.test(text)) {
      commentMatches.push(text.slice(0, 140).replace(/\s+/g, ' '));
    }
  }

  if (commentMatches.length > 0) {
    findings.push(
      createFinding({
        id: 'HTML_SENSITIVE_COMMENTS',
        title: `Potentially Sensitive Keywords in HTML Comments (${commentMatches.length})`,
        severity: 'low',
        category: 'Information Disclosure',
        cwe: 'CWE-615',
        owasp: 'A05:2021 Security Misconfiguration',
        description:
          'HTML comments returned to the client contain keywords like TODO, FIXME, password, secret, token, or internal notes.',
        evidence: commentMatches.slice(0, 5).join('\n---\n'),
        remediation: 'Strip developer comments from production HTML templates.',
      })
    );
  }

  // 7. Generator meta tag disclosure
  const generator = $('meta[name="generator"]').attr('content');
  if (generator) {
    findings.push(
      createFinding({
        id: 'HTML_META_GENERATOR_DISCLOSURE',
        title: 'CMS/Framework Version Disclosed in <meta name="generator">',
        severity: 'info',
        category: 'Information Disclosure',
        cwe: 'CWE-200',
        owasp: 'A05:2021 Security Misconfiguration',
        description: `The HTML <meta name="generator"> tag exposes "${generator}".`,
        evidence: `<meta name="generator" content="${generator}">`,
        remediation: 'Remove the generator meta tag in production builds.',
      })
    );
  }

  return {
    findings,
    errors,
    stats: {
      title: $('title').first().text().trim() || null,
      scriptsCount: $('script').length,
      formsCount: $('form').length,
      linksCount: $('a').length,
    },
  };
}

module.exports = {
  analyzeHtml,
};
