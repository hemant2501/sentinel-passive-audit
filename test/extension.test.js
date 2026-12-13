const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const extAnalyzers = require('../chrome-extension/analyzers.js');

describe('Chrome Extension Manifest & Assets', () => {
  const extDir = path.join(__dirname, '..', 'chrome-extension');

  it('has a valid Manifest V3 configuration and existing assets', () => {
    const manifest = JSON.parse(fs.readFileSync(path.join(extDir, 'manifest.json'), 'utf8'));
    assert.equal(manifest.manifest_version, 3);
    assert.ok(manifest.permissions.includes('activeTab'));
    assert.ok(manifest.permissions.includes('cookies'));
    assert.ok(manifest.permissions.includes('webRequest'));
    assert.ok(manifest.permissions.includes('scripting'));

    const requiredFiles = [
      manifest.background.service_worker,
      manifest.action.default_popup,
      ...Object.values(manifest.icons),
      'popup.css',
      'popup.js',
      'analyzers.js',
    ];
    for (const rel of requiredFiles) {
      assert.ok(fs.existsSync(path.join(extDir, rel)), `Missing extension file: ${rel}`);
    }
  });
});

describe('Chrome Extension Browser Analyzers', () => {
  it('analyzes Chrome cookie objects including no_restriction and unspecified', () => {
    const res = extAnalyzers.analyzeCookieObjects(
      [
        { name: 'auth_token', httpOnly: false, secure: false, sameSite: 'unspecified', path: '/' },
        { name: 'cross', httpOnly: true, secure: false, sameSite: 'no_restriction', path: '/' },
      ],
      new URL('https://example.com')
    );
    const ids = new Set(res.findings.map((f) => f.id));
    assert.ok(ids.has('COOKIE_MISSING_HTTPONLY_auth_token'));
    assert.ok(ids.has('COOKIE_MISSING_SECURE_auth_token'));
    assert.ok(ids.has('COOKIE_MISSING_SAMESITE_auth_token'));
    assert.ok(ids.has('COOKIE_SAMESITE_NONE_INSECURE_cross'));
  });

  it('evaluates DOM signals and builds the offline demo report', () => {
    const demo = extAnalyzers.buildDemoReport();
    assert.equal(demo.mode, 'demo');
    assert.ok(demo.findings.length >= 10);
    assert.ok(demo.errors.length >= 2);
  });
});
