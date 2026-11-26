'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parseCaddyfile,
  buildMermaidTopology,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildRouteMapMarkdown,
} = require('../src/caddyfile');
const { CaddyfileViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

test('parses sample Caddyfile and flags auto_https off, open admin, tls internal, tls_insecure_skip_verify and wildcard CORS', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'Caddyfile'));
  const parsed = parseCaddyfile(buf, 'Caddyfile');
  assert.equal(parsed.stats.siteCount, 2);
  assert.equal(parsed.stats.upstreamCount, 2);
  assert.equal(parsed.stats.snippetCount, 1);
  const rules = new Set(parsed.findings.map((f) => f.rule));
  assert.ok(rules.has('auto-https-disabled'));
  assert.ok(rules.has('open-admin-api'));
  assert.ok(rules.has('tls-internal-prod'));
  assert.ok(rules.has('tls-insecure-skip-verify'));
  assert.ok(rules.has('wildcard-cors'));
  assert.ok(rules.has('missing-security-headers'));
});

test('passes hardened prod.caddy with zero findings', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'prod.caddy'));
  const parsed = parseCaddyfile(buf, 'prod.caddy');
  assert.equal(parsed.findings.length, 0);
  assert.equal(parsed.stats.siteCount, 1);
  assert.equal(parsed.stats.upstreamCount, 1);
});

test('flags undefined snippet imports and masks basic_auth hashes', () => {
  const raw = [
    'secure.example.com {',
    '  import missing_snippet',
    '  header Strict-Transport-Security "max-age=31536000"',
    '  basic_auth {',
    '    admin $2a$14$examplehashsecretvalue',
    '  }',
    '  reverse_proxy localhost:3000',
    '}',
  ].join('\n');
  const parsed = parseCaddyfile(raw, 'secure.caddy');
  const rules = new Set(parsed.findings.map((f) => f.rule));
  assert.ok(rules.has('undefined-snippet-import'));
  const siteRow = parsed.rows.find((r) => r.kind === 'site_block');
  assert.ok(siteRow);
  const joinedAttrs = JSON.stringify(siteRow.attrs);
  assert.doesNotMatch(joinedAttrs, /examplehashsecretvalue/);
});

test('CaddyfileViewModel filters by kind, status and search text', () => {
  const buf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'Caddyfile'));
  const parsed = parseCaddyfile(buf, 'Caddyfile');
  const vm = new CaddyfileViewModel(parsed, 'Caddyfile', buf.length);
  assert.equal(vm.setFilter({ text: '', status: 'site_block' }), 2);
  assert.equal(vm.setFilter({ text: '', status: 'reverse_proxy' }), 2);
  assert.ok(vm.setFilter({ text: '', status: 'error' }) >= 2);
  assert.equal(vm.setFilter({ text: 'backend-a', status: 'reverse_proxy' }), 1);
  const det = vm.detail(1);
  assert.ok(det && det.kind === 'global');
});

test('Pro report builders produce audit, diff, CSV and Mermaid route map', () => {
  const leftBuf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'Caddyfile'));
  const rightBuf = fs.readFileSync(path.join(__dirname, '..', 'samples', 'prod.caddy'));
  const left = parseCaddyfile(leftBuf, 'Caddyfile');
  const right = parseCaddyfile(rightBuf, 'prod.caddy');
  const audit = buildAuditMarkdown([{ fileName: 'Caddyfile', parsed: left }]);
  assert.match(audit, /Caddyfile TLS & Proxy Security Audit/);
  assert.match(audit, /auto-https-disabled/);
  const diff = buildDiffMarkdown('Caddyfile', left, 'prod.caddy', right);
  assert.match(diff, /Caddyfile Configuration Comparison/);
  assert.match(diff, /api\.example\.com/);
  const csv = buildInventoryCsv(left);
  assert.match(csv, /^kind,line,name,scope,details,targets_or_count,status/);
  const map = buildRouteMapMarkdown(left, 'Caddyfile');
  assert.match(map, /```mermaid/);
  assert.match(buildMermaidTopology(left), /flowchart LR/);
});

test('editorHtml enforces strict CSP with nonce and no unsafe-inline', () => {
  const html = editorHtml({ cspSource: 'vscode-webview://test', script: 'v.js', styleUri: 'v.css', title: 'Caddyfile', nonce: 'caddy123' });
  assert.match(html, /default-src 'none'/);
  assert.match(html, /script-src 'nonce-caddy123'/);
  assert.doesNotMatch(csp('vscode-webview://test', 'caddy123'), /unsafe-inline/);
});
