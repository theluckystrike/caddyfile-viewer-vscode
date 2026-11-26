'use strict';
// Offline Caddyfile parser, route/TLS analyzer, static security checks and Pro report builders.
// Pure JavaScript, zero external dependencies, zero network or Caddy binary calls.

const SECRET_RE = /(password|passwd|secret|token|api[_-]?key|authorization|basic_?auth)/i;
const LOCAL_HOST_RE = /^(localhost|127\.0\.0\.1|::1|0\.0\.0\.0|\*:?\d*|:\d+|http:\/\/localhost|https:\/\/localhost)|(\.(local|internal|localhost|test|lan|home)(:\d+)?)$/i;

function tokenizeLine(raw) {
  const tokens = [];
  let i = 0;
  const s = raw;
  while (i < s.length) {
    while (i < s.length && /\s/.test(s[i])) i += 1;
    if (i >= s.length || s[i] === '#') break;
    if (s[i] === '{' || s[i] === '}') {
      tokens.push(s[i]);
      i += 1;
      continue;
    }
    if (s[i] === '"' || s[i] === '`') {
      const q = s[i];
      i += 1;
      let val = '';
      while (i < s.length && s[i] !== q) {
        if (q === '"' && s[i] === '\\' && i + 1 < s.length) {
          val += s[i + 1];
          i += 2;
        } else {
          val += s[i];
          i += 1;
        }
      }
      if (i < s.length && s[i] === q) i += 1;
      tokens.push(val);
      continue;
    }
    let val = '';
    while (i < s.length && !/\s/.test(s[i]) && s[i] !== '{' && s[i] !== '}' && s[i] !== '#') {
      val += s[i];
      i += 1;
    }
    if (val) tokens.push(val);
  }
  return tokens;
}

function maskDirective(directive, args) {
  const joined = args.join(' ');
  if (/^(basic_?auth)$/i.test(directive)) {
    return args.length >= 2 ? `${args[0]} ***REDACTED***` : '***REDACTED***';
  }
  if (args.some((a) => /^\$2[aby]\$|^\$argon2/i.test(a))) {
    return args.map((a) => (/^\$2[aby]\$|^\$argon2/i.test(a) ? '***REDACTED***' : a)).join(' ');
  }
  if (/^header$/i.test(directive) && args.length >= 2 && /authorization|x-api-key|cookie/i.test(args[0])) {
    return `${args[0]} ***REDACTED***`;
  }
  if (SECRET_RE.test(directive) && args.length > 0) {
    return '***REDACTED***';
  }
  if (args.length >= 2 && SECRET_RE.test(args[0]) && !/^\$\{?[A-Z0-9_]+\}?$/i.test(args[1])) {
    return `${args[0]} ***REDACTED***`;
  }
  return joined;
}

function isLocalHost(host) {
  const clean = String(host || '').trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
  return LOCAL_HOST_RE.test(clean);
}

function isPlainHttpHost(host) {
  const h = String(host || '').trim();
  return /^http:\/\//i.test(h) || /^:80$/.test(h) || /^:\d+$/.test(h) && h !== ':443';
}

function parseBlocks(text) {
  const lines = String(text || '').replace(/\r\n/g, '\n').split('\n');
  const root = { kind: 'root', header: [], line: 1, children: [], directives: [] };
  const stack = [root];

  for (let idx = 0; idx < lines.length; idx += 1) {
    const lineNo = idx + 1;
    const tokens = tokenizeLine(lines[idx]);
    if (!tokens.length) continue;

    let pos = 0;
    while (pos < tokens.length) {
      if (tokens[pos] === '}') {
        if (stack.length > 1) stack.pop();
        pos += 1;
        continue;
      }
      // Find next '{' or '}' on this line
      let end = pos;
      while (end < tokens.length && tokens[end] !== '{' && tokens[end] !== '}') end += 1;
      const seg = tokens.slice(pos, end);
      const nextTok = end < tokens.length ? tokens[end] : null;
      const parent = stack[stack.length - 1];

      if (nextTok === '{') {
        const node = {
          kind: 'block',
          header: seg,
          line: lineNo,
          children: [],
          directives: [],
        };
        parent.children.push(node);
        stack.push(node);
        pos = end + 1;
      } else {
        if (seg.length) {
          parent.directives.push({ line: lineNo, name: seg[0], args: seg.slice(1) });
        }
        pos = end;
      }
    }
  }

  return { lines, root };
}

function collectNestedDirectives(node, out = []) {
  for (const d of node.directives) out.push(d);
  for (const c of node.children) {
    out.push({ line: c.line, name: c.header[0] || '{', args: c.header.slice(1), isBlock: true, block: c });
    collectNestedDirectives(c, out);
  }
  return out;
}

function parseCaddyfile(input, fileName = 'Caddyfile') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const { lines, root } = parseBlocks(text);

  const rows = [];
  const findings = [];
  const sites = [];
  const upstreams = [];
  const snippets = new Set();
  const importsUsed = [];
  let rowIndex = 0;

  const globalInfo = {
    email: '',
    autoHttps: 'on',
    admin: 'localhost:2019',
    debug: false,
    line: 0,
  };

  function addFinding(finding, row) {
    findings.push(finding);
    if (row) {
      row.findings.push(finding);
      if (finding.severity === 'error') row.errorCount += 1;
      else row.warningCount += 1;
      row.status = row.errorCount > 0 ? 'error' : 'warning';
    }
  }

  function makeRow({ line, kind, name, scope, detailText, targetCount = 0, depth = 0, attrs = [] }) {
    rowIndex += 1;
    const row = {
      index: rowIndex,
      line,
      kind,
      name,
      scope,
      detailText,
      targetCount,
      depth,
      errorCount: 0,
      warningCount: 0,
      status: 'ok',
      findings: [],
      attrs,
    };
    rows.push(row);
    return row;
  }

  // First pass: collect snippet names
  for (const blk of root.children) {
    if (blk.header.length === 1 && /^\([^)]+\)$/.test(blk.header[0])) {
      snippets.add(blk.header[0].slice(1, -1));
    }
  }

  // Top-level blocks: global options, snippets, site blocks
  for (const blk of root.children) {
    // 1. Global options block: header is empty `{ ... }`
    if (blk.header.length === 0) {
      globalInfo.line = blk.line;
      const attrs = [];
      const allDirs = collectNestedDirectives(blk);
      for (const d of allDirs) {
        attrs.push({ line: d.line, key: d.name, value: maskDirective(d.name, d.args) });
        if (d.name === 'email' && d.args[0]) globalInfo.email = d.args[0];
        if (d.name === 'auto_https' && d.args[0]) globalInfo.autoHttps = d.args[0];
        if (d.name === 'admin' && d.args[0]) globalInfo.admin = d.args.join(' ');
        if (d.name === 'debug') globalInfo.debug = true;
      }
      const gRow = makeRow({
        line: blk.line,
        kind: 'global',
        name: 'Global Options',
        scope: 'global',
        detailText: `auto_https=${globalInfo.autoHttps} · admin=${globalInfo.admin}${globalInfo.email ? ` · email=${globalInfo.email}` : ''}`,
        targetCount: allDirs.length,
        attrs,
      });
      if (/^off$/i.test(globalInfo.autoHttps)) {
        addFinding({
          severity: 'error',
          category: 'TLS',
          rule: 'auto-https-disabled',
          line: (allDirs.find((d) => d.name === 'auto_https') || blk).line,
          section: 'global',
          message: 'Global option "auto_https off" disables automatic HTTPS certificates and HTTP-to-HTTPS redirects.',
        }, gRow);
      }
      if (/^(0\.0\.0\.0|::|:\d+)/.test(globalInfo.admin) && !/^off$/i.test(globalInfo.admin)) {
        addFinding({
          severity: 'error',
          category: 'Security',
          rule: 'open-admin-api',
          line: (allDirs.find((d) => d.name === 'admin') || blk).line,
          section: 'global',
          message: `Admin API "${globalInfo.admin}" binds beyond loopback; restrict to localhost:2019 or disable with "admin off".`,
        }, gRow);
      }
      continue;
    }

    // 2. Named snippet: `(name) { ... }`
    if (blk.header.length === 1 && /^\([^)]+\)$/.test(blk.header[0])) {
      const snipName = blk.header[0].slice(1, -1);
      const allDirs = collectNestedDirectives(blk);
      const attrs = allDirs.map((d) => ({ line: d.line, key: d.name, value: maskDirective(d.name, d.args) }));
      const sRow = makeRow({
        line: blk.line,
        kind: 'snippet',
        name: `(${snipName})`,
        scope: 'snippet',
        detailText: `${allDirs.length} directive(s)`,
        targetCount: allDirs.length,
        attrs,
      });
      // Check headers inside snippets too (e.g. wildcard CORS)
      for (const d of allDirs) {
        const lineText = `${d.name} ${d.args.join(' ')}`;
        if (/access-control-allow-origin/i.test(lineText) && /\*/.test(lineText)) {
          addFinding({
            severity: 'warning',
            category: 'Headers',
            rule: 'wildcard-cors',
            line: d.line,
            section: `(${snipName})`,
            message: 'Wildcard CORS header (Access-Control-Allow-Origin *) allows any origin to read responses.',
          }, sRow);
        }
      }
      continue;
    }

    // 3. Site block
    const hosts = blk.header
      .join(' ')
      .split(',')
      .map((h) => h.trim())
      .filter(Boolean);
    const siteLabel = hosts.join(', ') || '(unnamed-site)';
    const allDirs = collectNestedDirectives(blk);
    const siteAttrs = [];
    const siteUpstreams = [];
    const siteHeaders = new Set();
    let tlsMode = isPlainHttpHost(hosts[0]) ? 'http' : (/^off$/i.test(globalInfo.autoHttps) ? 'auto_https off' : 'auto');
    let hasRedirect = false;
    let hasProxyOrFiles = false;
    let tlsInternalLine = 0;

    for (const d of allDirs) {
      siteAttrs.push({ line: d.line, key: d.name, value: maskDirective(d.name, d.args) });
      if (d.name === 'tls') {
        tlsMode = d.args.join(' ') || 'custom';
        if (/\binternal\b/i.test(tlsMode)) tlsInternalLine = d.line;
      }
      if (d.name === 'header') {
        const hText = d.args.join(' ');
        if (/strict-transport-security/i.test(hText)) siteHeaders.add('HSTS');
        if (/x-content-type-options/i.test(hText)) siteHeaders.add('X-Content-Type-Options');
        if (/content-security-policy/i.test(hText)) siteHeaders.add('CSP');
        if (/x-frame-options/i.test(hText)) siteHeaders.add('X-Frame-Options');
      }
      if (d.name === 'strict-transport-security' || /^strict-transport-security$/i.test(d.name)) siteHeaders.add('HSTS');
      if (/^x-content-type-options$/i.test(d.name)) siteHeaders.add('X-Content-Type-Options');
      if (/^content-security-policy$/i.test(d.name)) siteHeaders.add('CSP');
      if (/^x-frame-options$/i.test(d.name)) siteHeaders.add('X-Frame-Options');
      if (d.name === 'redir') hasRedirect = true;
      if (d.name === 'reverse_proxy' || d.name === 'file_server') hasProxyOrFiles = true;
      if (d.name === 'import' && d.args[0]) {
        importsUsed.push({ name: d.args[0], line: d.line, site: siteLabel });
      }
    }

    const siteRow = makeRow({
      line: blk.line,
      kind: 'site_block',
      name: siteLabel,
      scope: siteLabel,
      detailText: `TLS: ${tlsMode} · ${blk.directives.length + blk.children.length} rule(s)`,
      targetCount: hosts.length,
      attrs: siteAttrs,
    });

    // Check site-level findings
    const hasPublicHost = hosts.some((h) => !isLocalHost(h) && !isPlainHttpHost(h));
    if (tlsInternalLine && hasPublicHost) {
      addFinding({
        severity: 'warning',
        category: 'TLS',
        rule: 'tls-internal-prod',
        line: tlsInternalLine,
        section: siteLabel,
        message: `Site "${siteLabel}" uses "tls internal" (self-signed local CA) on a public hostname.`,
      }, siteRow);
    }

    if (hosts.every((h) => isPlainHttpHost(h)) && hasProxyOrFiles && !hasRedirect) {
      addFinding({
        severity: 'warning',
        category: 'TLS',
        rule: 'plaintext-http-site',
        line: blk.line,
        section: siteLabel,
        message: `Site "${siteLabel}" serves traffic over plain HTTP without redirecting to HTTPS.`,
      }, siteRow);
    }

    // Check missing security headers on HTTPS sites that don't just redirect
    const isHttpsSite = !hosts.every((h) => isPlainHttpHost(h));
    const hasImportedSecuritySnippet = allDirs.some((d) => d.name === 'import' && /sec|header|hsts/i.test(d.args[0] || ''));
    if (isHttpsSite && hasProxyOrFiles && !hasImportedSecuritySnippet && !siteHeaders.has('HSTS') && !siteHeaders.has('X-Content-Type-Options')) {
      addFinding({
        severity: 'warning',
        category: 'Headers',
        rule: 'missing-security-headers',
        line: blk.line,
        section: siteLabel,
        message: `Site "${siteLabel}" does not set Strict-Transport-Security or X-Content-Type-Options response headers.`,
      }, siteRow);
    }

    // Check wildcard CORS anywhere in site block
    for (const d of allDirs) {
      const lineText = `${d.name} ${d.args.join(' ')}`;
      if (/access-control-allow-origin/i.test(lineText) && /\*/.test(lineText)) {
        addFinding({
          severity: 'warning',
          category: 'Headers',
          rule: 'wildcard-cors',
          line: d.line,
          section: siteLabel,
          message: `Site "${siteLabel}" sets wildcard CORS header (Access-Control-Allow-Origin *).`,
        }, siteRow);
      }
    }

    // Check undefined snippet imports
    for (const d of allDirs) {
      if (d.name === 'import' && d.args[0]) {
        const ref = d.args[0];
        if (!/[/*.]/.test(ref) && !snippets.has(ref)) {
          addFinding({
            severity: 'error',
            category: 'Config',
            rule: 'undefined-snippet-import',
            line: d.line,
            section: siteLabel,
            message: `Import "${ref}" in site "${siteLabel}" does not match any defined snippet in this Caddyfile.`,
          }, siteRow);
        }
      }
    }

    // Walk direct children & directives inside the site block to produce matcher, reverse_proxy, file_server rows
    function walkSiteNode(node, depth, matcherCtx) {
      for (const d of node.directives) {
        if (d.name.startsWith('@')) {
          makeRow({
            line: d.line,
            kind: 'matcher',
            name: d.name,
            scope: siteLabel,
            detailText: d.args.join(' ') || 'matcher',
            depth,
            attrs: [{ line: d.line, key: d.name, value: d.args.join(' ') }],
          });
        } else if (d.name === 'reverse_proxy') {
          let matcher = matcherCtx || '*';
          let upArgs = d.args.slice();
          if (upArgs[0] && (upArgs[0].startsWith('/') || upArgs[0].startsWith('@') || upArgs[0] === '*')) {
            matcher = upArgs.shift();
          }
          const targets = upArgs.length ? upArgs : ['(none)'];
          siteUpstreams.push(...targets);
          const rRow = makeRow({
            line: d.line,
            kind: 'reverse_proxy',
            name: `${matcher} -> ${targets.join(', ')}`,
            scope: siteLabel,
            detailText: `Upstream: ${targets.join(', ')}`,
            targetCount: targets.length,
            depth,
            attrs: [
              { line: d.line, key: 'matcher', value: matcher },
              { line: d.line, key: 'upstreams', value: targets.join(', ') },
            ],
          });
          upstreams.push({ line: d.line, site: siteLabel, matcher, targets, tlsSkipVerify: false, status: rRow.status });
        } else if (d.name === 'file_server') {
          makeRow({
            line: d.line,
            kind: 'file_server',
            name: `file_server ${d.args.join(' ')}`.trim(),
            scope: siteLabel,
            detailText: d.args.includes('browse') ? 'Static file server (directory browsing enabled)' : 'Static file server',
            depth,
            attrs: [{ line: d.line, key: 'file_server', value: d.args.join(' ') || 'default' }],
          });
        } else if (d.name === 'redir' || d.name === 'respond') {
          makeRow({
            line: d.line,
            kind: 'directive',
            name: d.name,
            scope: siteLabel,
            detailText: d.args.join(' '),
            depth,
            attrs: [{ line: d.line, key: d.name, value: d.args.join(' ') }],
          });
        }
      }

      for (const c of node.children) {
        const headName = c.header[0] || '';
        const headArgs = c.header.slice(1);
        const subDirs = collectNestedDirectives(c);
        if (headName.startsWith('@')) {
          makeRow({
            line: c.line,
            kind: 'matcher',
            name: headName,
            scope: siteLabel,
            detailText: subDirs.map((x) => `${x.name} ${x.args.join(' ')}`.trim()).join('; ') || 'matcher block',
            depth,
            attrs: subDirs.map((x) => ({ line: x.line, key: x.name, value: maskDirective(x.name, x.args) })),
          });
        } else if (headName === 'reverse_proxy') {
          let matcher = matcherCtx || '*';
          let upArgs = headArgs.slice();
          if (upArgs[0] && (upArgs[0].startsWith('/') || upArgs[0].startsWith('@') || upArgs[0] === '*')) {
            matcher = upArgs.shift();
          }
          const targets = upArgs.length ? upArgs : subDirs.filter((x) => x.name === 'to').flatMap((x) => x.args);
          const displayTargets = targets.length ? targets : ['(block)'];
          siteUpstreams.push(...displayTargets);
          const rRow = makeRow({
            line: c.line,
            kind: 'reverse_proxy',
            name: `${matcher} -> ${displayTargets.join(', ')}`,
            scope: siteLabel,
            detailText: `Upstream: ${displayTargets.join(', ')} (${subDirs.length} option(s))`,
            targetCount: displayTargets.length,
            depth,
            attrs: [
              { line: c.line, key: 'matcher', value: matcher },
              { line: c.line, key: 'upstreams', value: displayTargets.join(', ') },
              ...subDirs.map((x) => ({ line: x.line, key: x.name, value: maskDirective(x.name, x.args) })),
            ],
          });
          let skipVerify = false;
          for (const sd of subDirs) {
            if (sd.name === 'tls_insecure_skip_verify') {
              skipVerify = true;
              addFinding({
                severity: 'error',
                category: 'TLS',
                rule: 'tls-insecure-skip-verify',
                line: sd.line,
                section: `${siteLabel} (${displayTargets.join(', ')})`,
                message: `Upstream proxy "${displayTargets.join(', ')}" disables TLS certificate verification (tls_insecure_skip_verify).`,
              }, rRow);
              // Also reflect error on site row status
              if (siteRow.status !== 'error') siteRow.status = 'error';
            }
          }
          upstreams.push({ line: c.line, site: siteLabel, matcher, targets: displayTargets, tlsSkipVerify: skipVerify, status: rRow.status });
        } else if (headName === 'handle' || headName === 'handle_path' || headName === 'route') {
          const nextMatcher = headArgs[0] || matcherCtx || '*';
          walkSiteNode(c, depth + 1, nextMatcher);
        } else if (headName === 'header' || headName === 'tls' || headName === 'file_server') {
          makeRow({
            line: c.line,
            kind: headName === 'file_server' ? 'file_server' : 'directive',
            name: `${headName} ${headArgs.join(' ')}`.trim(),
            scope: siteLabel,
            detailText: `${subDirs.length} sub-directive(s)`,
            depth,
            attrs: subDirs.map((x) => ({ line: x.line, key: x.name, value: maskDirective(x.name, x.args) })),
          });
        }
      }
    }

    walkSiteNode(blk, 1, '*');

    sites.push({
      line: blk.line,
      hosts,
      label: siteLabel,
      tlsMode,
      upstreamCount: siteUpstreams.length,
      headers: [...siteHeaders],
      status: siteRow.status,
    });
  }

  const errorCount = findings.filter((f) => f.severity === 'error').length;
  const warningCount = findings.filter((f) => f.severity === 'warning').length;
  const stats = {
    rowCount: rows.length,
    siteCount: sites.length,
    upstreamCount: upstreams.length,
    matcherCount: rows.filter((r) => r.kind === 'matcher').length,
    snippetCount: snippets.size,
    errorCount,
    warningCount,
  };

  return {
    fileName,
    totalLines: lines.length,
    globalInfo,
    sites,
    upstreams,
    snippets: [...snippets],
    importsUsed,
    rows,
    findings,
    stats,
  };
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  if (/[",\r\n]/.test(s)) return `"${s.replace(/"/g, '""')}"`;
  return s;
}

function buildMermaidTopology(parsed) {
  const lines = ['flowchart LR'];
  const idOf = (p, i) => `${p}_${i}`;
  if (!parsed.sites.length) {
    lines.push('  empty["No site blocks declared"]');
    return lines.join('\n');
  }
  parsed.sites.forEach((s, si) => {
    const sid = idOf('site', si);
    const label = `${s.label} (TLS: ${s.tlsMode})`.replace(/"/g, "'");
    lines.push(`  ${sid}["${label}"]`);
    const siteUps = parsed.upstreams.filter((u) => u.site === s.label);
    siteUps.forEach((u, ui) => {
      const uid = idOf(`up_${si}`, ui);
      const uLabel = u.targets.join(', ').replace(/"/g, "'");
      const mLabel = String(u.matcher || '*').replace(/"/g, "'");
      lines.push(`  ${sid} -->|"${mLabel}"| ${uid}["${uLabel}"]`);
    });
  });
  return lines.join('\n');
}

function buildAuditMarkdown(entries) {
  const out = ['# Caddyfile TLS & Proxy Security Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const e of entries) {
    totalErrors += e.parsed.stats.errorCount;
    totalWarnings += e.parsed.stats.warningCount;
  }
  out.push(`- **Files audited:** ${entries.length}`);
  out.push(`- **Errors:** ${totalErrors}`);
  out.push(`- **Warnings:** ${totalWarnings}`);
  out.push('');

  for (const e of entries) {
    const p = e.parsed;
    out.push(`## ${e.fileName}`);
    out.push('');
    out.push(`- Site blocks: ${p.stats.siteCount} | Reverse-proxy routes: ${p.stats.upstreamCount} | Matchers: ${p.stats.matcherCount} | Snippets: ${p.stats.snippetCount}`);
    out.push(`- Global TLS: \`auto_https=${p.globalInfo.autoHttps}\` | Admin API: \`${p.globalInfo.admin}\`${p.globalInfo.email ? ` | Email: \`${p.globalInfo.email}\`` : ''}`);
    out.push('');
    if (!p.findings.length) {
      out.push('All static Caddyfile security checks passed.');
    } else {
      out.push('| Severity | Category | Rule | Line | Scope | Finding |');
      out.push('| :--- | :--- | :--- | ---: | :--- | :--- |');
      for (const f of p.findings) {
        out.push(`| ${f.severity.toUpperCase()} | ${f.category} | \`${f.rule}\` | ${f.line} | \`${f.section}\` | ${f.message} |`);
      }
    }
    out.push('');
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const out = ['# Caddyfile Configuration Comparison', ''];
  out.push(`- **Left:** \`${leftName}\` (${left.stats.siteCount} sites, ${left.stats.upstreamCount} proxy routes, ${left.stats.errorCount} errors)`);
  out.push(`- **Right:** \`${rightName}\` (${right.stats.siteCount} sites, ${right.stats.upstreamCount} proxy routes, ${right.stats.errorCount} errors)`);
  out.push('');

  const leftSites = new Map(left.sites.map((s) => [s.label, s]));
  const rightSites = new Map(right.sites.map((s) => [s.label, s]));
  const allSiteKeys = [...new Set([...leftSites.keys(), ...rightSites.keys()])].sort();

  out.push('## Site Blocks & TLS Posture');
  out.push('');
  out.push('| Site | Change | Left TLS / Upstreams | Right TLS / Upstreams |');
  out.push('| :--- | :--- | :--- | :--- |');
  for (const k of allSiteKeys) {
    const l = leftSites.get(k);
    const r = rightSites.get(k);
    if (!l) {
      out.push(`| \`${k}\` | ADDED | - | TLS: \`${r.tlsMode}\`, ${r.upstreamCount} upstream(s) |`);
    } else if (!r) {
      out.push(`| \`${k}\` | REMOVED | TLS: \`${l.tlsMode}\`, ${l.upstreamCount} upstream(s) | - |`);
    } else if (l.tlsMode !== r.tlsMode || l.upstreamCount !== r.upstreamCount || l.headers.join(',') !== r.headers.join(',')) {
      out.push(`| \`${k}\` | CHANGED | TLS: \`${l.tlsMode}\`, ${l.upstreamCount} upstream(s) | TLS: \`${r.tlsMode}\`, ${r.upstreamCount} upstream(s) |`);
    }
  }
  out.push('');

  const leftUps = new Set(left.upstreams.map((u) => `${u.site} | ${u.matcher} -> ${u.targets.join(', ')}`));
  const rightUps = new Set(right.upstreams.map((u) => `${u.site} | ${u.matcher} -> ${u.targets.join(', ')}`));
  const addedUps = [...rightUps].filter((x) => !leftUps.has(x));
  const removedUps = [...leftUps].filter((x) => !rightUps.has(x));
  out.push('## Reverse-Proxy Route Changes');
  out.push('');
  if (!addedUps.length && !removedUps.length) {
    out.push('No reverse-proxy upstream route differences detected.');
  } else {
    for (const a of addedUps) out.push(`- **ADDED:** \`${a}\``);
    for (const r of removedUps) out.push(`- **REMOVED:** \`${r}\``);
  }
  out.push('');
  return out.join('\n');
}

function buildInventoryCsv(parsed) {
  const header = ['kind', 'line', 'name', 'scope', 'details', 'targets_or_count', 'status'];
  const lines = [header.join(',')];
  for (const r of parsed.rows) {
    lines.push([
      csvCell(r.kind),
      csvCell(r.line),
      csvCell(r.name),
      csvCell(r.scope),
      csvCell(r.detailText),
      csvCell(r.targetCount),
      csvCell(r.status),
    ].join(','));
  }
  return `${lines.join('\n')}\n`;
}

function buildRouteMapMarkdown(parsed, fileName) {
  const out = [`# Caddyfile Route & Proxy Map: ${fileName}`, ''];
  out.push(`- **Sites:** ${parsed.stats.siteCount}`);
  out.push(`- **Reverse-Proxy Routes:** ${parsed.stats.upstreamCount}`);
  out.push(`- **Matchers:** ${parsed.stats.matcherCount}`);
  out.push(`- **Static Findings:** ${parsed.stats.errorCount} error(s), ${parsed.stats.warningCount} warning(s)`);
  out.push('');
  out.push('## Proxy Topology');
  out.push('');
  out.push('```mermaid');
  out.push(buildMermaidTopology(parsed));
  out.push('```');
  out.push('');
  out.push('## Site Blocks');
  out.push('');
  out.push('| Line | Site | TLS Mode | Upstreams | Security Headers | Status |');
  out.push('| ---: | :--- | :--- | ---: | :--- | :--- |');
  for (const s of parsed.sites) {
    out.push(`| ${s.line} | \`${s.label}\` | \`${s.tlsMode}\` | ${s.upstreamCount} | ${s.headers.join(', ') || 'None'} | ${s.status.toUpperCase()} |`);
  }
  out.push('');
  return out.join('\n');
}

module.exports = {
  parseCaddyfile,
  buildMermaidTopology,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryCsv,
  buildRouteMapMarkdown,
};
