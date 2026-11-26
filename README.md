# Caddyfile Route & TLS Viewer for VS Code

Inspect `Caddyfile`, `*.caddy` and `*.caddyfile` configs right in VS Code without running a Caddy server or calling `caddy adapt`. Reverse-proxy configs grow across site blocks, snippets, named matchers, `reverse_proxy` upstreams and TLS blocks where `auto_https off`, `tls internal` on a public hostname, `tls_insecure_skip_verify`, missing security headers or a wildcard CORS header is easy to miss. This extension parses Caddyfiles locally in plain JavaScript with zero server calls.

![Caddyfile Route & TLS Viewer showing site blocks, reverse-proxy routes, TLS posture and static findings](images/screenshot.png)

## What it opens

- `Caddyfile`, `*.Caddyfile`, `*.caddyfile` and `*.caddy` files.
- Any open Caddyfile via the Command Palette or Explorer context menu (Open in Caddyfile Route & TLS Viewer).
- Nothing to install, no Caddy binary or admin API required, nothing uploaded.

## The free part

- Site-block and reverse-proxy route table: lists every global options block, snippet, site block, named matcher, `reverse_proxy` upstream, `file_server` root and redirect.
- TLS and HTTPS posture overview: shows ACME email, `auto_https` state, `tls` mode per site, security header coverage and upstream transport flags.
- Matcher and directive tree: click any site block or route to inspect its directives, upstream targets, headers and masked auth hashes.
- Static security checks: flags `auto_https off`, `tls internal` on public domains, `tls_insecure_skip_verify`, missing HSTS/CSP/X-Content-Type-Options headers, wildcard `Access-Control-Allow-Origin *`, open `admin` API bindings and undefined snippet imports.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps: generate a Markdown Caddyfile TLS and proxy security audit for one file or a folder, compare two Caddyfiles in Markdown showing site, matcher and upstream changes, or export a Markdown route map (with Mermaid proxy diagram) and CSV site and upstream inventory locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Reading a 300-line `Caddyfile` as raw text makes it easy to miss that `tls_insecure_skip_verify` sits inside one `reverse_proxy` transport block, that a public host uses `tls internal`, or that an upstream route lacks HSTS headers. A local viewer puts site blocks, routes, TLS posture and security findings on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-caddyfile-viewer/](https://vscode.zovo.one/extensions/zovo-caddyfile-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
