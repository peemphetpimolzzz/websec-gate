# websec-gate

Zero-dependency CLI & CI security gate for static web applications. Verify strict **Content Security Policy (CSP)**, **SHA-384/SHA-512 Subresource Integrity (SRI)** hashes, **HTML/JS safety**, and **PII / secret leaks** (including compressed PDF `FlateDecode` streams) before every deployment.

[![CI](https://github.com/peemphetpimolzzz/websec-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/peemphetpimolzzz/websec-gate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

## Why websec-gate?

Static sites and portfolios are fast, cheap, and reliable—until a build accidentally introduces an inline script, drops a `rel="noopener"`, drifts an SRI hash, or ships a private email/secret inside a bundled asset or PDF resume.

`websec-gate` runs in milliseconds with **zero runtime dependencies** (`node >= 22`) and exits non-zero on any policy violation so it drops straight into local builds and GitHub Actions.

## Pipeline Overview

```mermaid
flowchart LR
  Build["Static Build (dist/)"] --> CLI["websec-gate check"]
  CLI --> CSP["CSP Meta Policy"]
  CLI --> SRI["SRI Hash Verifier (SHA-384/512)"]
  CLI --> HTML["HTML & JS Sink Checks"]
  CLI --> PII["Text & PDF Stream Leak Scan"]
  CSP & SRI & HTML & PII --> Report["Text / JSON Report + Exit Code"]
```

## Quickstart

Try it immediately against the included passing example:

```bash
git clone https://github.com/peemphetpimolzzz/websec-gate.git
cd websec-gate
node ./bin/websec-gate.mjs check ./examples/passing-site --config ./examples/passing-site/websec-gate.config.json
```

Generate a starter configuration in your own project:

```bash
node ./bin/websec-gate.mjs init
node ./bin/websec-gate.mjs check ./dist --config ./websec-gate.config.json --format json
```

## Checks Included

| Check | Rules | What it catches |
|---|---|---|
| **CSP** | `csp/missing-meta`, `csp/missing-directive`, `csp/object-src-not-none`, `csp/unsafe-inline`, `csp/unsafe-eval`, `csp/external-origin` | Missing or weakened `<meta http-equiv="Content-Security-Policy">` policies and unallowlisted external origins |
| **SRI** | `sri/missing`, `sri/weak-algorithm`, `sri/file-missing`, `sri/hash-mismatch` | Missing/weak `integrity` attributes and local `<script>`/`<link>` files whose SHA-384/512 digest does not match disk |
| **HTML & JS Safety** | `html/inline-script`, `html/inline-style-tag`, `html/inline-style-attr`, `html/inline-event-handler`, `html/javascript-url`, `html/missing-noopener`, `js/unsafe-sink` | Inline scripts/styles/handlers, `javascript:` URLs, `target="_blank"` tabnabbing, and `innerHTML`/`eval` sinks |
| **Privacy & Secrets** | `privacy/forbidden-pattern`, `privacy/regex-*` | Custom forbidden strings (emails, internal hostnames, employer names) and secret key regexes across text assets and zlib-compressed PDF streams |

## GitHub Actions Integration

```yaml
- uses: actions/setup-node@v4
  with:
    node-version: 22
- name: Run websec-gate
  run: node ./path/to/websec-gate/bin/websec-gate.mjs check ./dist --config ./websec-gate.config.json
```

## Development

```bash
npm run check   # syntax check + node --test + dogfood check on examples/passing-site
```

## License

MIT — Copyright (c) 2026 Peem Phetpimol (Peemkraft Studio).
