export function parseCsp(policy) {
  const directives = new Map();
  for (const part of policy.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const tokens = trimmed.split(/\s+/);
    const name = tokens[0].toLowerCase();
    const values = tokens.slice(1);
    if (!directives.has(name)) {
      directives.set(name, values);
    }
  }
  return directives;
}

export function extractMetaCsp(html) {
  const metaRegex = /<meta\b[^>]*>/gi;
  let match;
  while ((match = metaRegex.exec(html)) !== null) {
    const tag = match[0];
    if (/http-equiv\s*=\s*["']content-security-policy["']/i.test(tag)) {
      const contentMatch = tag.match(/content\s*=\s*(?:"([^"]*)"|'([^']*)')/i);
      if (contentMatch) {
        return (contentMatch[1] ?? contentMatch[2] ?? "").trim();
      }
    }
  }
  return null;
}

export function checkCsp(relPath, html, cspConfig) {
  const findings = [];
  const policy = extractMetaCsp(html);

  if (!policy) {
    if (cspConfig.requireMetaTag) {
      findings.push({
        rule: "csp/missing-meta",
        severity: "error",
        file: relPath,
        message: 'Missing <meta http-equiv="Content-Security-Policy"> tag.',
      });
    }
    return findings;
  }

  const directives = parseCsp(policy);

  for (const dir of cspConfig.requiredDirectives ?? []) {
    const key = dir.toLowerCase();
    if (!directives.has(key)) {
      findings.push({
        rule: "csp/missing-directive",
        severity: "error",
        file: relPath,
        message: `CSP is missing required directive "${key}".`,
      });
    }
  }

  if (cspConfig.requireObjectSrcNone && directives.has("object-src")) {
    const vals = directives.get("object-src").map((v) => v.toLowerCase());
    if (vals.length !== 1 || vals[0] !== "'none'") {
      findings.push({
        rule: "csp/object-src-not-none",
        severity: "error",
        file: relPath,
        message: `CSP object-src must be 'none' (found: ${vals.join(" ")}).`,
      });
    }
  }

  const allowedOrigins = new Set((cspConfig.allowedOrigins ?? []).map((o) => o.toLowerCase()));

  for (const [name, values] of directives.entries()) {
    for (const val of values) {
      const lower = val.toLowerCase();
      if (cspConfig.disallowUnsafeInline && lower === "'unsafe-inline'") {
        findings.push({
          rule: "csp/unsafe-inline",
          severity: "error",
          file: relPath,
          message: `CSP directive "${name}" disallows 'unsafe-inline'.`,
        });
      }
      if (cspConfig.disallowUnsafeEval && lower === "'unsafe-eval'") {
        findings.push({
          rule: "csp/unsafe-eval",
          severity: "error",
          file: relPath,
          message: `CSP directive "${name}" disallows 'unsafe-eval'.`,
        });
      }
      if ((lower.startsWith("http://") || lower.startsWith("https://")) && !allowedOrigins.has(lower)) {
        findings.push({
          rule: "csp/external-origin",
          severity: "error",
          file: relPath,
          message: `CSP directive "${name}" references non-allowlisted external origin "${val}".`,
        });
      }
    }
  }

  return findings;
}
