export function checkHtmlSafety(relPath, html, cfg) {
  const findings = [];

  if (cfg.disallowInlineScripts) {
    const scriptRegex = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
    let match;
    while ((match = scriptRegex.exec(html)) !== null) {
      const attrs = match[1];
      const body = match[2].trim();
      if (!/\bsrc\s*=/i.test(attrs) && body.length > 0) {
        findings.push({
          rule: "html/inline-script",
          severity: "error",
          file: relPath,
          message: "Inline <script> block detected; move logic to an external script with SRI.",
        });
      }
    }
  }

  if (cfg.disallowInlineStyles) {
    if (/<style\b[^>]*>[\s\S]*?<\/style>/i.test(html)) {
      findings.push({
        rule: "html/inline-style-tag",
        severity: "error",
        file: relPath,
        message: "Inline <style> block detected; move styles to an external stylesheet with SRI.",
      });
    }
    if (/\sstyle\s*=\s*["']/i.test(html)) {
      findings.push({
        rule: "html/inline-style-attr",
        severity: "error",
        file: relPath,
        message: "Inline style attribute detected.",
      });
    }
  }

  if (cfg.disallowInlineEventHandlers) {
    const handlerRegex = /\son[a-z]+\s*=\s*["']/i;
    if (handlerRegex.test(html)) {
      findings.push({
        rule: "html/inline-event-handler",
        severity: "error",
        file: relPath,
        message: "Inline event handler attribute (e.g. onclick=) detected.",
      });
    }
  }

  if (cfg.disallowJavascriptUrls && /\b(?:href|src)\s*=\s*["']\s*javascript:/i.test(html)) {
    findings.push({
      rule: "html/javascript-url",
      severity: "error",
      file: relPath,
      message: "Dangerous javascript: URL detected.",
    });
  }

  if (cfg.requireNoopenerOnBlank) {
    const anchorRegex = /<a\b[^>]*>/gi;
    let match;
    while ((match = anchorRegex.exec(html)) !== null) {
      const tag = match[0];
      if (/\btarget\s*=\s*["']_blank["']/i.test(tag)) {
        const relMatch = tag.match(/\brel\s*=\s*["']([^"']*)["']/i);
        const relTokens = relMatch ? relMatch[1].toLowerCase().split(/\s+/) : [];
        if (!relTokens.includes("noopener")) {
          findings.push({
            rule: "html/missing-noopener",
            severity: "error",
            file: relPath,
            message: 'Anchor with target="_blank" is missing rel="noopener noreferrer".',
          });
        }
      }
    }
  }

  return findings;
}

export function checkJsSafety(relPath, jsContent, cfg) {
  const findings = [];
  for (const sink of cfg.unsafeJsSinks ?? []) {
    if (jsContent.includes(sink)) {
      findings.push({
        rule: "js/unsafe-sink",
        severity: "error",
        file: relPath,
        message: `Potentially unsafe DOM/code sink detected: "${sink}".`,
      });
    }
  }
  return findings;
}
