import { readFileSync } from "node:fs";

export const DEFAULT_CONFIG = {
  checks: {
    csp: true,
    sri: true,
    htmlSafety: true,
    privacy: true,
  },
  csp: {
    requireMetaTag: true,
    requiredDirectives: ["default-src", "object-src", "base-uri"],
    requireObjectSrcNone: true,
    disallowUnsafeInline: true,
    disallowUnsafeEval: true,
    allowedOrigins: [],
  },
  sri: {
    allowedAlgorithms: ["sha384", "sha512"],
    verifyLocalHashes: true,
    ignorePaths: [],
  },
  htmlSafety: {
    disallowInlineScripts: true,
    disallowInlineStyles: true,
    disallowInlineEventHandlers: true,
    disallowJavascriptUrls: true,
    requireNoopenerOnBlank: true,
    unsafeJsSinks: [
      "innerHTML",
      "outerHTML",
      "document.write",
      "insertAdjacentHTML",
      "eval(",
      "new Function(",
    ],
  },
  privacy: {
    scanPdfStreams: true,
    forbiddenPatterns: [],
    forbiddenRegexes: [
      {
        name: "aws-access-key",
        pattern: "AKIA[0-9A-Z]{16}",
        flags: "g",
      },
      {
        name: "stripe-live-secret",
        pattern: "sk_live_[0-9a-zA-Z]{16,}",
        flags: "g",
      },
    ],
    ignoreFiles: [],
  },
};

function mergeSection(base, override) {
  if (!override || typeof override !== "object" || Array.isArray(override)) {
    return structuredClone(base);
  }
  return { ...structuredClone(base), ...override };
}

export function loadConfig(configPath) {
  if (!configPath) {
    return structuredClone(DEFAULT_CONFIG);
  }
  const raw = JSON.parse(readFileSync(configPath, "utf8"));
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Configuration file must contain a JSON object.");
  }
  return {
    checks: mergeSection(DEFAULT_CONFIG.checks, raw.checks),
    csp: mergeSection(DEFAULT_CONFIG.csp, raw.csp),
    sri: mergeSection(DEFAULT_CONFIG.sri, raw.sri),
    htmlSafety: mergeSection(DEFAULT_CONFIG.htmlSafety, raw.htmlSafety),
    privacy: mergeSection(DEFAULT_CONFIG.privacy, raw.privacy),
  };
}
