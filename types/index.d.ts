export interface SecurityFinding {
  rule: string;
  severity: "error";
  file: string;
  message: string;
}

export interface ScanResult {
  targetDir: string;
  filesScanned: number;
  findings: SecurityFinding[];
  errorCount: number;
  passed: boolean;
}

export interface WebsecGateConfig {
  checks: {
    csp: boolean;
    sri: boolean;
    htmlSafety: boolean;
    privacy: boolean;
  };
  csp: {
    requireMetaTag: boolean;
    requiredDirectives: string[];
    requireObjectSrcNone: boolean;
    disallowUnsafeInline: boolean;
    disallowUnsafeEval: boolean;
    allowedOrigins: string[];
  };
  sri: {
    allowedAlgorithms: string[];
    verifyLocalHashes: boolean;
    ignorePaths: string[];
  };
  htmlSafety: {
    disallowInlineScripts: boolean;
    disallowInlineStyles: boolean;
    disallowInlineEventHandlers: boolean;
    disallowJavascriptUrls: boolean;
    requireNoopenerOnBlank: boolean;
    unsafeJsSinks: string[];
  };
  privacy: {
    scanPdfStreams: boolean;
    forbiddenPatterns: string[];
    forbiddenRegexes: Array<{ name: string; pattern: string; flags?: string }>;
    ignoreFiles: string[];
  };
}

export function scanDirectory(targetDir: string, config: WebsecGateConfig): ScanResult;
