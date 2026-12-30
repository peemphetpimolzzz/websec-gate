import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { checkCsp } from "./checks/csp.mjs";
import { checkSri } from "./checks/sri.mjs";
import { checkHtmlSafety, checkJsSafety } from "./checks/html-safety.mjs";
import { checkPrivacyText, checkPrivacyPdf } from "./checks/privacy.mjs";

const TEXT_EXTENSIONS = new Set([".html", ".htm", ".js", ".mjs", ".css", ".json", ".txt", ".svg", ".xml"]);
const HTML_EXTENSIONS = new Set([".html", ".htm"]);
const JS_EXTENSIONS = new Set([".js", ".mjs"]);

function walkFiles(rootDir, currentDir = rootDir, acc = []) {
  for (const entry of readdirSync(currentDir, { withFileTypes: true })) {
    if (entry.name === ".git" || entry.name === "node_modules") continue;
    const full = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(rootDir, full, acc);
    } else if (entry.isFile()) {
      acc.push(full);
    }
  }
  return acc;
}

export function scanDirectory(targetDir, config) {
  const st = statSync(targetDir);
  if (!st.isDirectory()) {
    throw new Error(`Target path is not a directory: ${targetDir}`);
  }

  const files = walkFiles(targetDir);
  const findings = [];
  const ignoredPrivacy = new Set(config.privacy?.ignoreFiles ?? []);

  for (const absPath of files) {
    const relPath = path.relative(targetDir, absPath).split(path.sep).join("/");
    const ext = path.extname(absPath).toLowerCase();

    if (HTML_EXTENSIONS.has(ext)) {
      const html = readFileSync(absPath, "utf8");
      if (config.checks.csp) {
        findings.push(...checkCsp(relPath, html, config.csp));
      }
      if (config.checks.sri) {
        findings.push(...checkSri(targetDir, relPath, html, config.sri));
      }
      if (config.checks.htmlSafety) {
        findings.push(...checkHtmlSafety(relPath, html, config.htmlSafety));
      }
    }

    if (JS_EXTENSIONS.has(ext) && config.checks.htmlSafety) {
      const js = readFileSync(absPath, "utf8");
      findings.push(...checkJsSafety(relPath, js, config.htmlSafety));
    }

    if (config.checks.privacy && !ignoredPrivacy.has(relPath)) {
      if (ext === ".pdf") {
        findings.push(...checkPrivacyPdf(relPath, readFileSync(absPath), config.privacy));
      } else if (TEXT_EXTENSIONS.has(ext)) {
        findings.push(...checkPrivacyText(relPath, readFileSync(absPath, "utf8"), config.privacy));
      }
    }
  }

  return {
    targetDir,
    filesScanned: files.length,
    findings,
    errorCount: findings.length,
    passed: findings.length === 0,
  };
}
