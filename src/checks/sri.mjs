import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";

function parseAttrs(tag) {
  const attrs = new Map();
  const attrRegex = /([a-zA-Z_:][a-zA-Z0-9_.:-]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;
  let match;
  while ((match = attrRegex.exec(tag)) !== null) {
    const key = match[1].toLowerCase();
    const val = match[2] ?? match[3] ?? match[4] ?? "";
    attrs.set(key, val);
  }
  return attrs;
}

function isExternalUrl(url) {
  return /^(?:https?:)?\/\//i.test(url);
}

function resolveLocalAsset(rootDir, htmlRelPath, assetUrl) {
  const clean = assetUrl.split("#")[0].split("?")[0];
  if (clean.startsWith("/")) {
    return path.join(rootDir, clean.slice(1));
  }
  return path.resolve(rootDir, path.dirname(htmlRelPath), clean);
}

function computeIntegrity(buffer, algo) {
  return `${algo}-${createHash(algo).update(buffer).digest("base64")}`;
}

function verifyTag({ rootDir, relPath, url, integrity, sriConfig, kind }) {
  const findings = [];
  if (!url || (sriConfig.ignorePaths ?? []).includes(url)) {
    return findings;
  }

  const allowedAlgos = (sriConfig.allowedAlgorithms ?? ["sha384", "sha512"]).map((a) =>
    a.toLowerCase(),
  );

  if (!integrity) {
    findings.push({
      rule: "sri/missing",
      severity: "error",
      file: relPath,
      message: `${kind} "${url}" is missing an integrity attribute.`,
    });
    return findings;
  }

  const parts = integrity.trim().split(/\s+/);
  const parsed = parts
    .map((p) => {
      const idx = p.indexOf("-");
      if (idx <= 0) return null;
      return { algo: p.slice(0, idx).toLowerCase(), token: p };
    })
    .filter(Boolean);

  const validAlgo = parsed.find((p) => allowedAlgos.includes(p.algo));
  if (!validAlgo) {
    findings.push({
      rule: "sri/weak-algorithm",
      severity: "error",
      file: relPath,
      message: `${kind} "${url}" must use one of [${allowedAlgos.join(", ")}] integrity algorithms.`,
    });
    return findings;
  }

  if (!isExternalUrl(url) && sriConfig.verifyLocalHashes) {
    const filePath = resolveLocalAsset(rootDir, relPath, url);
    if (!existsSync(filePath)) {
      findings.push({
        rule: "sri/file-missing",
        severity: "error",
        file: relPath,
        message: `Local asset "${url}" referenced by ${kind} does not exist.`,
      });
      return findings;
    }
    const content = readFileSync(filePath);
    const matched = parsed.some(
      (p) => allowedAlgos.includes(p.algo) && computeIntegrity(content, p.algo) === p.token,
    );
    if (!matched) {
      const expected = computeIntegrity(content, validAlgo.algo);
      findings.push({
        rule: "sri/hash-mismatch",
        severity: "error",
        file: relPath,
        message: `${kind} "${url}" integrity mismatch (expected ${expected}).`,
      });
    }
  }

  return findings;
}

export function checkSri(rootDir, relPath, html, sriConfig) {
  const findings = [];

  const scriptRegex = /<script\b[^>]*>/gi;
  let match;
  while ((match = scriptRegex.exec(html)) !== null) {
    const attrs = parseAttrs(match[0]);
    if (attrs.has("src")) {
      findings.push(
        ...verifyTag({
          rootDir,
          relPath,
          url: attrs.get("src"),
          integrity: attrs.get("integrity") ?? "",
          sriConfig,
          kind: "<script>",
        }),
      );
    }
  }

  const linkRegex = /<link\b[^>]*>/gi;
  while ((match = linkRegex.exec(html)) !== null) {
    const attrs = parseAttrs(match[0]);
    const rel = (attrs.get("rel") ?? "").toLowerCase().split(/\s+/);
    if (rel.includes("stylesheet") && attrs.has("href")) {
      findings.push(
        ...verifyTag({
          rootDir,
          relPath,
          url: attrs.get("href"),
          integrity: attrs.get("integrity") ?? "",
          sriConfig,
          kind: "<link rel=\"stylesheet\">",
        }),
      );
    }
  }

  return findings;
}
