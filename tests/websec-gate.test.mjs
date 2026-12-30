import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { deflateSync } from "node:zlib";
import { DEFAULT_CONFIG } from "../src/config.mjs";
import { scanDirectory } from "../src/scanner.mjs";

const CLI = path.resolve("bin/websec-gate.mjs");

function sha384(content) {
  return `sha384-${createHash("sha384").update(content).digest("base64")}`;
}

function makeTempDir() {
  return mkdtempSync(path.join(tmpdir(), "websec-gate-test-"));
}

function writePassingFixture(dir) {
  const css = "body { color: #111; }\n";
  const js = 'const el = document.getElementById("msg"); if (el) el.textContent = "ok";\n';
  writeFileSync(path.join(dir, "styles.css"), css, "utf8");
  writeFileSync(path.join(dir, "app.js"), js, "utf8");
  writeFileSync(
    path.join(dir, "index.html"),
    `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; object-src 'none'; base-uri 'self'; form-action 'none'" />
  <link rel="stylesheet" href="./styles.css" integrity="${sha384(css)}" crossorigin="anonymous" />
</head>
<body>
  <p id="msg">hi</p>
  <a href="https://example.com" target="_blank" rel="noopener noreferrer">Example</a>
  <script src="./app.js" integrity="${sha384(js)}" crossorigin="anonymous"></script>
</body>
</html>
`,
    "utf8",
  );
}

test("passing site reports zero findings", () => {
  const dir = makeTempDir();
  try {
    writePassingFixture(dir);
    const res = scanDirectory(dir, structuredClone(DEFAULT_CONFIG));
    assert.equal(res.passed, true);
    assert.equal(res.errorCount, 0);
    assert.equal(res.filesScanned, 3);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("flags missing CSP meta tag", () => {
  const dir = makeTempDir();
  try {
    writeFileSync(path.join(dir, "index.html"), "<html><body>No CSP</body></html>", "utf8");
    const res = scanDirectory(dir, structuredClone(DEFAULT_CONFIG));
    assert.equal(res.passed, false);
    assert.ok(res.findings.some((f) => f.rule === "csp/missing-meta"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("flags unsafe-inline, unsafe-eval, and non-none object-src", () => {
  const dir = makeTempDir();
  try {
    writeFileSync(
      path.join(dir, "index.html"),
      `<meta http-equiv="Content-Security-Policy" content="default-src 'self' 'unsafe-inline' 'unsafe-eval'; object-src 'self'; base-uri 'self'" />`,
      "utf8",
    );
    const res = scanDirectory(dir, structuredClone(DEFAULT_CONFIG));
    const rules = new Set(res.findings.map((f) => f.rule));
    assert.ok(rules.has("csp/unsafe-inline"));
    assert.ok(rules.has("csp/unsafe-eval"));
    assert.ok(rules.has("csp/object-src-not-none"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("flags non-allowlisted external origin in CSP", () => {
  const dir = makeTempDir();
  try {
    writeFileSync(
      path.join(dir, "index.html"),
      `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self' https://cdn.example.net; object-src 'none'; base-uri 'self'" />`,
      "utf8",
    );
    const res = scanDirectory(dir, structuredClone(DEFAULT_CONFIG));
    assert.ok(res.findings.some((f) => f.rule === "csp/external-origin"));

    const cfg = structuredClone(DEFAULT_CONFIG);
    cfg.csp.allowedOrigins = ["https://cdn.example.net"];
    const allowed = scanDirectory(dir, cfg);
    assert.equal(allowed.passed, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("flags missing SRI attribute and weak algorithm", () => {
  const dir = makeTempDir();
  try {
    writePassingFixture(dir);
    writeFileSync(
      path.join(dir, "weak.html"),
      `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; object-src 'none'; base-uri 'self'" />
       <script src="./app.js"></script>
       <link rel="stylesheet" href="./styles.css" integrity="sha256-abc" />`,
      "utf8",
    );
    const res = scanDirectory(dir, structuredClone(DEFAULT_CONFIG));
    assert.ok(res.findings.some((f) => f.rule === "sri/missing" && f.file === "weak.html"));
    assert.ok(res.findings.some((f) => f.rule === "sri/weak-algorithm" && f.file === "weak.html"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("flags local SRI hash mismatch", () => {
  const dir = makeTempDir();
  try {
    writePassingFixture(dir);
    writeFileSync(path.join(dir, "app.js"), "console.log('tampered');\n", "utf8");
    const res = scanDirectory(dir, structuredClone(DEFAULT_CONFIG));
    assert.equal(res.passed, false);
    assert.ok(res.findings.some((f) => f.rule === "sri/hash-mismatch"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("flags inline script, inline style, event handler, javascript URL, and missing noopener", () => {
  const dir = makeTempDir();
  try {
    writeFileSync(
      path.join(dir, "index.html"),
      `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; object-src 'none'; base-uri 'self'" />
       <style>body{margin:0}</style>
       <div style="color:red" onclick="alert(1)">x</div>
       <a href="javascript:void(0)">bad</a>
       <a href="https://example.com" target="_blank">tabnab</a>
       <script>console.log(1)</script>`,
      "utf8",
    );
    const res = scanDirectory(dir, structuredClone(DEFAULT_CONFIG));
    const rules = new Set(res.findings.map((f) => f.rule));
    assert.ok(rules.has("html/inline-script"));
    assert.ok(rules.has("html/inline-style-tag"));
    assert.ok(rules.has("html/inline-style-attr"));
    assert.ok(rules.has("html/inline-event-handler"));
    assert.ok(rules.has("html/javascript-url"));
    assert.ok(rules.has("html/missing-noopener"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("flags unsafe JS DOM sinks", () => {
  const dir = makeTempDir();
  try {
    writeFileSync(path.join(dir, "bad.js"), 'el.innerHTML = userInput; eval("1+1");\n', "utf8");
    const res = scanDirectory(dir, structuredClone(DEFAULT_CONFIG));
    assert.equal(res.findings.length, 2);
    assert.ok(res.findings.every((f) => f.rule === "js/unsafe-sink"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("detects forbidden patterns in plain text and regex secret leaks", () => {
  const dir = makeTempDir();
  try {
    writeFileSync(
      path.join(dir, "config.json"),
      JSON.stringify({ note: "internal-only-token", key: "AKIAIOSFODNN7EXAMPLE" }),
      "utf8",
    );
    const cfg = structuredClone(DEFAULT_CONFIG);
    cfg.privacy.forbiddenPatterns = ["internal-only-token"];
    const res = scanDirectory(dir, cfg);
    assert.ok(res.findings.some((f) => f.rule === "privacy/forbidden-pattern"));
    assert.ok(res.findings.some((f) => f.rule === "privacy/regex-aws-access-key"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("detects forbidden patterns inside FlateDecode-compressed PDF streams", () => {
  const dir = makeTempDir();
  try {
    const compressed = deflateSync(Buffer.from("Confidential Leak: private-demo@example.invalid"));
    const pdf = Buffer.concat([
      Buffer.from("%PDF-1.4\n1 0 obj\n<< /Filter /FlateDecode >>\nstream\n"),
      compressed,
      Buffer.from("\nendstream\nendobj\n%%EOF"),
    ]);
    writeFileSync(path.join(dir, "resume.pdf"), pdf);
    const cfg = structuredClone(DEFAULT_CONFIG);
    cfg.privacy.forbiddenPatterns = ["private-demo@example.invalid"];
    const res = scanDirectory(dir, cfg);
    assert.equal(res.passed, false);
    assert.ok(res.findings.some((f) => f.rule === "privacy/forbidden-pattern" && f.file === "resume.pdf"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI --format json outputs machine-readable report and exit code 0 on passing site", () => {
  const dir = makeTempDir();
  try {
    writePassingFixture(dir);
    const stdout = execFileSync(process.execPath, [CLI, "check", dir, "--format", "json"], {
      encoding: "utf8",
    });
    const parsed = JSON.parse(stdout);
    assert.equal(parsed.passed, true);
    assert.equal(parsed.errorCount, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI init generates starter websec-gate.config.json", () => {
  const dir = makeTempDir();
  try {
    const cfgPath = path.join(dir, "websec-gate.config.json");
    mkdirSync(dir, { recursive: true });
    execFileSync(process.execPath, [CLI, "init", "--config", cfgPath], { encoding: "utf8" });
    const res = scanDirectory(dir, structuredClone(DEFAULT_CONFIG));
    assert.equal(res.passed, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
