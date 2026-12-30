#!/usr/bin/env node
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DEFAULT_CONFIG, loadConfig } from "../src/config.mjs";
import { scanDirectory } from "../src/scanner.mjs";
import { formatTextReport, formatJsonReport } from "../src/reporter.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(readFileSync(path.join(__dirname, "..", "package.json"), "utf8"));

function printHelp() {
  console.log(`websec-gate v${pkg.version}
Zero-dependency CLI & CI security gate for static web apps.

Usage:
  websec-gate check [dir] [options]   Scan built static site directory (default: ./dist or .)
  websec-gate init [options]          Generate starter websec-gate.config.json
  websec-gate --help                  Show this help message
  websec-gate --version               Show version

Options:
  --config <path>     Path to JSON configuration file
  --format <fmt>      Output format: text (default) or json
`);
}

function parseArgs(argv) {
  const args = argv.slice(2);
  let command = null;
  let targetDir = null;
  let configPath = null;
  let format = "text";

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === "--help" || arg === "-h") {
      return { command: "help" };
    }
    if (arg === "--version" || arg === "-v") {
      return { command: "version" };
    }
    if (arg === "--config" && i + 1 < args.length) {
      configPath = args[++i];
      continue;
    }
    if (arg.startsWith("--config=")) {
      configPath = arg.slice("--config=".length);
      continue;
    }
    if (arg === "--format" && i + 1 < args.length) {
      format = args[++i];
      continue;
    }
    if (arg.startsWith("--format=")) {
      format = arg.slice("--format=".length);
      continue;
    }
    if (!command) {
      command = arg;
    } else if (!targetDir) {
      targetDir = arg;
    } else {
      throw new Error(`Unexpected argument: ${arg}`);
    }
  }

  return {
    command: command ?? "check",
    targetDir,
    configPath,
    format,
  };
}

function main() {
  try {
    const opts = parseArgs(process.argv);
    if (opts.command === "help") {
      printHelp();
      process.exit(0);
    }
    if (opts.command === "version") {
      console.log(pkg.version);
      process.exit(0);
    }
    if (opts.command === "init") {
      const outPath = path.resolve(opts.configPath ?? "websec-gate.config.json");
      if (existsSync(outPath)) {
        console.error(`Config file already exists: ${outPath}`);
        process.exit(1);
      }
      writeFileSync(outPath, JSON.stringify(DEFAULT_CONFIG, null, 2) + "\n", "utf8");
      console.log(`Created starter config: ${outPath}`);
      process.exit(0);
    }
    if (opts.command !== "check") {
      console.error(`Unknown command: ${opts.command}`);
      printHelp();
      process.exit(1);
    }
    if (opts.format !== "text" && opts.format !== "json") {
      console.error(`Invalid --format value: ${opts.format} (expected "text" or "json")`);
      process.exit(1);
    }

    const defaultDir = existsSync(path.resolve("dist")) ? "dist" : ".";
    const resolvedDir = path.resolve(opts.targetDir ?? defaultDir);
    const config = loadConfig(opts.configPath ? path.resolve(opts.configPath) : null);
    const result = scanDirectory(resolvedDir, config);

    if (opts.format === "json") {
      console.log(formatJsonReport(result));
    } else {
      console.log(formatTextReport(result));
    }

    process.exit(result.passed ? 0 : 1);
  } catch (err) {
    console.error(`websec-gate error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }
}

main();
