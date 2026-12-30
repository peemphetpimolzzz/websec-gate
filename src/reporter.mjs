export function formatTextReport(result) {
  const lines = [];
  if (result.passed) {
    lines.push(`PASS: ${result.filesScanned} file(s) scanned in ${result.targetDir} — 0 security findings.`);
    return lines.join("\n");
  }

  lines.push(
    `FAIL: ${result.errorCount} finding(s) across ${result.filesScanned} file(s) in ${result.targetDir}:`,
  );
  for (const f of result.findings) {
    lines.push(`  [${f.rule}] ${f.file}: ${f.message}`);
  }
  return lines.join("\n");
}

export function formatJsonReport(result) {
  return JSON.stringify(result, null, 2);
}
