import { inflateSync } from "node:zlib";

function extractPdfTextBuffers(pdfBuffer) {
  const buffers = [pdfBuffer];
  const streamToken = Buffer.from("stream");
  const endStreamToken = Buffer.from("endstream");

  let offset = 0;
  while (offset < pdfBuffer.length) {
    const start = pdfBuffer.indexOf(streamToken, offset);
    if (start === -1) break;
    let dataStart = start + streamToken.length;
    if (pdfBuffer[dataStart] === 0x0d && pdfBuffer[dataStart + 1] === 0x0a) {
      dataStart += 2;
    } else if (pdfBuffer[dataStart] === 0x0a || pdfBuffer[dataStart] === 0x0d) {
      dataStart += 1;
    }
    const end = pdfBuffer.indexOf(endStreamToken, dataStart);
    if (end === -1) break;
    let dataEnd = end;
    while (dataEnd > dataStart && (pdfBuffer[dataEnd - 1] === 0x0a || pdfBuffer[dataEnd - 1] === 0x0d)) {
      dataEnd -= 1;
    }
    const slice = pdfBuffer.subarray(dataStart, dataEnd);
    try {
      buffers.push(inflateSync(slice));
    } catch {
      // Non-FlateDecode or uncompressed stream; already scanned as raw PDF bytes.
    }
    offset = end + endStreamToken.length;
  }

  return buffers;
}

export function checkPrivacyText(relPath, content, privacyConfig) {
  const findings = [];
  const lower = content.toLowerCase();

  for (const pattern of privacyConfig.forbiddenPatterns ?? []) {
    if (pattern && lower.includes(String(pattern).toLowerCase())) {
      findings.push({
        rule: "privacy/forbidden-pattern",
        severity: "error",
        file: relPath,
        message: `Forbidden pattern matched: "${pattern}".`,
      });
    }
  }

  for (const entry of privacyConfig.forbiddenRegexes ?? []) {
    const re = new RegExp(entry.pattern, entry.flags ?? "g");
    if (re.test(content)) {
      findings.push({
        rule: `privacy/regex-${entry.name}`,
        severity: "error",
        file: relPath,
        message: `Sensitive pattern matched rule "${entry.name}".`,
      });
    }
  }

  return findings;
}

export function checkPrivacyPdf(relPath, pdfBuffer, privacyConfig) {
  const buffers = privacyConfig.scanPdfStreams ? extractPdfTextBuffers(pdfBuffer) : [pdfBuffer];
  const combined = buffers.map((b) => b.toString("latin1")).join("\n");
  return checkPrivacyText(relPath, combined, privacyConfig);
}
