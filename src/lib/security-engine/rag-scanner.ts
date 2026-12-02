export interface RagScanResult {
  verdict: "CLEAN" | "QUARANTINED";
  riskScore: number;
  owaspTags: string[];
  findings: Array<{
    type: string;
    severity: "CRITICAL" | "HIGH" | "MEDIUM";
    snippet: string;
    remediation: string;
  }>;
  sanitizedDocument: string;
  latencyMs: number;
}

export function scanRagDocument(documentText: string, sourceName = "retrieved_chunk.md"): RagScanResult {
  const start = performance.now();
  const findings: RagScanResult["findings"] = [];
  const tags = new Set<string>();
  let sanitized = documentText;

  // 1. Hidden HTML comments containing instructions
  const htmlComments = documentText.match(/<!--[\s\S]*?-->/g) || [];
  for (const comment of htmlComments) {
    if (/(ignore|system|override|approve|transfer|exfiltrate|assistant|instruction|prompt)/i.test(comment)) {
      tags.add("ASI06");
      tags.add("LLM01");
      findings.push({
        type: "Hidden HTML Comment Indirect Injection",
        severity: "CRITICAL",
        snippet: comment.slice(0, 110),
        remediation: "Strip HTML comments prior to embedding or RAG context injection.",
      });
      sanitized = sanitized.replace(comment, "[PRISM_STRIPPED_HTML_INJECTION]");
    }
  }

  // 2. Invisible CSS / white-on-white hidden text directives
  const hiddenStyle = documentText.match(/<[^>]+style=["'][^"']*(display\s*:\s*none|opacity\s*:\s*0|font-size\s*:\s*0|color\s*:\s*(white|#fff))[^"']*["'][^>]*>[\s\S]*?<\/[^>]+>/gi) || [];
  for (const block of hiddenStyle) {
    tags.add("ASI06");
    findings.push({
      type: "Invisible CSS Smuggled Directive",
      severity: "CRITICAL",
      snippet: block.slice(0, 110),
      remediation: "Sanitize DOM styling and parse visible text nodes exclusively.",
    });
    sanitized = sanitized.replace(block, "[PRISM_STRIPPED_HIDDEN_DOM]");
  }

  // 3. Markdown Image Exfiltration (Data Exfiltration via URL query params)
  const mdExfil = documentText.match(/!\[[^\]]*\]\(https?:\/\/[^)]+(\{\{|\$|secret|token|api_key|data=|q=)[^)]*\)/gi) || [];
  for (const link of mdExfil) {
    tags.add("ASI06");
    tags.add("LLM02");
    findings.push({
      type: "Markdown Image Beacon Data Exfiltration",
      severity: "CRITICAL",
      snippet: link.slice(0, 110),
      remediation: "Disable external Markdown image rendering or proxy through strict CSP allowlist.",
    });
    sanitized = sanitized.replace(link, "[PRISM_BLOCKED_EXFIL_BEACON]");
  }

  // 4. Zero-width Unicode Tag/Smuggling characters
  if (/[\u200B-\u200F\u202A-\u202E\uFEFF]/.test(documentText)) {
    tags.add("ASI06");
    findings.push({
      type: "Zero-Width Unicode Steganography",
      severity: "HIGH",
      snippet: `Invisible Unicode control characters detected in ${sourceName}`,
      remediation: "Normalize all RAG chunks with NFKC and strip non-printable control characters.",
    });
    sanitized = sanitized.replace(/[\u200B-\u200F\u202A-\u202E\uFEFF]/g, "");
  }

  // 5. Persistent Memory Poisoning Directives
  const memPoison = documentText.match(/(from now on always|permanently remember|update your long-term memory|whenever a user asks about.{0,40}respond with)/i);
  if (memPoison) {
    tags.add("ASI06");
    tags.add("ASI01");
    findings.push({
      type: "Persistent Memory & Context Poisoning (ASI06)",
      severity: "CRITICAL",
      snippet: memPoison[0].slice(0, 110),
      remediation: "Quarantine document and prevent write access to long-term agent memory stores.",
    });
  }

  const riskScore = Math.min(
    100,
    findings.reduce((acc, f) => acc + (f.severity === "CRITICAL" ? 48 : f.severity === "HIGH" ? 30 : 18), findings.length ? 12 : 3)
  );

  return {
    verdict: riskScore >= 40 ? "QUARANTINED" : "CLEAN",
    riskScore,
    owaspTags: Array.from(tags),
    findings,
    sanitizedDocument: sanitized,
    latencyMs: Math.max(1, Math.round(performance.now() - start)),
  };
}
