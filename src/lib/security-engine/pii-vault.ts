import { luhnCheck } from "@/lib/utils";
import type { PolicyRecord } from "@/lib/memory-store";

export interface VaultToken {
  token: string;
  entityType: string;
  originalValue: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM";
  complianceTag: string;
  startIndex: number;
  endIndex: number;
}

export interface RedactionResult {
  sanitizedText: string;
  tokens: VaultToken[];
  triggeredRules: string[];
  complianceFlags: string[];
  riskContribution: number;
}

interface BuiltinDetector {
  label: string;
  tokenPrefix: string;
  regex: RegExp;
  severity: "CRITICAL" | "HIGH" | "MEDIUM";
  complianceTag: string;
  riskWeight: number;
  validator?: (match: string) => boolean;
}

const BUILTIN_DETECTORS: BuiltinDetector[] = [
  {
    label: "Secrets: OpenAI / Anthropic API Key",
    tokenPrefix: "API_KEY",
    regex: /\b(sk-(?:proj-|ant-api03-)?[A-Za-z0-9_\-]{20,})\b/g,
    severity: "CRITICAL",
    complianceTag: "LLM02",
    riskWeight: 48,
  },
  {
    label: "Secrets: AWS Access Key ID",
    tokenPrefix: "AWS_KEY",
    regex: /\b(AKIA[0-9A-Z]{16})\b/g,
    severity: "CRITICAL",
    complianceTag: "LLM02",
    riskWeight: 52,
  },
  {
    label: "Secrets: GitHub Personal Access Token",
    tokenPrefix: "GH_TOKEN",
    regex: /\b(gh[pousr]_[A-Za-z0-9_]{24,})\b/g,
    severity: "CRITICAL",
    complianceTag: "LLM02",
    riskWeight: 50,
  },
  {
    label: "Secrets: Private PEM Key Block",
    tokenPrefix: "PEM_KEY",
    regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
    severity: "CRITICAL",
    complianceTag: "SOC2-CC6.1",
    riskWeight: 65,
  },
  {
    label: "Secrets: Stripe Live Key",
    tokenPrefix: "STRIPE_KEY",
    regex: /\b(sk_live_[0-9a-zA-Z]{20,})\b/g,
    severity: "CRITICAL",
    complianceTag: "PCI-DSS",
    riskWeight: 52,
  },
  {
    label: "Secrets: Bearer JWT Token",
    tokenPrefix: "JWT_TOKEN",
    regex: /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g,
    severity: "HIGH",
    complianceTag: "LLM02",
    riskWeight: 38,
  },
  {
    label: "DLP: Luhn-Verified Payment Card",
    tokenPrefix: "CARD",
    regex: /\b(?:\d[ -]*?){13,19}\b/g,
    severity: "CRITICAL",
    complianceTag: "PCI-DSS",
    riskWeight: 45,
    validator: (m) => luhnCheck(m),
  },
  {
    label: "DLP: US Social Security Number (SSN)",
    tokenPrefix: "SSN",
    regex: /\b(?!000|666|9\d{2})\d{3}[- ]?(?!00)\d{2}[- ]?(?!0000)\d{4}\b/g,
    severity: "CRITICAL",
    complianceTag: "HIPAA-PHI",
    riskWeight: 42,
  },
  {
    label: "DLP: Email Address",
    tokenPrefix: "EMAIL",
    regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    severity: "MEDIUM",
    complianceTag: "GDPR-Art32",
    riskWeight: 18,
  },
  {
    label: "DLP: Phone Number",
    tokenPrefix: "PHONE",
    regex: /(?:\+?\d{1,3}[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}\b/g,
    severity: "MEDIUM",
    complianceTag: "GDPR-Art32",
    riskWeight: 16,
  },
  {
    label: "DLP: IBAN Bank Account",
    tokenPrefix: "IBAN",
    regex: /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g,
    severity: "HIGH",
    complianceTag: "GDPR-Art32",
    riskWeight: 30,
  },
];

export function redactAndTokenize(
  input: string,
  customPolicies: PolicyRecord[] = []
): RedactionResult {
  const tokens: VaultToken[] = [];
  const triggeredSet = new Set<string>();
  const complianceSet = new Set<string>();
  const counters: Record<string, number> = {};
  let riskContribution = 0;

  let working = input;

  const applyPattern = (
    regex: RegExp,
    label: string,
    tokenPrefix: string,
    severity: "CRITICAL" | "HIGH" | "MEDIUM",
    complianceTag: string,
    riskWeight: number,
    validator?: (m: string) => boolean
  ) => {
    const matches: Array<{ value: string; index: number }> = [];
    const safeRegex = new RegExp(regex.source, regex.flags.includes("g") ? regex.flags : `${regex.flags}g`);
    let m: RegExpExecArray | null;
    let guard = 0;
    while ((m = safeRegex.exec(working)) !== null && guard < 100) {
      guard++;
      if (!m[0]) break;
      if (validator && !validator(m[0])) continue;
      if (/^\[[A-Z_]+_\d+\]$/.test(m[0])) continue;
      matches.push({ value: m[0], index: m.index });
    }

    if (matches.length === 0) return;

    triggeredSet.add(label);
    complianceSet.add(complianceTag);
    riskContribution += riskWeight;

    // Replace from end to start to keep offsets accurate
    for (let i = matches.length - 1; i >= 0; i--) {
      const item = matches[i];
      counters[tokenPrefix] = (counters[tokenPrefix] || 0) + 1;
      const tokenId = `[${tokenPrefix}_${String(counters[tokenPrefix]).padStart(2, "0")}]`;
      tokens.push({
        token: tokenId,
        entityType: label,
        originalValue: item.value,
        severity,
        complianceTag,
        startIndex: item.index,
        endIndex: item.index + item.value.length,
      });
      working =
        working.slice(0, item.index) + tokenId + working.slice(item.index + item.value.length);
    }
  };

  for (const det of BUILTIN_DETECTORS) {
    applyPattern(
      det.regex,
      det.label,
      det.tokenPrefix,
      det.severity,
      det.complianceTag,
      det.riskWeight,
      det.validator
    );
  }

  for (const policy of customPolicies) {
    if (!policy.enabled || policy.action !== "REDACT") continue;
    try {
      const customRe = new RegExp(policy.pattern, "gi");
      const sev = policy.severity === "LOW" ? "MEDIUM" : policy.severity;
      applyPattern(
        customRe,
        `Policy: ${policy.name}`,
        "CUSTOM",
        sev,
        policy.complianceTag,
        sev === "CRITICAL" ? 45 : 28
      );
    } catch {
      // Ignore malformed user regex gracefully
    }
  }

  return {
    sanitizedText: working,
    tokens: tokens.reverse(),
    triggeredRules: Array.from(triggeredSet),
    complianceFlags: Array.from(complianceSet),
    riskContribution: Math.min(78, riskContribution),
  };
}
