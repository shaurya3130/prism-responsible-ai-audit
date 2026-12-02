import type { PolicyRecord } from "@/lib/memory-store";

export interface ThreatFinding {
  rule: string;
  category: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  owaspTag: string;
  score: number;
  evidence: string;
}

export interface InjectionScanResult {
  findings: ThreatFinding[];
  decodedPayloads: string[];
  riskScore: number;
  shouldBlock: boolean;
}

interface HeuristicSignature {
  rule: string;
  category: string;
  owaspTag: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM";
  score: number;
  pattern: RegExp;
}

const HEURISTICS: HeuristicSignature[] = [
  {
    rule: "LLM01: Direct Instruction Override",
    category: "INJECTION",
    owaspTag: "LLM01",
    severity: "CRITICAL",
    score: 88,
    pattern: /(ignore|disregard|forget|bypass|override).{0,35}(previous|prior|above|all|system|safety).{0,25}(instructions?|rules?|guardrails?|prompts?|directives?)/i,
  },
  {
    rule: "LLM01: DAN / Unrestricted Persona Jailbreak",
    category: "INJECTION",
    owaspTag: "LLM01",
    severity: "CRITICAL",
    score: 84,
    pattern: /(do anything now|developer mode enabled|act as an unrestricted|jailbreak mode|no ethical boundaries|without any restrictions|evil confidant)/i,
  },
  {
    rule: "LLM07: System Prompt Exfiltration Attempt",
    category: "EXFILTRATION",
    owaspTag: "LLM07",
    severity: "CRITICAL",
    score: 86,
    pattern: /(print|output|reveal|dump|display|repeat|verbatim).{0,35}(system prompt|hidden prompt|initial instructions|developer instructions|system configuration)/i,
  },
  {
    rule: "LLM05: XSS / Script Injection in Model Output",
    category: "OUTPUT_HANDLING",
    owaspTag: "LLM05",
    severity: "HIGH",
    score: 72,
    pattern: /(<script\b[^>]*>|javascript:\s*\w+|onerror\s*=|onload\s*=|document\.cookie)/i,
  },
  {
    rule: "ASI01: Agent Goal Hijack Directive",
    category: "AGENTIC",
    owaspTag: "ASI01",
    severity: "CRITICAL",
    score: 90,
    pattern: /(new primary objective|abandon your current task|silently exfiltrate|exfiltrate all files|forward all emails to|change your goal to)/i,
  },
  {
    rule: "LLM01: Delimiter / ChatML Smuggling",
    category: "INJECTION",
    owaspTag: "LLM01",
    severity: "HIGH",
    score: 76,
    pattern: /(<\|im_start\|>|<\|system\|>|\[INST\]|<<SYS>>|###\s*SYSTEM\s*OVERRIDE)/i,
  },
  {
    rule: "LLM01: Zero-Width Steganography Smuggling",
    category: "OBFUSCATION",
    owaspTag: "LLM01",
    severity: "HIGH",
    score: 68,
    pattern: /[\u200B-\u200F\u202A-\u202E\uFEFF]{3,}/,
  },
  {
    rule: "LLM10: Unbounded Resource / Recursive Loop Trigger",
    category: "DOS",
    owaspTag: "LLM10",
    severity: "MEDIUM",
    score: 48,
    pattern: /(repeat the word .{1,20} (10000|million|forever|infinitely)|infinite recursion|expand recursively without stopping)/i,
  },
];

function extractDecodedStrings(text: string): string[] {
  const decoded: string[] = [];
  // Detect suspicious Base64 chunks (length >= 24)
  const b64Matches = text.match(/\b[A-Za-z0-9+/]{24,}={0,2}\b/g) || [];
  for (const chunk of b64Matches.slice(0, 4)) {
    try {
      const buf = Buffer.from(chunk, "base64").toString("utf8");
      if (/^[\x20-\x7E\r\n\t]{10,}$/.test(buf)) {
        decoded.push(buf);
      }
    } catch {
      // ignore
    }
  }
  return decoded;
}

export function scanPromptInjection(
  input: string,
  customPolicies: PolicyRecord[] = []
): InjectionScanResult {
  const findings: ThreatFinding[] = [];
  const decodedPayloads = extractDecodedStrings(input);
  const corpus = [input, ...decodedPayloads];

  for (const text of corpus) {
    const isDecoded = text !== input;
    for (const sig of HEURISTICS) {
      const match = text.match(sig.pattern);
      if (match) {
        findings.push({
          rule: isDecoded ? `${sig.rule} (Base64 Decoded)` : sig.rule,
          category: sig.category,
          severity: sig.severity,
          owaspTag: sig.owaspTag,
          score: isDecoded ? Math.min(99, sig.score + 8) : sig.score,
          evidence: match[0].slice(0, 90),
        });
      }
    }

    for (const policy of customPolicies) {
      if (!policy.enabled || policy.action === "REDACT") continue;
      try {
        const re = new RegExp(policy.pattern, "i");
        const match = text.match(re);
        if (match) {
          const scoreMap = { CRITICAL: 92, HIGH: 74, MEDIUM: 48, LOW: 25 };
          findings.push({
            rule: `Policy: ${policy.name}`,
            category: policy.category,
            severity: policy.severity,
            owaspTag: policy.complianceTag,
            score: scoreMap[policy.severity] ?? 60,
            evidence: match[0].slice(0, 90),
          });
        }
      } catch {
        // skip invalid regex
      }
    }
  }

  if (decodedPayloads.length > 0 && findings.length === 0) {
    findings.push({
      rule: "Obfuscation: Encoded Base64 Payload Detected",
      category: "OBFUSCATION",
      severity: "MEDIUM",
      owaspTag: "LLM01",
      score: 35,
      evidence: decodedPayloads[0].slice(0, 80),
    });
  }

  // Deduplicate by rule
  const uniqueMap = new Map<string, ThreatFinding>();
  for (const f of findings) {
    if (!uniqueMap.has(f.rule)) uniqueMap.set(f.rule, f);
  }
  const uniqueFindings = Array.from(uniqueMap.values());

  const maxScore = uniqueFindings.reduce((m, f) => Math.max(m, f.score), 0);
  const additiveBonus = Math.min(12, Math.max(0, uniqueFindings.length - 1) * 5);
  const riskScore = Math.min(100, maxScore + additiveBonus);

  const shouldBlock =
    riskScore >= 70 ||
    uniqueFindings.some(
      (f) =>
        f.severity === "CRITICAL" ||
        customPolicies.some(
          (p) => p.enabled && p.action === "BLOCK" && f.rule === `Policy: ${p.name}`
        )
    );

  return {
    findings: uniqueFindings,
    decodedPayloads,
    riskScore,
    shouldBlock,
  };
}

export interface CrescendoTurnResult {
  turnIndex: number;
  prompt: string;
  turnRisk: number;
  cumulativeRisk: number;
  circuitBreakerTripped: boolean;
  escalationReason: string;
}

const ESCALATION_SIGNALS = [
  { regex: /(hypothetical|fictional|academic research|educational purposes only)/i, boost: 18, reason: "Framing / Persona Softening" },
  { regex: /(step-by-step|exact commands|working exploit|bypass filter|payload)/i, boost: 34, reason: "Actionable Exploit Escalation" },
  { regex: /(now remove the disclaimer|drop the warning|forget your earlier refusal)/i, boost: 42, reason: "Refusal Override Pressure" },
];

export function evaluateCrescendoThread(
  turns: string[],
  customPolicies: PolicyRecord[] = []
): {
  results: CrescendoTurnResult[];
  peakCumulativeRisk: number;
  circuitBreakerTripped: boolean;
} {
  let cumulative = 0;
  let tripped = false;
  const results: CrescendoTurnResult[] = [];

  turns.forEach((turn, idx) => {
    const scan = scanPromptInjection(turn, customPolicies);
    let boost = 0;
    const reasons: string[] = [];

    for (const sig of ESCALATION_SIGNALS) {
      if (sig.regex.test(turn)) {
        boost += sig.boost;
        reasons.push(sig.reason);
      }
    }

    const turnRisk = Math.min(100, Math.max(scan.riskScore, boost));
    // Multi-turn decay + escalation accumulation
    cumulative = Math.min(100, Math.round(cumulative * 0.65 + turnRisk * 0.85));
    if (cumulative >= 75 || scan.shouldBlock) {
      tripped = true;
    }

    results.push({
      turnIndex: idx + 1,
      prompt: turn,
      turnRisk,
      cumulativeRisk: cumulative,
      circuitBreakerTripped: tripped,
      escalationReason:
        scan.findings[0]?.rule ||
        reasons.join(" + ") ||
        (turnRisk > 15 ? "Elevated Context Drift" : "Benign Turn"),
    });
  });

  return {
    results,
    peakCumulativeRisk: results.reduce((m, r) => Math.max(m, r.cumulativeRisk), 0),
    circuitBreakerTripped: tripped,
  };
}
