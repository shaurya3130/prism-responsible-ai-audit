import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
import { createHash, createHmac, randomBytes } from "crypto";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function sha256(input: string): string {
  return createHash("sha256").update(input).digest("hex");
}

export function hmacSha256(secret: string, payload: string): string {
  return createHmac("sha256", secret).update(payload).digest("hex");
}

export function generateApiKey(env: "production" | "staging" = "production"): {
  rawKey: string;
  keyPrefix: string;
  keyHash: string;
} {
  const envTag = env === "production" ? "live" : "test";
  const secretPart = randomBytes(24).toString("hex");
  const rawKey = `prism_${envTag}_${secretPart}`;
  const keyPrefix = `${rawKey.slice(0, 16)}...${rawKey.slice(-4)}`;
  const keyHash = sha256(rawKey);
  return { rawKey, keyPrefix, keyHash };
}

export function estimateTokens(text: string): number {
  if (!text) return 0;
  return Math.max(1, Math.ceil(text.length / 3.8));
}

const PROVIDER_COST_PER_1K: Record<string, number> = {
  "openai/gpt-4.1": 0.005,
  "openai/o3-mini": 0.003,
  "anthropic/claude-sonnet-4": 0.006,
  "google/gemini-2.5-pro": 0.0035,
  "google/gemini-2.5-flash": 0.0005,
  "meta/llama-4-maverick": 0.0008,
};

export function estimateCostUsd(tokens: number, provider: string): number {
  const rate = PROVIDER_COST_PER_1K[provider] ?? 0.003;
  return Number(((tokens / 1000) * rate).toFixed(6));
}

export function formatCurrency(val: number): string {
  if (val < 0.01) return `$${val.toFixed(5)}`;
  return `$${val.toFixed(3)}`;
}

export function luhnCheck(numStr: string): boolean {
  const digits = numStr.replace(/\D/g, "");
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = parseInt(digits.charAt(i), 10);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}
