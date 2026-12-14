// Single-source-of-truth risk policy loaded from shared/risk-policy.json.
// Shared identically between the MV3 extension (TS) and the Rust engine/CDP bridge.
import rawPolicy from "../../shared/risk-policy.json";
import { extractHostname } from "./browser-api";

export interface RiskPolicyData {
  alwaysHitlWords: string[];
  actionOnlyHitlWords: string[];
  alwaysHitlPhrases: string[];
  hebrewAlwaysHitlWords: string[];
  hebrewActionOnlyWords: string[];
  hebrewAlwaysHitlPhrases: string[];
  paymentHosts: string[];
  sensitiveUrlTokens: string[];
}

export const RISK_POLICY: RiskPolicyData = rawPolicy;

const ALWAYS_HITL_WORDS = new Set(RISK_POLICY.alwaysHitlWords);
const ACTION_ONLY_HITL_WORDS = new Set(RISK_POLICY.actionOnlyHitlWords);
const HEBREW_ALWAYS_HITL_WORDS = new Set(RISK_POLICY.hebrewAlwaysHitlWords);
const HEBREW_ACTION_ONLY_WORDS = new Set(RISK_POLICY.hebrewActionOnlyWords);
const SENSITIVE_URL_TOKENS = new Set(RISK_POLICY.sensitiveUrlTokens);

export function tokenizeAscii(text: string): string[] {
  return (text || "")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

/** Strips Hebrew niqqud/cantillation marks and splits on non-Hebrew-letter boundaries. */
export function tokenizeHebrew(text: string): string[] {
  return (text || "")
    .replace(/[\u0591-\u05C7]/g, "")
    .split(/[^\u05D0-\u05EA]+/)
    .filter(Boolean);
}

function hasWholePhrase(joinedTokens: string, phrase: string): boolean {
  if (!joinedTokens || !phrase) return false;
  if (joinedTokens === phrase) return true;
  return (
    joinedTokens.startsWith(`${phrase} `) ||
    joinedTokens.endsWith(` ${phrase}`) ||
    joinedTokens.includes(` ${phrase} `)
  );
}

export function isPaymentOrSecurityUrl(url: string): boolean {
  const lower = (url || "").toLowerCase();
  const host = extractHostname(lower);
  if (host && RISK_POLICY.paymentHosts.some((h) => host === h || host.endsWith(`.${h}`))) {
    return true;
  }
  const rest = lower.includes("://") ? lower.slice(lower.indexOf("://") + 3) : lower;
  return tokenizeAscii(rest).some((t) => SENSITIVE_URL_TOKENS.has(t));
}

/**
 * True when text matches an irreversible, destructive, financial/purchase, public-broadcast,
 * or account-security keyword/phrase with strict ASCII and Hebrew word boundaries.
 * When `includeActionOnly` is true (buttons/submits, not plain `<a href>` links), also matches
 * action-only verbs like `merge`, `send`, `remove`, `release`, `upgrade`.
 */
export function containsAlwaysHitlKeyword(text: string, includeActionOnly = true): boolean {
  const hebrewTokens = tokenizeHebrew(text);
  if (hebrewTokens.length > 0) {
    if (
      hebrewTokens.some(
        (t) => HEBREW_ALWAYS_HITL_WORDS.has(t) || (includeActionOnly && HEBREW_ACTION_ONLY_WORDS.has(t))
      )
    ) {
      return true;
    }
    const hebJoined = hebrewTokens.join(" ");
    if (RISK_POLICY.hebrewAlwaysHitlPhrases.some((p) => hasWholePhrase(hebJoined, p))) {
      return true;
    }
  }

  const tokens = tokenizeAscii(text);
  if (tokens.length === 0) return false;
  if (
    tokens.some((t) => ALWAYS_HITL_WORDS.has(t) || (includeActionOnly && ACTION_ONLY_HITL_WORDS.has(t)))
  ) {
    return true;
  }
  const joined = tokens.join(" ");
  return RISK_POLICY.alwaysHitlPhrases.some((p) => hasWholePhrase(joined, p));
}

export function containsRiskKeyword(text: string, includeActionOnly = true): boolean {
  if (containsAlwaysHitlKeyword(text, includeActionOnly)) return true;
  return tokenizeAscii(text).includes("submit");
}
