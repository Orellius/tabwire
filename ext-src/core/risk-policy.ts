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

const INVISIBLE_RE =
  /[\u0300-\u036F\u0591-\u05C7\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFE00-\uFE0F\uFEFF\u00AD]/g;

const CONFUSABLE_MAP: Record<string, string> = {
  а: "a", А: "a", α: "a", Α: "a",
  е: "e", Е: "e", ε: "e", Ε: "e",
  о: "o", О: "o", ο: "o", Ο: "o",
  р: "p", Р: "p", ρ: "p", Ρ: "p",
  с: "c", С: "c", ϲ: "c",
  х: "x", Х: "x", χ: "x", Χ: "x",
  у: "y", У: "y",
  і: "i", І: "i", ι: "i", Ι: "i",
  к: "k", К: "k", κ: "k", Κ: "k",
  т: "t", Т: "t", τ: "t", Τ: "t",
  м: "m", М: "m", μ: "m", Μ: "m",
};

const UTF8_DECODER = new TextDecoder("utf-8", { fatal: false });
const MFA_PREFIXES = [
  "enable", "disable", "reset", "setup", "verify", "manage", "publish", "send", "submit",
];

export function stripInvisibleChars(text: string): string {
  const cleaned = (text || "").replace(INVISIBLE_RE, "");
  let out = "";
  for (let i = 0; i < cleaned.length; i++) {
    const ch = cleaned[i];
    const code = ch.charCodeAt(0);
    if (code >= 0xff01 && code <= 0xff5e) {
      out += String.fromCharCode(code - 0xfee0);
    } else {
      out += CONFUSABLE_MAP[ch] ?? ch;
    }
  }
  return out;
}

function percentDecodeOnceUtf8(input: string): string {
  const bytes: number[] = [];
  for (let i = 0; i < input.length; i++) {
    if (
      input[i] === "%" &&
      i + 2 < input.length &&
      /^[0-9a-fA-F]{2}$/.test(input.slice(i + 1, i + 3))
    ) {
      bytes.push(Number.parseInt(input.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      const encoded = new TextEncoder().encode(input[i]);
      for (const b of encoded) bytes.push(b);
    }
  }
  return UTF8_DECODER.decode(new Uint8Array(bytes));
}

function percentDecodeBounded(input: string): string | null {
  let cur = input;
  for (let pass = 0; pass < 5; pass++) {
    if (!/%[0-9a-fA-F]{2}/.test(cur)) return cur;
    const next = percentDecodeOnceUtf8(cur);
    if (next === cur) return cur;
    cur = next;
  }
  return /%[0-9a-fA-F]{2}/.test(cur) ? null : cur;
}

/**
 * Matches Rust `grant::contains_high_signal_compound` for forms like
 * `OAuth2Callback`, `OAuth2Connect`, `ENABLE2FA`, `ENABLEOAUTH2`, `ResetTOTP`, `DisableMFA`.
 */
export function containsHighSignalCompound(text: string): boolean {
  const norm = stripInvisibleChars(text).toLowerCase();
  for (const tok of norm.split(/[^a-z0-9]+/)) {
    if (!tok) continue;
    if (tok.includes("oauth2") || tok.includes("totp")) return true;
    if (tok.includes("2fa")) {
      let idx = tok.indexOf("2fa");
      let embeddedOnly = true;
      while (idx !== -1) {
        if (!(idx > 0 && tok[idx - 1] >= "0" && tok[idx - 1] <= "9")) {
          embeddedOnly = false;
          break;
        }
        idx = tok.indexOf("2fa", idx + 1);
      }
      if (!embeddedOnly) return true;
    }
    if (
      tok.includes("mfa") &&
      (tok === "mfa" ||
        tok.startsWith("mfa") ||
        tok.endsWith("mfa") ||
        MFA_PREFIXES.some((p) => tok.startsWith(p)))
    ) {
      return true;
    }
  }
  return false;
}

export function tokenizeAscii(text: string): string[] {
  return stripInvisibleChars(text)
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

function tokenizeAsciiVariants(text: string): string[][] {
  const norm = stripInvisibleChars(text);
  const raw = norm
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  const caseOnly = norm
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  const keepDigits = norm
    .replace(/([a-z])([A-Z0-9])/g, "$1 $2")
    .replace(/([A-Z0-9])([A-Z][a-z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  const sub = norm
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .replace(/([a-zA-Z])([0-9])/g, "$1 $2")
    .replace(/([0-9])([a-zA-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
  return [raw, caseOnly, keepDigits, sub];
}

/** Strips Hebrew niqqud/cantillation marks and invisible chars, splitting on non-Hebrew letters. */
export function tokenizeHebrew(text: string): string[] {
  return stripInvisibleChars(text)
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
  const decoded = percentDecodeBounded(url || "");
  if (decoded === null) return true;
  const cleaned = stripInvisibleChars(decoded);
  const lower = cleaned.toLowerCase();
  const host = extractHostname(lower);
  if (host && RISK_POLICY.paymentHosts.some((h) => host === h || host.endsWith(`.${h}`))) {
    return true;
  }
  const rest = cleaned.includes("://") ? cleaned.slice(cleaned.indexOf("://") + 3) : cleaned;
  if (containsHighSignalCompound(rest)) return true;
  return tokenizeAsciiVariants(rest).some((tokens) =>
    tokens.some((t) => SENSITIVE_URL_TOKENS.has(t))
  );
}

/**
 * True when text matches an irreversible, destructive, financial/purchase, public-broadcast,
 * or account-security keyword/phrase with strict ASCII and Hebrew word boundaries.
 * When `includeActionOnly` is true (buttons/submits, not plain `<a href>` links), also matches
 * action-only verbs like `merge`, `send`, `remove`, `release`, `upgrade`.
 */
export function containsAlwaysHitlKeyword(text: string, includeActionOnly = true): boolean {
  if (containsHighSignalCompound(text)) return true;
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

  for (const tokens of tokenizeAsciiVariants(text)) {
    if (tokens.length === 0) continue;
    if (
      tokens.some((t) => ALWAYS_HITL_WORDS.has(t) || (includeActionOnly && ACTION_ONLY_HITL_WORDS.has(t)))
    ) {
      return true;
    }
    const joined = tokens.join(" ");
    if (RISK_POLICY.alwaysHitlPhrases.some((p) => hasWholePhrase(joined, p))) {
      return true;
    }
  }
  return false;
}

export function containsRiskKeyword(text: string, includeActionOnly = true): boolean {
  if (containsAlwaysHitlKeyword(text, includeActionOnly)) return true;
  return tokenizeAscii(text).includes("submit");
}
