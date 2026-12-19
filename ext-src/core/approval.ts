// Clean-room Unbypassable Hard Lock Manager for MV3 Extensions (Apache-2.0).
// Enforces isolated human approval (chrome-extension:// / moz-extension:// approve.html)
// with event.isTrusted verification, sender.url origin checks, SHA-256 action digests,
// anti-TOCTOU target fingerprinting, and background-only single-use nonces.

import type { WebExtApi, WebExtMessageSender } from "../webext";
import { extractHostname, isDomainMuted } from "./browser-api";
import {
  containsAlwaysHitlKeyword,
  containsRiskKeyword,
  isPaymentOrSecurityUrl,
  stripInvisibleChars,
} from "./risk-policy";

export { containsAlwaysHitlKeyword, containsRiskKeyword, isPaymentOrSecurityUrl };

export type RiskCategory =
  | "risk_control"
  | "external_submit"
  | "upload"
  | "eval"
  | "webmcp";

export interface TargetFingerprint {
  origin: string;
  tag: string;
  role: string;
  label: string;
  inputType: string;
  formAction: string;
  href: string;
  isSubmit: boolean;
  inForm: boolean;
  isContentEditable?: boolean;
  autocomplete?: string;
  formActionOverride?: string;
  webmcpToolname?: string;
  truncated?: boolean;
}

export interface HostGrantProof {
  actionDigest: string;
  category: RiskCategory;
  origin: string;
}

export function isSensitiveAutocomplete(ac: string | undefined): boolean {
  if (!ac) return false;
  const lower = ac.toLowerCase();
  return lower.split(/\s+/).some((tok) =>
    tok === "current-password" ||
    tok === "new-password" ||
    tok === "one-time-code" ||
    tok === "cc-name" ||
    tok === "cc-given-name" ||
    tok === "cc-additional-name" ||
    tok === "cc-family-name" ||
    tok === "cc-number" ||
    tok === "cc-exp" ||
    tok === "cc-exp-month" ||
    tok === "cc-exp-year" ||
    tok === "cc-csc" ||
    tok === "cc-type"
  );
}

export interface HardLockPolicy {
  enabled: boolean;
  policyMode?: "default" | "trusted-non-risk" | "strict";
  gateRiskControls: boolean;
  gateUploads: boolean;
  gateExternalSubmits: boolean;
  gateEval: boolean;
  localDevExempt: boolean;
  evalAllowOrigins: string[];
  trustedDomains: string[];
  timeoutMs: number;
}

export const DEFAULT_HARD_LOCK_POLICY: HardLockPolicy = {
  enabled: true,
  policyMode: "trusted-non-risk",
  gateRiskControls: true,
  gateUploads: true,
  gateExternalSubmits: false,
  gateEval: true,
  localDevExempt: true,
  evalAllowOrigins: ["http://127.0.0.1", "http://localhost", "http://[::1]"],
  trustedDomains: [],
  timeoutMs: 60_000,
};

export interface GateDecision {
  category: RiskCategory;
  categoryLabel: string;
  reason: string;
  summary: string;
  detail: string;
  /** True only for routine reversible workflow steps; ALWAYS false for irreversible, purchase, publish, iframe, or eval actions. */
  allowSessionGrant: boolean;
}

export interface PublicChallengeView {
  challengeId: string;
  category: RiskCategory;
  categoryLabel: string;
  origin: string;
  reason: string;
  summary: string;
  detail: string;
  digestShort: string;
  expiresAt: number;
  timeoutMs: number;
  allowSessionGrant: boolean;
}

interface PendingChallenge {
  view: PublicChallengeView;
  digest: string;
  windowId?: number;
  tabId?: number;
  timer: ReturnType<typeof setTimeout>;
  resolve: (nonce: string) => void;
  reject: (err: Error) => void;
}

interface GrantedNonce {
  digest: string;
  expiresAt: number;
}

interface SessionGrant {
  origin: string;
  category: RiskCategory;
  grantedAt: number;
  expiresAt: number;
}

/** Max duration (30 min) for an in-memory per-(origin, category) session approval before auto-expiring. */
export const SESSION_GRANT_TTL_MS = 30 * 60 * 1000;

export function parseHardLockPolicy(raw: unknown): HardLockPolicy {
  if (!raw || typeof raw !== "object") {
    return {
      ...DEFAULT_HARD_LOCK_POLICY,
      evalAllowOrigins: [...DEFAULT_HARD_LOCK_POLICY.evalAllowOrigins],
      trustedDomains: [],
    };
  }
  const r = raw as Record<string, unknown>;
  const rawMode = typeof r.policyMode === "string" ? r.policyMode.trim().toLowerCase() : "";
  const policyMode: "default" | "trusted-non-risk" | "strict" =
    rawMode === "strict"
      ? "strict"
      : rawMode === "default"
        ? "default"
        : rawMode === "trusted-non-risk" || rawMode === "trusted_non_risk"
          ? "trusted-non-risk"
          : DEFAULT_HARD_LOCK_POLICY.policyMode ?? "trusted-non-risk";
  const defaultGateSubmits = policyMode === "strict";
  return {
    enabled: r.enabled !== false,
    policyMode,
    gateRiskControls: r.gateRiskControls !== false,
    gateUploads: r.gateUploads !== false,
    gateExternalSubmits:
      typeof r.gateExternalSubmits === "boolean" ? r.gateExternalSubmits : defaultGateSubmits,
    gateEval: r.gateEval !== false,
    localDevExempt: r.localDevExempt !== false,
    evalAllowOrigins: Array.isArray(r.evalAllowOrigins)
      ? r.evalAllowOrigins.filter((x): x is string => typeof x === "string")
      : [...DEFAULT_HARD_LOCK_POLICY.evalAllowOrigins],
    trustedDomains: Array.isArray(r.trustedDomains)
      ? r.trustedDomains.filter((x): x is string => typeof x === "string")
      : [],
    timeoutMs:
      typeof r.timeoutMs === "number" && Number.isFinite(r.timeoutMs)
        ? Math.max(10_000, Math.min(180_000, Math.round(r.timeoutMs)))
        : 60_000,
  };
}

export function isProtectedBrowserUrl(url: string): boolean {
  const raw = url || "";
  // Reject ASCII control characters (WHATWG URL parser strips \t/\n/C0 before scheme parse!)
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  const lower = raw.trim().toLowerCase();
  return (
    lower.startsWith("chrome-extension://") ||
    lower.startsWith("chrome-untrusted://") ||
    lower.startsWith("moz-extension://") ||
    lower.startsWith("extension://") ||
    lower.startsWith("chrome://") ||
    lower.startsWith("brave://") ||
    lower.startsWith("edge://") ||
    lower.startsWith("vivaldi://") ||
    lower.startsWith("opera://") ||
    lower.startsWith("arc://") ||
    lower.startsWith("zen://") ||
    lower.startsWith("resource://") ||
    lower.startsWith("about:") ||
    lower.startsWith("devtools://") ||
    lower.startsWith("view-source:") ||
    lower.startsWith("javascript:") ||
    lower.startsWith("vbscript:") ||
    lower.startsWith("data:") ||
    lower.startsWith("blob:") ||
    lower.startsWith("file:")
  );
}

export function isAllowedNavigationUrl(url: string): boolean {
  const raw = url || "";
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return false;
  }
  const trimmed = raw.trim();
  const lower = trimmed.toLowerCase();
  if (lower === "about:blank") return true;
  if (!lower.startsWith("http://") && !lower.startsWith("https://")) return false;
  const sep = trimmed.indexOf("://");
  const auth = trimmed.slice(sep + 3).split(/[/?#]/)[0] || "";
  if (!auth || auth.includes("\\")) return false;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

export function extractOrigin(url: string): string | null {
  const raw = url || "";
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return null;
  }
  const sep = raw.indexOf("://");
  if (sep > 0) {
    const auth = raw.slice(sep + 3).split(/[/?#]/)[0] || "";
    if (auth.includes("\\")) return null;
  }
  try {
    const parsed = new URL(raw);
    if (!parsed.origin || parsed.origin === "null") return null;
    return parsed.origin.toLowerCase();
  } catch {
    return null;
  }
}

export function isLocalDevOrigin(url: string): boolean {
  const host = extractHostname(url);
  return host === "127.0.0.1" || host === "localhost" || host === "::1" || host === "[::1]";
}

export function isEvalAllowedOrigin(url: string, allowed: string[]): boolean {
  if (!extractOrigin(url)) return false;
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  const scheme = parsed.protocol.replace(/:$/, "").toLowerCase();
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  const hostPort = parsed.port ? `${host}:${parsed.port}` : host;

  return allowed.some((raw) => {
    const pat = raw.trim().replace(/\/+$/, "").toLowerCase();
    const sep = pat.indexOf("://");
    if (sep < 0) return false;
    const ps = pat.slice(0, sep);
    if (ps !== scheme) return false;
    const pauth = pat.slice(sep + 3).split(/[/?#]/)[0] || "";
    const colon = pauth.lastIndexOf(":");
    const bracketEnd = pauth.lastIndexOf("]");
    if (colon > bracketEnd) {
      const ph = pauth.slice(0, colon).replace(/^\[|\]$/g, "").replace(/\.+$/, "");
      const pport = pauth.slice(colon + 1);
      if (pport === "*") return host === ph;
      return hostPort === `${ph}:${pport}`;
    }
    return host === pauth.replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  });
}

export function isHardLockExempt(url: string, policy: HardLockPolicy): boolean {
  if (!policy.enabled) return true;
  if (policy.localDevExempt && isLocalDevOrigin(url)) return true;
  if (policy.trustedDomains.length > 0 && isDomainMuted(url, policy.trustedDomains)) {
    return true;
  }
  return false;
}

export function classifyActionRisk(
  action: string,
  keyValue: string | undefined,
  webmcpTool: string | undefined,
  fp: TargetFingerprint,
  url: string,
  policy: HardLockPolicy
): GateDecision | null {
  if (isHardLockExempt(url, policy)) return null;
  if (
    action === "hover" ||
    action === "scroll" ||
    action === "locate" ||
    action === "wait_selector" ||
    action === "wait_text" ||
    action === "wait_url"
  ) {
    return null;
  }

  if (action === "webmcp") {
    if (policy.gateExternalSubmits || policy.gateRiskControls) {
      const tool = webmcpTool || "unknown";
      const irreversible = containsAlwaysHitlKeyword(`${tool} ${fp.formAction}`);
      return {
        category: "webmcp",
        categoryLabel: irreversible ? "IRREVERSIBLE WEBMCP" : "WEBMCP TOOL EXECUTION",
        reason: irreversible
          ? `WebMCP tool '${tool}' is high-impact/irreversible and always requires explicit human approval.`
          : `WebMCP tool '${tool}' executes a structured action on an external site.`,
        summary: `WEBMCP ${tool}`,
        detail: `Tool: ${tool}\nForm action: ${fp.formAction || "(page handler)"}`,
        allowSessionGrant: !irreversible,
      };
    }
    return null;
  }

  const isPasswordField = (fp.inputType || "").toLowerCase() === "password";

  if (action === "key") {
    const raw = (keyValue ?? "").trim().toLowerCase();
    const isActivate =
      raw === "" ||
      raw.split("+").some((part) => {
        const p = part.trim();
        return p === "" || p === "enter" || p === "return" || p === "numpadenter" || p === "space";
      });
    if (!isActivate) {
      return null;
    }
  } else if (action === "type" || action === "fill") {
    // Opaque/cross-origin iframes MUST be gated before any text-input early return.
    if (fp.tag === "iframe" && policy.gateRiskControls) {
      return {
        category: "risk_control",
        categoryLabel: "HIGH-RISK ACTION",
        reason: "Typing or filling inside an opaque/cross-origin <iframe> always requires explicit human approval.",
        summary: `${action} <iframe>`,
        detail: `Origin: ${fp.origin}\nTag: <iframe>`,
        allowSessionGrant: false,
      };
    }
    // Password fields, sensitive autocomplete, payment/security URLs, and sensitive inputs (CVV/OTP/2FA/IBAN)
    // MUST NEVER exit early as plain text inputs!
    if (
      policy.gateRiskControls &&
      (isPasswordField ||
        isSensitiveAutocomplete(fp.autocomplete) ||
        isPaymentOrSecurityUrl(url) ||
        containsAlwaysHitlKeyword(fp.label, false))
    ) {
      const lbl = fp.label || "sensitive field";
      return {
        category: "risk_control",
        categoryLabel: "HIGH-RISK ACTION",
        reason: `Typing or filling into a sensitive, payment, or security field ("${lbl}") is always Hard-Blocked and requires explicit human approval.`,
        summary: `${action} <${fp.tag || "input"}> "${lbl}"`,
        detail: `URL: ${url}\nLabel: ${lbl}`,
        allowSessionGrant: false,
      };
    }
    const isTextInput =
      fp.isContentEditable === true ||
      fp.role.toLowerCase() === "textbox" ||
      fp.role.toLowerCase() === "searchbox" ||
      fp.tag === "textarea" ||
      fp.tag === "select" ||
      (fp.tag === "input" &&
        (fp.inputType === "" ||
          fp.inputType === "text" ||
          fp.inputType === "search" ||
          fp.inputType === "email" ||
          fp.inputType === "url" ||
          fp.inputType === "tel" ||
          fp.inputType === "number"));
    if (isTextInput && !fp.isSubmit) {
      return null;
    }
  } else if (action !== "click" && action !== "dblclick") {
    return null;
  }

  if (fp.tag === "iframe" && policy.gateRiskControls) {
    return {
      category: "risk_control",
      categoryLabel: "HIGH-RISK ACTION",
      reason: "Clicking inside an opaque/cross-origin <iframe> always requires explicit human approval.",
      summary: `${action} <iframe>`,
      detail: `Origin: ${fp.origin}\nTag: <iframe>`,
      allowSessionGrant: false,
    };
  }

  // Password inputs, sensitive autocomplete, and payment/billing/security URLs are ALWAYS Hard-Blocked when gateRiskControls is on.
  if (
    policy.gateRiskControls &&
    (isPasswordField || isSensitiveAutocomplete(fp.autocomplete) || isPaymentOrSecurityUrl(url))
  ) {
    const lbl = fp.label || fp.tag || "element";
    return {
      category: "risk_control",
      categoryLabel: "HIGH-RISK ACTION",
      reason: `Payment, billing, or security/password flow ("${lbl}") is always Hard-Blocked and requires explicit human approval.`,
      summary: `${action} <${fp.tag || "el"}> "${lbl}"`,
      detail: `URL: ${url}\nLabel: ${lbl}`,
      allowSessionGrant: false,
    };
  }

  // Only inspect parent formAction when the action actually submits the form; never scan link href
  // with ALWAYS_HITL_WORDS (prevents false positives on /releases, /merge, /upgrade, /credit links).
  const submitsForm = fp.isSubmit || (action === "key" && fp.inForm);
  const isNavLink = fp.tag === "a" && !fp.isSubmit && fp.role.toLowerCase() !== "button";
  const combined = submitsForm
    ? `${fp.label} ${fp.formAction} ${fp.formActionOverride || ""}`
    : fp.label;
  const isAlwaysHitl =
    containsAlwaysHitlKeyword(combined, !isNavLink) || Boolean(fp.webmcpToolname);

  if (policy.gateRiskControls && isAlwaysHitl) {
    const lbl = fp.label || fp.tag || "element";
    return {
      category: "risk_control",
      categoryLabel: "HIGH-RISK ACTION",
      reason: `Control "${lbl}" is irreversible, financial, or high-impact and always requires human confirmation.`,
      summary: `${action} <${fp.tag || "el"}> "${lbl}"`,
      detail: [
        `Tag: <${fp.tag || "unknown"}>${fp.inputType ? ` type="${fp.inputType}"` : ""}`,
        `Label: ${lbl}`,
        fp.formAction ? `Form action: ${fp.formAction}` : "",
        fp.href ? `Link href: ${fp.href}` : "",
      ]
        .filter(Boolean)
        .join("\n"),
      allowSessionGrant: false,
    };
  }

  const isSearchControl =
    fp.inputType === "search" || fp.role.toLowerCase() === "searchbox";
  if (
    policy.gateExternalSubmits &&
    !isSearchControl &&
    (submitsForm || containsRiskKeyword(combined, !isNavLink))
  ) {
    const lbl = fp.label || "form submission";
    return {
      category: "external_submit",
      categoryLabel: "EXTERNAL FORM SUBMIT",
      reason: "Submitting a routine form step on an external origin requires confirmation (or session allow).",
      summary: `${action} submit "${lbl}"`,
      detail: [
        `Trigger: ${action}${keyValue ? ` (${keyValue})` : ""}`,
        `Label: ${lbl}`,
        `Form action: ${fp.formAction || "(current origin)"}`,
      ].join("\n"),
      allowSessionGrant: true,
    };
  }

  return null;
}

export function classifyUploadRisk(
  url: string,
  files: string[],
  policy: HardLockPolicy
): GateDecision | null {
  if (isHardLockExempt(url, policy) || !policy.gateUploads) return null;
  const basenames = files.map((f) => f.split(/[\\/]/).pop() || f);
  const allowSessionGrant = !isPaymentOrSecurityUrl(url);
  return {
    category: "upload",
    categoryLabel: "FILE UPLOAD",
    reason: allowSessionGrant
      ? `Uploading ${files.length} local file(s) to an external origin requires confirmation (or session allow).`
      : `Uploading ${files.length} local file(s) on a payment or security origin always requires explicit human approval.`,
    summary: `UPLOAD ${basenames.join(", ")}`,
    detail: files.join("\n"),
    allowSessionGrant,
  };
}

export function classifyEvalRisk(
  url: string,
  expression: string,
  policy: HardLockPolicy
): GateDecision | null {
  if (isHardLockExempt(url, policy) || !policy.gateEval) return null;
  if (isEvalAllowedOrigin(url, policy.evalAllowOrigins)) return null;
  const trimmed = expression.trim();
  return {
    category: "eval",
    categoryLabel: "ARBITRARY JAVASCRIPT EVAL",
    reason: "Arbitrary JS evaluation can bypass DOM controls and always requires explicit human approval.",
    summary: `EVAL ${trimmed.slice(0, 96)}${trimmed.length > 96 ? "…" : ""}`,
    detail: trimmed.slice(0, 1200),
    allowSessionGrant: false,
  };
}

export function fingerprintsMatch(before: TargetFingerprint, after: TargetFingerprint): boolean {
  return (
    before.origin === after.origin &&
    before.tag === after.tag &&
    before.role === after.role &&
    before.label === after.label &&
    before.inputType === after.inputType &&
    before.formAction === after.formAction &&
    (before.formActionOverride || "") === (after.formActionOverride || "") &&
    before.href === after.href &&
    before.isSubmit === after.isSubmit &&
    before.inForm === after.inForm &&
    Boolean(before.isContentEditable) === Boolean(after.isContentEditable) &&
    (before.autocomplete || "") === (after.autocomplete || "") &&
    (before.webmcpToolname || "") === (after.webmcpToolname || "") &&
    Boolean(before.truncated) === Boolean(after.truncated)
  );
}

/** Parses an untrusted hostGrant envelope without throwing. */
export function parseHostGrantProof(raw: unknown): HostGrantProof | null {
  if (!raw || typeof raw !== "object") return null;
  const r = raw as Record<string, unknown>;
  if (
    typeof r.actionDigest !== "string" ||
    !/^[0-9a-f]{64}$/.test(r.actionDigest) ||
    typeof r.origin !== "string" ||
    typeof r.category !== "string"
  ) {
    return null;
  }
  if (r.category !== "risk_control" && r.category !== "external_submit" && r.category !== "upload") {
    return null;
  }
  const normOrigin = extractOrigin(r.origin);
  if (!normOrigin || normOrigin !== r.origin) return null;
  return {
    actionDigest: r.actionDigest,
    category: r.category,
    origin: normOrigin,
  };
}

function isSafeHostGrantUrl(rawUrl: string | undefined, pageOrigin: string, requireSameOrigin: boolean): boolean {
  if (!rawUrl) return true;
  const trimmed = stripInvisibleChars(rawUrl).trim();
  if (!trimmed) return true;
  const lower = trimmed.toLowerCase();
  if (isProtectedBrowserUrl(lower) || lower.includes("\\") || lower.startsWith("//")) {
    return false;
  }
  if (isPaymentOrSecurityUrl(trimmed)) return false;
  const schemeColon = lower.indexOf(":");
  if (schemeColon > 0 && !lower.slice(0, schemeColon).match(/[/?#]/)) {
    if (!lower.slice(schemeColon + 1).startsWith("//")) return false;
    const orig = extractOrigin(trimmed);
    if (!orig) return false;
    if (requireSameOrigin && orig !== pageOrigin) return false;
  }
  return true;
}

/**
 * Independent extension-side Hard Floor gate for host-verified scoped capability grants.
 * Returns `false` for any control/URL that must ALWAYS require an interactive approval popup.
 */
export function isExtensionHostGrantEligible(
  action: string,
  fp: TargetFingerprint | null,
  url: string,
  decision: GateDecision
): boolean {
  if (
    decision.category === "eval" ||
    decision.category === "webmcp" ||
    (action !== "click" && action !== "dblclick" && action !== "upload")
  ) {
    return false;
  }
  const pageOrigin = extractOrigin(url);
  if (!pageOrigin || isProtectedBrowserUrl(url) || isPaymentOrSecurityUrl(url)) {
    return false;
  }
  if (!fp || fp.truncated) return false;
  if (
    fp.tag === "iframe" ||
    (fp.inputType || "").toLowerCase() === "password" ||
    (fp.inputType || "").toLowerCase() === "hidden" ||
    isSensitiveAutocomplete(fp.autocomplete) ||
    Boolean(fp.webmcpToolname)
  ) {
    return false;
  }
  if (!fp.origin || extractOrigin(fp.origin) !== pageOrigin || isPaymentOrSecurityUrl(fp.origin)) {
    return false;
  }
  if (action === "upload") {
    return (
      isSafeHostGrantUrl(fp.formAction, pageOrigin, true) &&
      isSafeHostGrantUrl(fp.formActionOverride, pageOrigin, true)
    );
  }
  const submitsForm = fp.isSubmit || fp.inForm;
  const isButtonLink = fp.role.toLowerCase() === "button";
  if (!isSafeHostGrantUrl(fp.href, pageOrigin, isButtonLink || fp.isSubmit)) return false;
  if (submitsForm) {
    if (!isSafeHostGrantUrl(fp.formAction, pageOrigin, true)) return false;
    if (!isSafeHostGrantUrl(fp.formActionOverride, pageOrigin, true)) return false;
  }
  return true;
}

/**
 * Cross-language canonical digest matching Rust `guard::compute_host_grant_digest` byte-for-byte.
 * Keys are emitted in strict alphabetical order under prefix `tabwire-host-grant-v1\0`.
 */
export async function computeHostGrantDigest(input: {
  category: RiskCategory;
  tabId: number | string;
  fp: TargetFingerprint;
  payload: string;
}): Promise<string> {
  const canonicalJson = JSON.stringify({
    autocomplete: input.fp.autocomplete || "",
    category: input.category,
    formAction: input.fp.formAction,
    formActionOverride: input.fp.formActionOverride || "",
    href: input.fp.href,
    inForm: input.fp.inForm,
    inputType: input.fp.inputType,
    isSubmit: input.fp.isSubmit,
    label: input.fp.label,
    origin: input.fp.origin,
    payload: input.payload,
    role: input.fp.role,
    tabId: String(input.tabId),
    tag: input.fp.tag,
    webmcpToolname: input.fp.webmcpToolname || "",
  });
  const encoded = new TextEncoder().encode(`tabwire-host-grant-v1\0${canonicalJson}`);
  const hashBuf = await crypto.subtle.digest("SHA-256", encoded);
  const arr = new Uint8Array(hashBuf);
  let hex = "";
  for (let i = 0; i < arr.length; i++) {
    hex += arr[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export function isValidExtensionPageSender(
  sender: WebExtMessageSender | undefined,
  runtimeId: string | undefined,
  pagePath: string,
  getURL: (path: string) => string
): boolean {
  if (!sender || typeof sender.url !== "string") return false;
  if (!runtimeId || sender.id !== runtimeId) return false;
  const expected = getURL(pagePath);
  if (sender.url === expected) return true;
  if (sender.url.startsWith(`${expected}?`) || sender.url.startsWith(`${expected}#`)) {
    return true;
  }
  return false;
}

function randomHex(byteLen: number): string {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export async function computeActionDigest(input: {
  category: RiskCategory;
  tabId: number;
  fp: TargetFingerprint;
  payload: string;
}): Promise<string> {
  const canonical = JSON.stringify({
    category: input.category,
    tabId: input.tabId,
    origin: input.fp.origin,
    tag: input.fp.tag,
    role: input.fp.role,
    label: input.fp.label,
    inputType: input.fp.inputType,
    formAction: input.fp.formAction,
    href: input.fp.href,
    isSubmit: input.fp.isSubmit,
    payload: input.payload,
  });
  const encoded = new TextEncoder().encode(canonical);
  const hashBuf = await crypto.subtle.digest("SHA-256", encoded);
  const arr = new Uint8Array(hashBuf);
  let hex = "";
  for (let i = 0; i < arr.length; i++) {
    hex += arr[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export class HardLockManager {
  private readonly api: WebExtApi;
  private readonly pending = new Map<string, PendingChallenge>();
  private readonly grantedNonces = new Map<string, GrantedNonce>();
  private readonly sessionGrants = new Map<string, SessionGrant>();

  constructor(api: WebExtApi) {
    this.api = api;
  }

  private static sessionGrantKey(origin: string, category: RiskCategory): string {
    return `${origin}::${category}`;
  }

  /**
   * Returns true ONLY when the user explicitly clicked "Allow Site for Session" on this exact
   * (origin, category) pair AND the action is session-eligible (`allowSessionGrant === true`).
   * Approving a routine `external_submit` NEVER unlocks `upload` or `webmcp`.
   * Irreversible, financial, publish, iframe, and eval actions ALWAYS return false.
   */
  hasSessionGrant(urlOrOrigin: string, decision: GateDecision): boolean {
    if (!decision.allowSessionGrant) return false;
    if (decision.category === "eval" || decision.category === "risk_control") return false;
    const origin = extractOrigin(urlOrOrigin);
    if (!origin) return false;
    const key = HardLockManager.sessionGrantKey(origin, decision.category);
    const rec = this.sessionGrants.get(key);
    if (!rec) return false;
    if (Date.now() > rec.expiresAt) {
      this.sessionGrants.delete(key);
      return false;
    }
    return true;
  }

  listSessionOrigins(): string[] {
    const now = Date.now();
    const active = new Set<string>();
    for (const [key, rec] of this.sessionGrants.entries()) {
      if (now > rec.expiresAt) {
        this.sessionGrants.delete(key);
      } else {
        active.add(rec.origin);
      }
    }
    return Array.from(active);
  }

  revokeSessionGrants(origin?: string): void {
    if (origin) {
      const normalized = extractOrigin(origin) || origin;
      for (const [key, rec] of this.sessionGrants.entries()) {
        if (rec.origin === normalized) {
          this.sessionGrants.delete(key);
        }
      }
    } else {
      this.sessionGrants.clear();
    }
  }

  async requestApproval(params: {
    tabId: number;
    origin: string;
    decision: GateDecision;
    digest: string;
    timeoutMs: number;
  }): Promise<string> {
    const challengeId = randomHex(16);
    const expiresAt = Date.now() + params.timeoutMs;
    const view: PublicChallengeView = {
      challengeId,
      category: params.decision.category,
      categoryLabel: params.decision.categoryLabel,
      origin: params.origin,
      reason: params.decision.reason,
      summary: params.decision.summary,
      detail: params.decision.detail,
      digestShort: params.digest.slice(0, 12),
      expiresAt,
      timeoutMs: params.timeoutMs,
      allowSessionGrant: params.decision.allowSessionGrant,
    };

    const approveUrl = this.api.runtime.getURL(`approve.html?id=${challengeId}`);

    return new Promise<string>((resolve, reject) => {
      const timer = setTimeout(() => {
        const p = this.pending.get(challengeId);
        if (!p) return;
        this.pending.delete(challengeId);
        void this.closeUi(p);
        p.reject(
          new Error(
            `LOCK_TIMEOUT: human approval timed out (${Math.round(params.timeoutMs / 1000)}s) for ${params.decision.categoryLabel} on ${params.origin}`
          )
        );
      }, params.timeoutMs);

      const entry: PendingChallenge = {
        view,
        digest: params.digest,
        timer,
        resolve,
        reject,
      };
      this.pending.set(challengeId, entry);

      const openUi = async () => {
        if (this.api.windows?.create) {
          const popupW = 500;
          const popupH = params.decision.allowSessionGrant ? 560 : 540;
          let left: number | undefined;
          let top: number | undefined;
          try {
            let parentWin:
              | { left?: number; top?: number; width?: number; height?: number; state?: string }
              | undefined;
            if (typeof params.tabId === "number" && this.api.windows.get) {
              const tab = await this.api.tabs.get(params.tabId).catch(() => undefined);
              if (typeof tab?.windowId === "number") {
                parentWin = await this.api.windows.get(tab.windowId).catch(() => undefined);
              }
            }
            if (!parentWin && this.api.windows.getLastFocused) {
              parentWin = await this.api.windows.getLastFocused().catch(() => undefined);
            }
            if (
              parentWin &&
              parentWin.state !== "minimized" &&
              typeof parentWin.left === "number" &&
              typeof parentWin.top === "number" &&
              typeof parentWin.width === "number" &&
              typeof parentWin.height === "number" &&
              parentWin.width >= popupW &&
              parentWin.height >= popupH
            ) {
              left = Math.max(0, Math.round(parentWin.left + (parentWin.width - popupW) / 2));
              top = Math.max(0, Math.round(parentWin.top + (parentWin.height - popupH) / 2));
            }
          } catch {
            // Fall back to approve.ts screen centering if window bounds are unavailable
          }
          const win = await this.api.windows.create({
            url: approveUrl,
            type: "popup",
            focused: true,
            width: popupW,
            height: popupH,
            ...(typeof left === "number" && typeof top === "number" ? { left, top } : {}),
          });
          entry.windowId = win?.id;
          entry.tabId = win?.tabs?.[0]?.id;
        } else {
          const tab = await this.api.tabs.create({ url: approveUrl, active: true });
          entry.tabId = tab?.id;
        }
      };

      void openUi().catch((err) => {
        const cur = this.pending.get(challengeId);
        if (!cur) return;
        this.pending.delete(challengeId);
        clearTimeout(cur.timer);
        const msg = err instanceof Error ? err.message : String(err);
        cur.reject(new Error(`LOCK_UI_UNAVAILABLE: failed to open isolated approval window: ${msg}`));
      });
    });
  }

  getChallengeForUi(
    challengeId: string,
    sender: WebExtMessageSender | undefined
  ): { ok: true; challenge: PublicChallengeView } | { ok: false; error: string } {
    if (
      !isValidExtensionPageSender(
        sender,
        this.api.runtime.id,
        "approve.html",
        (p) => this.api.runtime.getURL(p)
      )
    ) {
      return { ok: false, error: "LOCK_FORGED_SENDER: approval view restricted to approve.html" };
    }
    const entry = this.pending.get(challengeId);
    if (!entry) {
      return { ok: false, error: "LOCK_EXPIRED: challenge no longer active" };
    }
    return { ok: true, challenge: entry.view };
  }

  handleUiDecision(params: {
    challengeId: string;
    approved: boolean;
    isTrusted: boolean;
    grantSession?: boolean;
    sender: WebExtMessageSender | undefined;
  }): { ok: boolean; error?: string; sessionGranted?: boolean } {
    if (
      !isValidExtensionPageSender(
        params.sender,
        this.api.runtime.id,
        "approve.html",
        (p) => this.api.runtime.getURL(p)
      )
    ) {
      return { ok: false, error: "LOCK_FORGED_SENDER: decision rejected from unauthorized origin" };
    }

    const entry = this.pending.get(params.challengeId);
    if (!entry) {
      return { ok: false, error: "LOCK_REPLAY_REJECTED: challenge already consumed or expired" };
    }

    // Consume atomically BEFORE resolving so replay is impossible
    this.pending.delete(params.challengeId);
    clearTimeout(entry.timer);
    void this.closeUi(entry);

    if (params.approved && !params.isTrusted) {
      entry.reject(new Error("LOCK_UNTRUSTED_EVENT: synthetic non-human approval click rejected"));
      return { ok: false, error: "LOCK_UNTRUSTED_EVENT" };
    }

    if (!params.approved) {
      entry.reject(
        new Error(
          `LOCK_DENIED: human denied ${entry.view.categoryLabel} (${entry.view.summary}) on ${entry.view.origin}`
        )
      );
      return { ok: true };
    }

    // Only mint an in-memory per-origin session grant if the decision itself is session-eligible.
    // Irreversible, purchase, publish, iframe, and eval challenges strictly refuse session grants.
    let sessionGranted = false;
    if (params.grantSession === true && entry.view.allowSessionGrant === true) {
      const origin = extractOrigin(entry.view.origin);
      if (origin && !isProtectedBrowserUrl(entry.view.origin)) {
        const now = Date.now();
        const key = HardLockManager.sessionGrantKey(origin, entry.view.category);
        this.sessionGrants.set(key, {
          origin,
          category: entry.view.category,
          grantedAt: now,
          expiresAt: now + SESSION_GRANT_TTL_MS,
        });
        sessionGranted = true;
      }
    }

    // Mint background-only 256-bit single-use nonce bound strictly to actionDigest (10s execution window)
    const nonce = randomHex(32);
    this.grantedNonces.set(nonce, {
      digest: entry.digest,
      expiresAt: Date.now() + 10_000,
    });
    entry.resolve(nonce);
    return { ok: true, sessionGranted };
  }

  /** Atomically consumes and burns a one-time approval nonce bound to the exact actionDigest. */
  consumeNonce(nonce: string, expectedDigest: string): boolean {
    const rec = this.grantedNonces.get(nonce);
    if (!rec) return false;
    this.grantedNonces.delete(nonce);
    if (Date.now() > rec.expiresAt) return false;
    return rec.digest === expectedDigest;
  }

  onWindowRemoved(windowId: number): void {
    for (const [id, entry] of this.pending.entries()) {
      if (entry.windowId === windowId) {
        this.pending.delete(id);
        clearTimeout(entry.timer);
        entry.reject(
          new Error(
            `LOCK_DENIED: approval window closed without confirmation (${entry.view.categoryLabel})`
          )
        );
      }
    }
  }

  onTabRemoved(tabId: number): void {
    for (const [id, entry] of this.pending.entries()) {
      if (entry.tabId === tabId) {
        this.pending.delete(id);
        clearTimeout(entry.timer);
        entry.reject(
          new Error(
            `LOCK_DENIED: approval tab closed without confirmation (${entry.view.categoryLabel})`
          )
        );
      }
    }
  }

  private async closeUi(entry: PendingChallenge): Promise<void> {
    try {
      if (typeof entry.windowId === "number" && this.api.windows?.remove) {
        await this.api.windows.remove(entry.windowId);
      } else if (typeof entry.tabId === "number") {
        await this.api.tabs.remove(entry.tabId);
      }
    } catch {
      // Window/tab already closed by user
    }
  }
}
