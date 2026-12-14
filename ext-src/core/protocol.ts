// Tabwire clean-room wire protocol types (Apache-2.0).
import { containsAlwaysHitlKeyword } from "./risk-policy";

export type BrowserEngineKind = "chromium" | "gecko";
export type IndicatorStyle = "frame+pill" | "pill" | "badge";

export interface WireRequest {
  id: string;
  type: "tool_request";
  tool: string;
  args?: Record<string, unknown>;
}

export interface WireResponse {
  id: string;
  type: "tool_result" | "tool_error";
  result?: unknown;
  error?: string;
}

export interface HostHelloEvent {
  type: "ext_hello";
  version: string;
  browser: string;
  engine: BrowserEngineKind;
  capabilities: {
    scripting: boolean;
    capture_visible: boolean;
    lazy_cdp: boolean;
    webmcp: boolean;
    file_datatransfer: boolean;
  };
}

export interface WebMcpToolInfo {
  name: string;
  description: string;
  source: "declarative" | "imperative";
  autoSubmit?: boolean;
  params: Array<{
    name: string;
    type: string;
    required?: boolean;
    description?: string;
  }>;
}

export interface SnapItem {
  ref: string;
  tag: string;
  role: string;
  label: string;
  value?: string;
  disabled?: boolean;
  risk?: boolean;
  accept?: string;
  frameId: number;
  rect: [number, number, number, number];
}

export interface SnapPayload {
  gen: number;
  url: string;
  title: string;
  viewport: [number, number];
  webmcp: WebMcpToolInfo[];
  items: SnapItem[];
}

export interface ActResult {
  ok: boolean;
  code?: string;
  error?: string;
  tier?: "webmcp" | "tier1" | "tier2";
  action?: string;
  tag?: string;
  x?: number;
  y?: number;
  len?: number;
  currentGen?: number;
  requestedGen?: number;
  value?: unknown;
}

export interface ExtensionSettings {
  paused: boolean;
  mutedDomains: string[];
  indicatorStyle: IndicatorStyle;
}

export type AuditOutcome = "ok" | "approved" | "session" | "denied" | "blocked";

export interface AuditEntry {
  ts: number;
  tool: string;
  summary: string;
  host: string;
  outcome: AuditOutcome;
}

/**
 * Builds a privacy-safe, non-sensitive audit entry for the extension popup feed.
 * Never logs typed form values/passwords or full local filesystem paths.
 */
export function buildAuditEntry(input: {
  tool: string;
  args: Record<string, unknown>;
  host: string;
  result?: Record<string, unknown>;
  error?: string;
  ts?: number;
}): AuditEntry | null {
  const { tool, args, host, result, error } = input;
  const ts = input.ts ?? Date.now();

  let outcome: AuditOutcome = "ok";
  if (error) {
    if (error.includes("LOCK_DENIED") || error.includes("LOCK_TIMEOUT")) {
      outcome = "denied";
    } else if (
      error.includes("LOCK_") ||
      error.includes("PAUSED") ||
      error.includes("MUTED") ||
      error.includes("UNSUPPORTED")
    ) {
      outcome = "blocked";
    } else {
      outcome = "blocked";
    }
  } else if (result?.hardLockPrompted === true) {
    outcome = "approved";
  } else if (result?.sessionApproved === true) {
    outcome = "session";
  }

  // Only log high-signal actions (mutations, navigations, uploads, eval, or any blocked/denied attempt)
  const isInteresting =
    Boolean(error) ||
    tool === "page.act" ||
    tool === "page.upload" ||
    tool === "page.eval" ||
    tool === "tabs.goto";
  if (!isInteresting) return null;

  let labelTool = tool.toUpperCase();
  let summary = tool;

  if (tool === "page.act") {
    const act = String(args.action || "act").toUpperCase();
    labelTool = act;
    if (act === "WEBMCP") {
      summary = `webmcp ${String(args.webmcpTool || "").slice(0, 48)}`;
    } else {
      const target = String(args.target || "").trim();
      summary = target ? `${act.toLowerCase()} ${target.slice(0, 48)}` : act.toLowerCase();
    }
  } else if (tool === "page.upload") {
    labelTool = "UPLOAD";
    const files = Array.isArray(args.files) ? (args.files as string[]) : [];
    const payloads = Array.isArray(args.filePayloads)
      ? (args.filePayloads as Array<{ name?: string }>)
      : [];
    const names =
      files.length > 0
        ? files.map((f) => String(f).split(/[\\/]/).pop() || "file")
        : payloads.map((p) => String(p?.name || "file"));
    summary = names.length > 0 ? names.join(", ").slice(0, 56) : "file upload";
  } else if (tool === "page.eval") {
    labelTool = "EVAL";
    summary = String(args.expression || "script")
      .replace(/\s+/g, " ")
      .trim()
      .slice(0, 48);
  } else if (tool === "tabs.goto") {
    labelTool = "GOTO";
    const rawUrl = String(args.url || "").trim();
    summary = rawUrl.slice(0, 56);
  }

  return {
    ts,
    tool: labelTool,
    summary: summary || labelTool,
    host: host || "browser",
    outcome,
  };
}

export const DEFAULT_SETTINGS: ExtensionSettings = {
  paused: false,
  mutedDomains: [],
  indicatorStyle: "frame+pill",
};

/** Parses `@v4:e12`, `@e12`, or `e12` into optional generation + element key. */
export function parseVersionedRef(target: string): {
  isRef: boolean;
  expectedGen?: number;
  key?: string;
} {
  const trimmed = target.trim();
  const verMatch = /^@?v(\d+):(e\d+)$/i.exec(trimmed);
  if (verMatch) {
    return {
      isRef: true,
      expectedGen: Number.parseInt(verMatch[1], 10),
      key: verMatch[2].toLowerCase(),
    };
  }
  const plainMatch = /^@?(e\d+)$/i.exec(trimmed);
  if (plainMatch) {
    return {
      isRef: true,
      key: plainMatch[1].toLowerCase(),
    };
  }
  return { isRef: false };
}

export function isRiskyControl(label: string, tag: string, inputType: string): boolean {
  const isLink = tag === "a" && inputType !== "submit";
  return containsAlwaysHitlKeyword(label, !isLink);
}
