// Clean-room DOM, Shadow DOM, WebMCP & Action Engine (Apache-2.0).
// Every exported `injected*` function is self-contained (zero outer closure references)
// so it can be serialized directly by `scripting.executeScript`.
import type { ActResult, SnapItem, SnapPayload, WebMcpToolInfo } from "./protocol";
import type { RiskPolicyData } from "./risk-policy";

export interface SnapOptions {
  gen: number;
  viewportOnly: boolean;
  maxItems: number;
  includeFiles: boolean;
  redactSecrets?: boolean;
  riskPolicy?: RiskPolicyData;
}

export interface ActOptions {
  action: string;
  target?: string;
  expectedGen?: number;
  value?: string;
  direction?: string;
  amount?: number;
  motion?: "instant" | "natural";
  webmcpTool?: string;
  webmcpArgs?: Record<string, unknown>;
}

export interface UploadPayloadFile {
  name: string;
  mime: string;
  base64: string;
}

/**
 * Walks Document + open Shadow Roots, discovers WebMCP tools (`<form toolname>` and
 * `document.modelContext`), assigns versioned refs `@v{gen}:e{n}`, and returns structured JSON.
 */
export function injectedSnap(opts: SnapOptions): SnapPayload {
  const INTERACTIVE_SEL =
    'a[href],button,input,textarea,select,[role="button"],[role="link"],[role="tab"],[role="menuitem"],[role="checkbox"],[role="switch"],[role="combobox"],[role="textbox"],[role="option"],[contenteditable="true"]';
  const rp = opts.riskPolicy;
  const alwaysWords = new Set(rp?.alwaysHitlWords ?? []);
  const actionWords = new Set(rp?.actionOnlyHitlWords ?? []);
  const alwaysPhrases = rp?.alwaysHitlPhrases ?? [];
  const hebAlwaysWords = new Set(rp?.hebrewAlwaysHitlWords ?? []);
  const hebActionWords = new Set(rp?.hebrewActionOnlyWords ?? []);
  const hebPhrases = rp?.hebrewAlwaysHitlPhrases ?? [];
  const hasWholePhrase = (joined: string, phrase: string): boolean => {
    if (!joined || !phrase) return false;
    return (
      joined === phrase ||
      joined.startsWith(phrase + " ") ||
      joined.endsWith(" " + phrase) ||
      joined.includes(" " + phrase + " ")
    );
  };
  const isRiskLabel = (text: string, includeActionOnly: boolean): boolean => {
    if (!rp || !text) return false;
    const hebTokens = text
      .replace(/[\u0591-\u05C7]/g, "")
      .split(/[^\u05D0-\u05EA]+/)
      .filter(Boolean);
    if (hebTokens.length > 0) {
      if (hebTokens.some((t) => hebAlwaysWords.has(t) || (includeActionOnly && hebActionWords.has(t)))) {
        return true;
      }
      const hebJoined = hebTokens.join(" ");
      if (hebPhrases.some((p) => hasWholePhrase(hebJoined, p))) return true;
    }
    const asciiTokens = text
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter(Boolean);
    if (asciiTokens.length === 0) return false;
    if (asciiTokens.some((t) => alwaysWords.has(t) || (includeActionOnly && actionWords.has(t)))) {
      return true;
    }
    const asciiJoined = asciiTokens.join(" ");
    return alwaysPhrases.some((p) => hasWholePhrase(asciiJoined, p));
  };

  const vw = window.innerWidth;
  const vh = window.innerHeight;
  const redactSecrets = opts.redactSecrets !== false;
  const refMap: Record<string, Element> = Object.create(null);
  const digests: Record<string, string> = Object.create(null);

  const KNOWN_PREFIXES = [
    "sk_live_", "sk_test_", "sk_", "sk-proj-", "sk-ant-", "sk-",
    "rk_live_", "rk_test_", "pk_live_", "whsec_",
    "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-",
    "AIza", "AKIA", "ASIA", "xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-",
    "hf_", "npm_", "pypi-", "re_", "SG.",
  ];
  const digestStr = (s: string): string => {
    let h1 = 0x811c9dc5;
    let h2 = 0x9e3779b1;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
      h2 = Math.imul(h2 ^ ((c + i) & 0xff), 0x85ebca6b) >>> 0;
    }
    return h1.toString(16).padStart(8, "0") + h2.toString(16).padStart(8, "0");
  };
  const shannon = (s: string): number => {
    if (!s) return 0;
    const freq: Record<string, number> = Object.create(null);
    for (let i = 0; i < s.length; i++) {
      const ch = s[i];
      freq[ch] = (freq[ch] || 0) + 1;
    }
    let ent = 0;
    for (const k of Object.keys(freq)) {
      const p = freq[k] / s.length;
      ent -= p * Math.log2(p);
    }
    return ent;
  };
  const hasKnownPrefix = (tok: string): boolean => {
    if (!tok || tok.length < 12) return false;
    if (tok.startsWith("cio") && tok.length >= 23 && /^[A-Za-z0-9_-]+$/.test(tok) && /\d/.test(tok)) {
      return true;
    }
    if (tok.startsWith("eyJ") && tok.length >= 36 && /^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$/.test(tok)) {
      return true;
    }
    for (const p of KNOWN_PREFIXES) {
      if (tok.startsWith(p) && tok.length - p.length >= 8 && /^[A-Za-z0-9_.\-+/=]+$/.test(tok.slice(p.length))) {
        return true;
      }
    }
    return false;
  };
  const looksLikeUnprefixedSecret = (tok: string, container = false): boolean => {
    const minLen = container ? 16 : 24;
    if (!tok || tok.length < minLen || /\s/.test(tok)) return false;
    const hasU = /[A-Z]/.test(tok);
    const hasL = /[a-z]/.test(tok);
    const hasD = /\d/.test(tok);
    const hasS = /[_\-+/=.]/.test(tok);
    const classes = Number(hasU) + Number(hasL) + Number(hasD) + Number(hasS);
    const ent = shannon(tok);
    if (container && hasD && (hasU || hasL) && ent >= 3.4) return true;
    return (classes >= 3 && hasD && ent >= 3.55) || (tok.length >= 32 && hasD && (hasU || hasL) && ent >= 3.5);
  };
  const isSchemelessUrl = (t: string): boolean => {
    if (t.includes("?") || t.includes("#")) return false;
    const slash = t.indexOf("/");
    if (slash <= 0 || slash === t.length - 1) return false;
    const host = t.slice(0, slash);
    const path = t.slice(slash + 1);
    if (
      !/^[a-z0-9.-]+$/.test(host) ||
      !host.includes(".") ||
      host.startsWith(".") ||
      host.endsWith(".") ||
      host.startsWith("-") ||
      host.endsWith("-") ||
      host.includes("..")
    ) {
      return false;
    }
    const tld = host.slice(host.lastIndexOf(".") + 1);
    if (!/^[a-z]{2,12}$/.test(tld)) return false;
    return path.split("/").every((seg) => !hasKnownPrefix(seg) && !looksLikeUnprefixedSecret(seg, false));
  };
  const isRepoSlug = (t: string): boolean => {
    const parts = t.split("/");
    if (parts.length !== 2) return false;
    const [owner, repo] = parts;
    const segRe = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$/;
    if (!segRe.test(owner) || !segRe.test(repo)) return false;
    if (!/[-_.]/.test(owner) && !/[-_.]/.test(repo)) return false;
    if (
      hasKnownPrefix(owner) ||
      hasKnownPrefix(repo) ||
      looksLikeUnprefixedSecret(owner, false) ||
      looksLikeUnprefixedSecret(repo, false)
    ) {
      return false;
    }
    let mixedDigits = 0;
    for (const sub of [...owner.split(/[-_.]/), ...repo.split(/[-_.]/)]) {
      const digits = (sub.match(/\d/g) || []).length;
      if (digits > 0 && /[A-Za-z]/.test(sub)) {
        mixedDigits += digits;
        if (sub.length >= 12 && shannon(sub) >= 3.3) return false;
      }
    }
    return mixedDigits < 3;
  };
  const isUrlOrPath = (t: string): boolean => {
    const low = t.toLowerCase();
    return (
      low.startsWith("http://") ||
      low.startsWith("https://") ||
      low.startsWith("file://") ||
      low.startsWith("mailto:") ||
      t.startsWith("./") ||
      t.startsWith("../") ||
      t.startsWith("~/") ||
      (t.startsWith("/") && t.split("/").length >= 3) ||
      isSchemelessUrl(t) ||
      isRepoSlug(t)
    );
  };
  const looksLikeSecretToken = (tok: string, container = false): boolean => {
    if (!tok || tok.length < 12 || tok.startsWith("[TABWIRE:REDACTED_SECRET") || isUrlOrPath(tok)) {
      return false;
    }
    if (hasKnownPrefix(tok)) return true;
    return looksLikeUnprefixedSecret(tok, container);
  };
  const makeTag = (secret: string): string =>
    `[TABWIRE:REDACTED_SECRET#${digestStr(secret).slice(0, 6)} len=${secret.length}]`;
  const redactText = (raw: string, container = false): string => {
    if (!redactSecrets || !raw) return raw;
    const trimmed = raw.trim();
    if (container && looksLikeSecretToken(trimmed, true)) {
      return makeTag(trimmed);
    }
    return raw.replace(/[^\s"'`<>()[\]{}=&]+/g, (m) => {
      const clean = m.replace(/[,;.:!?]+$/, "");
      const tail = m.slice(clean.length);
      return looksLikeSecretToken(clean, false) ? makeTag(clean) + tail : m;
    });
  };

  // Store state on window inside the executing world, preserving a bounded history of
  // prior generations within the same document so unchanged refs from `snap(diff=true)`
  // remain valid while detached elements or post-navigation refs still fail closed as STALE_REF.
  type TabwireState = {
    gen: number;
    refs: Record<string, Element>;
    digests?: Record<string, string>;
    history?: Record<number, Record<string, Element>>;
    cursor?: [number, number];
  };
  const win = window as unknown as { __tabwire_state?: TabwireState };
  const prevState = win.__tabwire_state;
  const history: Record<number, Record<string, Element>> = Object.create(null);
  if (prevState?.history) {
    const gens = Object.keys(prevState.history)
      .map((k) => Number.parseInt(k, 10))
      .filter((n) => Number.isFinite(n))
      .sort((a, b) => a - b)
      .slice(-7);
    for (const g of gens) {
      history[g] = prevState.history[g];
    }
  } else if (prevState && prevState.refs) {
    history[prevState.gen] = prevState.refs;
  }
  history[opts.gen] = refMap;

  const state: TabwireState = {
    gen: opts.gen,
    refs: refMap,
    digests,
    history,
    cursor: prevState?.cursor,
  };
  win.__tabwire_state = state;

  // 1. Collect interactive elements across Document + open Shadow DOM (skipping Tabwire UI)
  const collected: Element[] = [];
  const walkRoot = (root: Document | ShadowRoot) => {
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT);
    let node: Node | null = walker.nextNode();
    while (node) {
      const el = node as Element;
      if (el.getAttribute && el.getAttribute("data-tabwire-ui") === "1") {
        node = walker.nextNode();
        continue;
      }
      const tagLow = el.tagName ? el.tagName.toLowerCase() : "";
      if (el.matches && el.matches(INTERACTIVE_SEL)) {
        collected.push(el);
      } else if (redactSecrets && (tagLow === "code" || tagLow === "pre")) {
        // Avoid duplicating <pre> when it directly wraps a <code> element
        const skipPre = tagLow === "pre" && Boolean(el.querySelector("code"));
        const txt = (el.textContent || "").trim();
        if (!skipPre && txt.length >= 12 && looksLikeSecretToken(txt, true)) {
          collected.push(el);
        }
      }
      if ((el as HTMLElement).shadowRoot) {
        walkRoot((el as HTMLElement).shadowRoot!);
      }
      node = walker.nextNode();
    }
  };
  walkRoot(document);

  const items: SnapItem[] = [];
  let idx = 0;

  for (const el of collected) {
    if (items.length >= opts.maxItems) break;
    const tag = el.tagName.toLowerCase();
    const typ = (el.getAttribute("type") || "").toLowerCase();
    const isFile = tag === "input" && typ === "file";

    const cs = window.getComputedStyle(el);
    if (!isFile) {
      if (cs.visibility === "hidden" || cs.display === "none" || cs.opacity === "0") {
        continue;
      }
    } else if (!opts.includeFiles) {
      continue;
    }

    const r = el.getBoundingClientRect();
    if (!isFile && (r.width < 2 || r.height < 2)) continue;
    const hasVp = vw >= 200 && vh >= 200;
    if (!isFile && opts.viewportOnly && hasVp && (r.bottom < 0 || r.top > vh || r.right < 0 || r.left > vw)) {
      continue;
    }

    idx++;
    const key = "e" + idx;
    const ref = `@v${opts.gen}:${key}`;
    refMap[key] = el;

    const isReadonly = el.hasAttribute("readonly") || el.getAttribute("aria-readonly") === "true";
    const isSecretContainer = tag === "code" || tag === "pre" || isReadonly;
    const role = el.getAttribute("role") || (isFile ? "file-input" : typ ? `${tag}:${typ}` : tag);
    const labelRaw =
      el.getAttribute("aria-label") ||
      el.getAttribute("placeholder") ||
      el.getAttribute("title") ||
      el.getAttribute("name") ||
      ((el as HTMLElement).innerText || el.textContent || "");
    const normLabel = labelRaw.replace(/\s+/g, " ").trim();
    const label = redactText(normLabel, isSecretContainer).slice(0, 80);

    let value: string | undefined;
    if ((tag === "input" || tag === "textarea" || tag === "select") && !isFile && typ !== "password") {
      const rawVal = String((el as HTMLInputElement).value || "");
      if (rawVal) {
        digests[key] = digestStr(rawVal.trim());
        value = redactText(rawVal, isSecretContainer).slice(0, 64);
      }
    } else if (tag === "code" || tag === "pre") {
      const rawTxt = (el.textContent || "").trim();
      if (rawTxt) {
        digests[key] = digestStr(rawTxt);
      }
    }
    const disabled =
      (el as HTMLButtonElement).disabled === true ||
      el.getAttribute("aria-disabled") === "true" ||
      undefined;
    const isLink = tag === "a" && typ !== "submit" && role.toLowerCase() !== "button";
    const risk = (tag === "input" && typ === "password") || isRiskLabel(label, !isLink) || undefined;

    items.push({
      ref,
      tag,
      role,
      label,
      value,
      disabled,
      risk,
      accept: isFile ? el.getAttribute("accept") || "*" : undefined,
      frameId: 0,
      rect: [Math.round(r.left), Math.round(r.top), Math.round(r.width), Math.round(r.height)],
    });
  }

  // 2. Tier 0 WebMCP Discovery: Declarative <form toolname="..."> + Imperative document.modelContext
  const webmcp: WebMcpToolInfo[] = [];
  const forms = Array.from(document.querySelectorAll("form[toolname]"));
  for (const f of forms) {
    const name = (f.getAttribute("toolname") || "").trim();
    if (!name) continue;
    const description = (f.getAttribute("tooldescription") || "").trim();
    const autoSubmit = f.hasAttribute("toolautosubmit");
    const params: WebMcpToolInfo["params"] = [];
    const fields = Array.from(f.querySelectorAll("input[name],textarea[name],select[name]"));
    for (const fld of fields) {
      const fname = fld.getAttribute("name") || "";
      if (!fname) continue;
      params.push({
        name: fname,
        type: (fld.getAttribute("type") || fld.tagName.toLowerCase()).toLowerCase(),
        required: fld.hasAttribute("required") || undefined,
        description: fld.getAttribute("toolparamdescription") || fld.getAttribute("placeholder") || undefined,
      });
    }
    webmcp.push({
      name,
      description,
      source: "declarative",
      autoSubmit: autoSubmit || undefined,
      params,
    });
  }

  // Check Chrome 150-152+ document.modelContext / legacy navigator.modelContext tool introspection if exposed
  try {
    const mc =
      (document as unknown as { modelContext?: Record<string, unknown> }).modelContext ??
      (navigator as unknown as { modelContext?: Record<string, unknown> }).modelContext;
    if (mc && typeof (mc as { getTools?: () => unknown }).getTools === "function") {
      const tools = (mc as { getTools: () => Array<Record<string, unknown>> }).getTools();
      if (Array.isArray(tools)) {
        for (const t of tools) {
          if (typeof t.name === "string") {
            webmcp.push({
              name: t.name,
              description: typeof t.description === "string" ? t.description : "",
              source: "imperative",
              params: [],
            });
          }
        }
      }
    }
  } catch {
    // Non-fatal if browser hides imperative tool list
  }

  const indCtrl = (window as unknown as { __tabwire_indicator_ctrl__?: { addedTitlePrefix?: boolean } })
    .__tabwire_indicator_ctrl__;
  const cleanTitle =
    indCtrl?.addedTitlePrefix && document.title.startsWith("● ")
      ? document.title.slice(2)
      : document.title || "";

  return {
    gen: opts.gen,
    url: location.href,
    title: cleanTitle.slice(0, 140),
    viewport: [vw, vh],
    webmcp,
    items,
  };
}

/**
 * Executes a Tier-1 DOM action (click / dblclick / hover / fill / type / key / scroll / locate / webmcp)
 * with versioned-ref staleness enforcement, React/Vue/Svelte-safe native setters,
 * and cross-browser natural motion physics (Bézier cursor, natural typing cadence, scroll inertia)
 * when `opts.motion === "natural"`.
 */
export async function injectedAct(opts: ActOptions): Promise<ActResult> {
  type State = {
    gen: number;
    refs: Record<string, Element>;
    history?: Record<number, Record<string, Element>>;
    cursor?: [number, number];
  };
  const state = (window as unknown as { __tabwire_state?: State }).__tabwire_state;
  const natural = opts.motion === "natural";
  const sleepMs = (ms: number) => new Promise((r) => setTimeout(r, ms));

  const findInShadow = (root: Document | ShadowRoot, selector: string): Element | null => {
    try {
      const direct = root.querySelector(selector);
      if (direct) return direct;
    } catch {
      return null;
    }
    const all = root.querySelectorAll("*");
    for (let i = 0; i < all.length; i++) {
      const sr = (all[i] as HTMLElement).shadowRoot;
      if (sr) {
        const hit = findInShadow(sr, selector);
        if (hit) return hit;
      }
    }
    return null;
  };

  // Tier 0: Declarative WebMCP form execution
  if (opts.action === "webmcp") {
    const toolName = (opts.webmcpTool || "").trim();
    if (!toolName) {
      return { ok: false, code: "BAD_ARGS", error: "webmcpTool is required" };
    }
    const form = document.querySelector(`form[toolname="${CSS.escape(toolName)}"]`) as HTMLFormElement | null;
    if (!form) {
      return { ok: false, code: "WEBMCP_NOT_FOUND", error: `WebMCP form not found: ${toolName}` };
    }
    const args = opts.webmcpArgs || {};
    for (const [k, v] of Object.entries(args)) {
      const field = form.querySelector(`[name="${CSS.escape(k)}"]`) as
        | HTMLInputElement
        | HTMLTextAreaElement
        | HTMLSelectElement
        | null;
      if (!field) continue;
      const proto =
        field.tagName === "TEXTAREA"
          ? HTMLTextAreaElement.prototype
          : field.tagName === "SELECT"
            ? HTMLSelectElement.prototype
            : HTMLInputElement.prototype;
      const desc = Object.getOwnPropertyDescriptor(proto, "value");
      if (desc?.set) desc.set.call(field, String(v ?? ""));
      else field.value = String(v ?? "");
      field.dispatchEvent(new Event("input", { bubbles: true }));
      field.dispatchEvent(new Event("change", { bubbles: true }));
    }
    if (typeof form.requestSubmit === "function") {
      form.requestSubmit();
    } else {
      form.submit();
    }
    return { ok: true, tier: "webmcp", action: "webmcp", value: toolName };
  }

  // Scroll without target scrolls the viewport (with smooth momentum physics in natural mode)
  if (opts.action === "scroll" && !opts.target) {
    const amt = (opts.amount ?? 4) * 120;
    const dir = opts.direction || "down";
    const dx = dir === "left" ? -amt : dir === "right" ? amt : 0;
    const dy = dir === "up" ? -amt : dir === "down" ? amt : 0;
    if (!natural) {
      window.scrollBy(dx, dy);
      return { ok: true, tier: "tier1", action: "scroll", x: dx, y: dy };
    }
    const steps = Math.max(5, Math.min(18, Math.round(Math.hypot(dx, dy) / 65)));
    const weights: number[] = [];
    let wSum = 0;
    for (let i = 0; i < steps; i++) {
      const u = (i + 0.5) / steps;
      const w = Math.max(0.02, Math.pow(u, 0.75) * Math.pow(1 - u, 1.45)) * (0.88 + Math.random() * 0.24);
      weights.push(w);
      wSum += w;
    }
    let accX = 0;
    let accY = 0;
    for (let i = 0; i < steps; i++) {
      const sx = i + 1 === steps ? dx - accX : Math.round((dx * weights[i]) / wSum);
      const sy = i + 1 === steps ? dy - accY : Math.round((dy * weights[i]) / wSum);
      accX += sx;
      accY += sy;
      window.scrollBy(sx, sy);
      const u = i / steps;
      await sleepMs(Math.round(18 + u * u * 34 + Math.random() * 9));
    }
    return { ok: true, tier: "tier1", action: "scroll", x: dx, y: dy };
  }

  // Key press on active element (Tier 1 fallback)
  if (opts.action === "key" && !opts.target) {
    const k = opts.value || "Enter";
    const active = (document.activeElement as HTMLElement | null) || document.body;
    const keyMap: Record<string, string> = { Return: "Enter", Space: " ", Esc: "Escape" };
    const norm = keyMap[k] || k;
    const evInit: KeyboardEventInit = { key: norm, bubbles: true, cancelable: true };
    active.dispatchEvent(new KeyboardEvent("keydown", evInit));
    active.dispatchEvent(new KeyboardEvent("keypress", evInit));
    if (natural) await sleepMs(35 + Math.round(Math.random() * 45));
    active.dispatchEvent(new KeyboardEvent("keyup", evInit));
    if (norm === "Enter" && active.tagName === "INPUT") {
      const form = (active as HTMLInputElement).form;
      if (form) {
        if (typeof form.requestSubmit === "function") form.requestSubmit();
        else form.submit();
      }
    }
    return { ok: true, tier: "tier1", action: "key", value: norm };
  }

  const target = (opts.target || "").trim();
  if (!target) {
    return { ok: false, code: "BAD_ARGS", error: "target is required" };
  }

  // Resolve `@vN:eK`, `@eK`, or CSS selector (with Shadow DOM piercing)
  let el: Element | null = null;
  const verMatch = /^@?v(\d+):(e\d+)$/i.exec(target);
  const plainMatch = /^@?(e\d+)$/i.exec(target);

  if (verMatch) {
    const reqGen = Number.parseInt(verMatch[1], 10);
    const key = verMatch[2].toLowerCase();
    if (!state) {
      return {
        ok: false,
        code: "STALE_REF",
        error: `Stale ref ${target}: tab is at v0. Re-run snap before acting.`,
        currentGen: 0,
        requestedGen: reqGen,
      };
    }
    const genMap = state.gen === reqGen ? state.refs : state.history?.[reqGen];
    const candidate = genMap?.[key];
    if (candidate && candidate.isConnected) {
      el = candidate;
    } else if (state.gen !== reqGen) {
      return {
        ok: false,
        code: "STALE_REF",
        error: `Stale ref ${target}: tab is at v${state.gen}. Re-run snap before acting.`,
        currentGen: state.gen,
        requestedGen: reqGen,
      };
    }
  } else if (plainMatch) {
    const key = plainMatch[1].toLowerCase();
    if (opts.expectedGen !== undefined && state && state.gen !== opts.expectedGen) {
      const candidate = state.history?.[opts.expectedGen]?.[key];
      if (candidate && candidate.isConnected) {
        el = candidate;
      } else {
        return {
          ok: false,
          code: "STALE_REF",
          error: `Stale ref ${target}: expected v${opts.expectedGen}, tab is at v${state.gen}`,
          currentGen: state.gen,
          requestedGen: opts.expectedGen,
        };
      }
    } else {
      const candidate = state?.refs[key];
      if (candidate && candidate.isConnected) el = candidate;
    }
  } else {
    el = findInShadow(document, target);
  }

  if (!el) {
    return { ok: false, code: "NOT_FOUND", error: `Element not found: ${target}` };
  }

  el.scrollIntoView({ block: "center", inline: "center", behavior: natural ? "smooth" : "instant" });
  if (natural) await sleepMs(120);
  const r = el.getBoundingClientRect();
  const cx = Math.round(r.left + r.width / 2);
  const cy = Math.round(r.top + r.height / 2);
  const tag = el.tagName.toLowerCase();

  if (opts.action === "locate") {
    return { ok: true, tier: "tier1", action: "locate", tag, x: cx, y: cy };
  }

  // Natural Bézier pointer glide across DOM for hover/click in Tier-1 (Gecko & Zero-Infobar)
  const glideTo = async (tx: number, ty: number) => {
    const [x0, y0] = state?.cursor ?? [120, 120];
    const dist = Math.hypot(tx - x0, ty - y0);
    if (dist >= 2) {
      const steps = Math.max(10, Math.min(26, Math.round(Math.sqrt(dist / 24) * 5)));
      const nx = -(ty - y0) / dist;
      const ny = (tx - x0) / dist;
      const arc = Math.max(8, Math.min(110, dist * (0.08 + Math.random() * 0.14))) * (Math.random() < 0.5 ? -1 : 1);
      const cp1x = x0 + (tx - x0) * 0.3 + nx * arc;
      const cp1y = y0 + (ty - y0) * 0.3 + ny * arc;
      const cp2x = x0 + (tx - x0) * 0.72 + nx * arc * 0.35;
      const cp2y = y0 + (ty - y0) * 0.72 + ny * arc * 0.35;
      for (let i = 1; i <= steps; i++) {
        const u = i / steps;
        const t = u * u * u * (10 + u * (-15 + 6 * u));
        const inv = 1 - t;
        const px = inv * inv * inv * x0 + 3 * inv * inv * t * cp1x + 3 * inv * t * t * cp2x + t * t * t * tx;
        const py = inv * inv * inv * y0 + 3 * inv * inv * t * cp1y + 3 * inv * t * t * cp2y + t * t * t * ty;
        const hit = document.elementFromPoint(px, py) || el;
        hit?.dispatchEvent(new PointerEvent("pointermove", { bubbles: true, clientX: px, clientY: py, view: window }));
        hit?.dispatchEvent(new MouseEvent("mousemove", { bubbles: true, clientX: px, clientY: py, view: window }));
        await sleepMs(Math.max(5, Math.min(32, Math.round(14 * (1.3 - 0.6 * Math.sin(u * Math.PI))))));
      }
      await sleepMs(35 + Math.round(Math.random() * 50));
    }
    if (state) state.cursor = [tx, ty];
  };

  if (opts.action === "click" || opts.action === "dblclick") {
    if (natural) await glideTo(cx, cy);
    (el as HTMLElement).focus?.({ preventScroll: true });
    const ev = { bubbles: true, cancelable: true, clientX: cx, clientY: cy, view: window };
    el.dispatchEvent(new PointerEvent("pointerdown", ev));
    el.dispatchEvent(new MouseEvent("mousedown", ev));
    if (natural) await sleepMs(42 + Math.round(Math.random() * 48));
    el.dispatchEvent(new PointerEvent("pointerup", ev));
    el.dispatchEvent(new MouseEvent("mouseup", ev));
    (el as HTMLElement).click();
    if (opts.action === "dblclick") {
      el.dispatchEvent(new MouseEvent("dblclick", ev));
    }
    return { ok: true, tier: "tier1", action: opts.action, tag, x: cx, y: cy };
  }

  if (opts.action === "hover") {
    if (natural) await glideTo(cx, cy);
    const ev = { bubbles: true, cancelable: true, clientX: cx, clientY: cy, view: window };
    el.dispatchEvent(new PointerEvent("pointerover", ev));
    el.dispatchEvent(new MouseEvent("mouseover", ev));
    el.dispatchEvent(new MouseEvent("mouseenter", ev));
    return { ok: true, tier: "tier1", action: "hover", tag, x: cx, y: cy };
  }

  if (opts.action === "fill" || opts.action === "type") {
    const text = opts.value ?? "";
    const htmlEl = el as HTMLElement;
    if (natural) await glideTo(cx, cy);
    htmlEl.focus?.({ preventScroll: true });

    const setVal = (v: string) => {
      if (htmlEl.isContentEditable) {
        htmlEl.textContent = v;
        return;
      }
      const proto =
        tag === "textarea"
          ? HTMLTextAreaElement.prototype
          : tag === "select"
            ? HTMLSelectElement.prototype
            : HTMLInputElement.prototype;
      const desc = Object.getOwnPropertyDescriptor(proto, "value");
      if (desc?.set) desc.set.call(el, v);
      else (el as HTMLInputElement).value = v;
    };

    if (!natural || tag === "select") {
      setVal(text);
      el.dispatchEvent(new InputEvent("input", { bubbles: true, data: text, inputType: "insertText" }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
      return { ok: true, tier: "tier1", action: opts.action, tag, len: text.length };
    }

    // Natural per-character typing with punctuation & word thinking pauses
    let acc = opts.action === "type" ? String((el as HTMLInputElement).value || "") : "";
    let sincePause = 0;
    const chars = Array.from(text);
    for (let i = 0; i < chars.length; i++) {
      const ch = chars[i];
      const prev = i > 0 ? chars[i - 1] : "";
      acc += ch;
      el.dispatchEvent(new KeyboardEvent("keydown", { key: ch, bubbles: true }));
      setVal(acc);
      el.dispatchEvent(new InputEvent("input", { bubbles: true, data: ch, inputType: "insertText" }));
      el.dispatchEvent(new KeyboardEvent("keyup", { key: ch, bubbles: true }));
      let ms = 42 + Math.random() * 44;
      if (ch === " ") ms += 20 + Math.random() * 45;
      if (prev && /[.,!?;:\n]/.test(prev)) {
        ms += 110 + Math.random() * 220;
        sincePause = 0;
      } else if (ch === " " && sincePause >= 18 && Math.random() < 0.35) {
        ms += 130 + Math.random() * 240;
        sincePause = 0;
      } else {
        sincePause++;
      }
      await sleepMs(Math.round(ms));
    }
    el.dispatchEvent(new Event("change", { bubbles: true }));
    return { ok: true, tier: "tier1", action: opts.action, tag, len: text.length };
  }

  return { ok: false, code: "UNSUPPORTED", error: `Unsupported DOM action: ${opts.action}` };
}

/**
 * Inspects the exact DOM target of an upcoming action inside the ISOLATED world
 * (same isolated realm as `injectedSnap` / `injectedAct`, completely immune to MAIN-world
 * page script tampering) for Hard Lock classification & anti-TOCTOU.
 */
export function injectedInspectTarget(opts: {
  action: string;
  target?: string;
  coordinate?: [number, number];
  webmcpTool?: string;
  expectedGen?: number;
}): {
  origin: string;
  tag: string;
  role: string;
  label: string;
  inputType: string;
  formAction: string;
  formActionOverride?: string;
  href: string;
  isSubmit: boolean;
  inForm: boolean;
  isContentEditable?: boolean;
  autocomplete?: string;
  webmcpToolname?: string;
  truncated?: boolean;
} {
  type State = {
    gen: number;
    refs: Record<string, Element>;
    history?: Record<number, Record<string, Element>>;
  };
  const state = (window as unknown as { __tabwire_state?: State }).__tabwire_state;

  const findInShadow = (root: Document | ShadowRoot, selector: string): Element | null => {
    try {
      const direct = root.querySelector(selector);
      if (direct) return direct;
    } catch {
      return null;
    }
    const all = root.querySelectorAll("*");
    for (let i = 0; i < all.length; i++) {
      const sr = (all[i] as HTMLElement).shadowRoot;
      if (sr) {
        const hit = findInShadow(sr, selector);
        if (hit) return hit;
      }
    }
    return null;
  };

  let el: Element | null = null;
  const target = (opts.target || "").trim();
  if (opts.action === "webmcp" && opts.webmcpTool) {
    el = document.querySelector(`form[toolname="${CSS.escape(opts.webmcpTool)}"]`);
  } else if (
    opts.action === "key" ||
    ((opts.action === "type" || opts.action === "fill") && !target && !Array.isArray(opts.coordinate))
  ) {
    // Key presses and targetless type/fill act on activeElement, never an uninspected blank target
    el = document.activeElement;
    while (el && (el as HTMLElement).shadowRoot?.activeElement) {
      el = (el as HTMLElement).shadowRoot!.activeElement;
    }
  } else if (target) {
    const vm = /^@?v(\d+):(e\d+)$/i.exec(target);
    const pm = /^@?(e\d+)$/i.exec(target);
    if (vm && state) {
      const reqGen = Number.parseInt(vm[1], 10);
      const key = vm[2].toLowerCase();
      const map = state.gen === reqGen ? state.refs : state.history?.[reqGen];
      const cand = map?.[key] ?? null;
      el = cand && cand.isConnected ? cand : null;
    } else if (pm && state) {
      const key = pm[1].toLowerCase();
      const map =
        opts.expectedGen !== undefined && opts.expectedGen !== state.gen
          ? state.history?.[opts.expectedGen]
          : state.refs;
      const cand = map?.[key] ?? null;
      el = cand && cand.isConnected ? cand : null;
    } else {
      el = findInShadow(document, target);
    }
  } else if (Array.isArray(opts.coordinate) && opts.coordinate.length === 2) {
    el = document.elementFromPoint(opts.coordinate[0], opts.coordinate[1]);
    while (
      el &&
      (el as HTMLElement).shadowRoot &&
      typeof (el as HTMLElement).shadowRoot!.elementFromPoint === "function"
    ) {
      const inner = (el as HTMLElement).shadowRoot!.elementFromPoint(
        opts.coordinate[0],
        opts.coordinate[1]
      );
      if (!inner || inner === el) break;
      el = inner;
    }
  }

  const nodeTypeGetter = Object.getOwnPropertyDescriptor(Node.prototype, "nodeType")?.get;
  const tagGetter = Object.getOwnPropertyDescriptor(Element.prototype, "tagName")?.get;
  const isElement = (node: unknown): node is Element =>
    Boolean(
      node &&
        (nodeTypeGetter ? nodeTypeGetter.call(node) : (node as Node).nodeType) === 1
    );
  const safeTag = (node: unknown): string =>
    isElement(node) ? String(tagGetter ? tagGetter.call(node) : node.tagName) : "";
  const getAttr = (node: unknown, name: string): string | null =>
    isElement(node) ? Element.prototype.getAttribute.call(node, name) : null;
  const safeClosest = (node: unknown, sel: string): Element | null =>
    isElement(node) ? Element.prototype.closest.call(node, sel) : null;

  if (opts.action === "upload" && isElement(el)) {
    const rawTag = safeTag(el);
    const rawType = (getAttr(el, "type") || "").toLowerCase();
    if (rawTag !== "INPUT" || rawType !== "file") {
      const nested = Element.prototype.querySelector.call(el, 'input[type="file"]');
      if (nested) el = nested;
    }
  }

  const directIframe = Boolean(el && safeTag(el).toLowerCase() === "iframe");
  const btn = directIframe
    ? el
    : safeClosest(
        el,
        'iframe,button,a[href],input,select,textarea,[role="button"],[role="link"],[role="menuitem"],[role="checkbox"],[role="switch"],[role="option"],[role="tab"],[contenteditable="true"],[role="textbox"],form'
      ) || el;
  const isContentEditable = Boolean(
    (el && (el as HTMLElement).isContentEditable) ||
      (btn && (btn as HTMLElement).isContentEditable) ||
      (btn && getAttr(btn, "contenteditable") === "true")
  );

  const tag = btn ? safeTag(btn).toLowerCase() : "";
  const role = btn ? getAttr(btn, "role") || "" : "";
  const inputType = btn ? (getAttr(btn, "type") || "").toLowerCase() : "";
  const autocomplete = btn ? String(getAttr(btn, "autocomplete") || "") : "";
  const rawForm = btn
    ? ((btn as HTMLInputElement).form && safeTag((btn as HTMLInputElement).form) === "FORM"
        ? (btn as HTMLInputElement).form
        : null) || safeClosest(btn, "form")
    : null;
  const form = rawForm && safeTag(rawForm) === "FORM" ? (rawForm as HTMLFormElement) : null;
  const webmcpToolname = form ? String(getAttr(form, "toolname") || "").trim() : "";
  const webmcpDesc = form ? String(getAttr(form, "tooldescription") || "").trim() : "";
  const isSubmit = Boolean(
    btn &&
      ((tag === "button" && inputType !== "button" && inputType !== "reset") ||
        (tag === "input" && (inputType === "submit" || inputType === "image")) ||
        opts.action === "webmcp") &&
      (form || inputType === "submit")
  );
  let truncated = false;
  const capField = (raw: unknown, maxLen: number): string => {
    const s = String(raw || "").replace(/\s+/g, " ").trim();
    if (s.length > maxLen) {
      truncated = true;
      return s.slice(0, maxLen);
    }
    return s;
  };
  const defaultSubmitter =
    opts.action === "key" && form
      ? Element.prototype.querySelector.call(
          form,
          'button[type="submit"],button:not([type]),input[type="submit"],input[type="image"]'
        )
      : null;
  const childAlts = isElement(btn)
    ? Array.from(Element.prototype.querySelectorAll.call(btn, "img[alt],area[alt]"))
        .map((n) => getAttr(n, "alt") || "")
        .join(" ")
    : "";
  const labelledBy = btn
    ? String(getAttr(btn, "aria-labelledby") || "")
        .split(/\s+/)
        .filter(Boolean)
        .map((id) => {
          const node = document.getElementById(id);
          return node ? (node as HTMLElement).innerText || node.textContent || "" : "";
        })
        .join(" ")
    : "";
  // Visible text + alt attributes come first so long aria-label/title filler cannot truncate destructive text.
  const parts = btn
    ? [
        (btn as HTMLElement).innerText,
        btn.textContent,
        getAttr(btn, "alt"),
        childAlts,
        labelledBy,
        getAttr(btn, "aria-label"),
        getAttr(btn, "title"),
        getAttr(btn, "value"),
        getAttr(btn, "placeholder"),
        getAttr(btn, "name"),
        webmcpDesc,
        defaultSubmitter
          ? (defaultSubmitter as HTMLElement).innerText ||
            defaultSubmitter.textContent ||
            getAttr(defaultSubmitter, "value") ||
            getAttr(defaultSubmitter, "aria-label")
          : "",
      ]
        .filter((s): s is string => typeof s === "string" && s.trim().length > 0)
        .map((s) => s.replace(/\s+/g, " ").trim())
        .filter(Boolean)
    : [];
  const labelJoined = Array.from(new Set(parts)).join(" ");
  const rawFormAction = form
    ? typeof getAttr(form, "action") === "string"
      ? getAttr(form, "action") || ""
      : typeof form.action === "string"
        ? form.action
        : ""
    : "";
  const rawFormActionOverride =
    (btn ? getAttr(btn, "formaction") || "" : "") ||
    (defaultSubmitter ? getAttr(defaultSubmitter, "formaction") || "" : "");
  const rawHref = btn ? String(getAttr(btn, "href") || "") : "";

  return {
    origin: location.origin || location.href,
    tag,
    role,
    label: capField(labelJoined, 1024),
    inputType,
    formAction: capField(rawFormAction, 1024),
    formActionOverride: capField(rawFormActionOverride, 1024),
    href: capField(rawHref, 1024),
    isSubmit,
    inForm: Boolean(form),
    isContentEditable,
    autocomplete: capField(autocomplete, 128),
    webmcpToolname: capField(webmcpToolname, 128),
    truncated,
  };
}

/**
 * Tags a file input for Tier-2 CDP `DOM.setFileInputFiles` OR directly injects files
 * via `DataTransfer` (cross-browser fallback for Firefox / Zen / Gecko).
 */
export function injectedPrepareUpload(opts: {
  target: string;
  marker: string;
  filePayloads?: UploadPayloadFile[];
}): { ok: boolean; code?: string; error?: string; selector?: string; method?: string; count?: number } {
  type State = {
    gen: number;
    refs: Record<string, Element>;
    history?: Record<number, Record<string, Element>>;
  };
  const state = (window as unknown as { __tabwire_state?: State }).__tabwire_state;
  const target = opts.target.trim();

  let el: Element | null = null;
  const verMatch = /^@?v(\d+):(e\d+)$/i.exec(target);
  const plainMatch = /^@?(e\d+)$/i.exec(target);

  if (verMatch) {
    const reqGen = Number.parseInt(verMatch[1], 10);
    if (!state || state.gen !== reqGen) {
      return { ok: false, code: "STALE_REF", error: `Stale ref ${target}` };
    }
    el = state.refs[verMatch[2].toLowerCase()] ?? null;
  } else if (plainMatch) {
    el = state?.refs[plainMatch[1].toLowerCase()] ?? null;
  } else {
    el = document.querySelector(target);
  }

  if (!el) {
    return { ok: false, code: "NOT_FOUND", error: `Upload target not found: ${target}` };
  }
  if (el.tagName !== "INPUT" || (el as HTMLInputElement).type.toLowerCase() !== "file") {
    const nested = el.querySelector?.('input[type="file"]');
    if (nested) el = nested;
  }
  if (!el || el.tagName !== "INPUT" || (el as HTMLInputElement).type.toLowerCase() !== "file") {
    return { ok: false, code: "NOT_FILE_INPUT", error: `Target is not a file input: ${target}` };
  }

  const input = el as HTMLInputElement;

  // Cross-browser Gecko / Tier-1 DataTransfer path when file bytes are provided
  if (opts.filePayloads && opts.filePayloads.length > 0) {
    const dt = new DataTransfer();
    for (const f of opts.filePayloads) {
      const bin = atob(f.base64);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      dt.items.add(new File([bytes], f.name, { type: f.mime || "application/octet-stream" }));
    }
    input.files = dt.files;
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
    return { ok: true, method: "datatransfer", count: dt.files.length };
  }

  input.setAttribute("data-tabwire-upload", opts.marker);
  return {
    ok: true,
    method: "cdp_marker",
    selector: `input[data-tabwire-upload="${opts.marker}"]`,
  };
}

/** Fast bounded plain-text extractor (never polluted by Tabwire indicator). */
export function injectedReadText(opts: { maxChars: number; offset: number }): {
  text: string;
  total: number;
  truncated: boolean;
  nextOffset: number;
} {
  const full = (document.body?.innerText || "").trim();
  const slice = full.slice(opts.offset, opts.offset + opts.maxChars);
  const truncated = full.length > opts.offset + opts.maxChars;
  return {
    text: slice,
    total: full.length,
    truncated,
    nextOffset: opts.offset + slice.length,
  };
}

/** Instant non-blocking predicate probe for server-side wait loops (immune to background timer throttling). */
export function injectedProbeCondition(opts: {
  kind: "selector" | "text" | "url";
  value: string;
}): { matched: boolean; currentUrl?: string } {
  if (opts.kind === "url") {
    return { matched: location.href.includes(opts.value), currentUrl: location.href };
  }
  if (opts.kind === "text") {
    const body = document.body?.innerText || "";
    return { matched: body.includes(opts.value) };
  }
  const v = opts.value.trim();
  const state = (window as unknown as { __tabwire_state?: { refs: Record<string, Element> } })
    .__tabwire_state;
  const refMatch = /^@?(?:v\d+:)?(e\d+)$/i.exec(v);
  if (refMatch) {
    const el = state?.refs[refMatch[1].toLowerCase()];
    return { matched: Boolean(el && el.isConnected) };
  }
  try {
    return { matched: Boolean(document.querySelector(v)) };
  } catch {
    return { matched: false };
  }
}

/**
 * Lightweight MAIN-world console/fetch ring buffer (used for Gecko or debugger-free debug).
 * Installed lazily only when `debug.read` is requested without CDP.
 */
export function injectedTier1Debug(opts: {
  kind: "console" | "network";
  onlyErrors: boolean;
  pattern?: string;
  limit: number;
}): { installed: boolean; entries: unknown[] } {
  type LogStore = {
    installed: boolean;
    console: Array<{ ts: number; level: string; text: string }>;
    network: Array<{ ts: number; method: string; url: string; status: number; ms: number }>;
  };
  const w = window as unknown as { __tabwire_dbg__?: LogStore };
  if (!w.__tabwire_dbg__) {
    const store: LogStore = { installed: true, console: [], network: [] };
    w.__tabwire_dbg__ = store;
    const cap = 200;
    const pushConsole = (level: string, args: unknown[]) => {
      const text = args
        .map((a) => {
          if (typeof a === "string") return a;
          try {
            return JSON.stringify(a);
          } catch {
            return String(a);
          }
        })
        .join(" ")
        .slice(0, 500);
      store.console.push({ ts: Date.now(), level, text });
      if (store.console.length > cap) store.console.shift();
    };
    for (const lvl of ["log", "info", "warn", "error"] as const) {
      const orig = console[lvl].bind(console);
      console[lvl] = (...args: unknown[]) => {
        pushConsole(lvl, args);
        orig(...args);
      };
    }
    const origFetch = window.fetch.bind(window);
    window.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
      const t0 = performance.now();
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const method = init?.method || "GET";
      try {
        const resp = await origFetch(input, init);
        store.network.push({
          ts: Date.now(),
          method,
          url: url.slice(0, 300),
          status: resp.status,
          ms: Math.round(performance.now() - t0),
        });
        if (store.network.length > cap) store.network.shift();
        return resp;
      } catch (e) {
        store.network.push({
          ts: Date.now(),
          method,
          url: url.slice(0, 300),
          status: 0,
          ms: Math.round(performance.now() - t0),
        });
        if (store.network.length > cap) store.network.shift();
        throw e;
      }
    };
  }

  const store = w.__tabwire_dbg__;
  const pat = opts.pattern ? opts.pattern.toLowerCase() : "";
  if (opts.kind === "console") {
    const filtered = store.console
      .filter((e) => (!opts.onlyErrors || e.level === "error" || e.level === "warn"))
      .filter((e) => (!pat || e.text.toLowerCase().includes(pat)))
      .slice(-opts.limit);
    return { installed: true, entries: filtered };
  }
  const filtered = store.network
    .filter((e) => (!pat || e.url.toLowerCase().includes(pat)))
    .slice(-opts.limit);
  return { installed: true, entries: filtered };
}

export interface ExtractSecretResult {
  ok: boolean;
  code?: string;
  error?: string;
  value?: string;
  tag?: string;
  isButton?: boolean;
  origin?: string;
}

/**
 * Extracts the full untruncated value of a strictly latest-generation `@vN:eK` ref
 * inside the ISOLATED world with TOCTOU digest verification. Never interpolates
 * element text into error messages.
 */
export function injectedExtractSecret(opts: {
  target: string;
  expectedGen: number;
}): ExtractSecretResult {
  const digestStr = (s: string): string => {
    let h1 = 0x811c9dc5;
    let h2 = 0x9e3779b1;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
      h2 = Math.imul(h2 ^ ((c + i) & 0xff), 0x85ebca6b) >>> 0;
    }
    return h1.toString(16).padStart(8, "0") + h2.toString(16).padStart(8, "0");
  };

  type TabwireState = {
    gen: number;
    refs: Record<string, Element>;
    digests?: Record<string, string>;
  };
  const win = window as unknown as { __tabwire_state?: TabwireState };
  const state = win.__tabwire_state;
  const m = /^@?v(\d+):(e\d+)$/i.exec((opts.target || "").trim());
  if (!m) {
    return { ok: false, code: "INVALID_BLIND_REF", error: "Exact @vN:eK ref required" };
  }
  const reqGen = Number.parseInt(m[1], 10);
  const key = m[2].toLowerCase();
  if (!state || state.gen !== reqGen || state.gen !== opts.expectedGen) {
    return {
      ok: false,
      code: "STALE_REF",
      error: `Ref must match latest snapshot generation v${state?.gen ?? 0}`,
    };
  }
  const el = state.refs[key];
  if (!el || !el.isConnected) {
    return { ok: false, code: "NOT_FOUND", error: "Target ref is no longer connected" };
  }
  const tag = el.tagName.toLowerCase();
  const role = (el.getAttribute("role") || "").toLowerCase();
  const isButton = tag === "button" || role === "button" || (tag === "input" && ["button", "submit"].includes((el.getAttribute("type") || "").toLowerCase()));
  let raw = "";
  if (tag === "input" || tag === "textarea" || tag === "select") {
    raw = String((el as HTMLInputElement).value || "").trim();
  } else {
    raw = (el.textContent || "").trim();
  }
  if (!isButton && state.digests && state.digests[key]) {
    const currDigest = digestStr(raw);
    if (currDigest !== state.digests[key]) {
      return {
        ok: false,
        code: "BLIND_TOCTOU_MISMATCH",
        error: "Element content changed since snapshot; re-snap and verify before storing",
      };
    }
  }
  return {
    ok: true,
    value: raw,
    tag,
    isButton,
    origin: location.origin,
  };
}
