// Tier-2 Lazy Auto-Detaching `chrome.debugger` Manager (Chromium-only, Apache-2.0).
// Never attaches eagerly — only attaches for operations that genuinely require CDP
// (DOM.setFileInputFiles, trusted OS input, background-tab/full-page screenshots,
// CSP-restricted eval, or console/network debugging) and auto-detaches when idle.
import type { WebExtApi } from "../webext";
import {
  bezierMousePath,
  naturalKeystrokePlan,
  realisticScrollPlan,
  sleep,
} from "../core/motion";

interface TabDebugSession {
  attached: boolean;
  detachTimer: ReturnType<typeof setTimeout> | null;
  debugEnabled: boolean;
  cursorX: number;
  cursorY: number;
  consoleLogs: Array<{ ts: number; level: string; text: string }>;
  networkLogs: Array<{ ts: number; method: string; url: string; status: number }>;
  pendingReq: Map<string, { method: string; url: string }>;
}

const MAX_LOG_CAP = 250;
const IDLE_DETACH_MS = 15_000;

export class LazyCdpManager {
  private readonly api: WebExtApi;
  private readonly sessions = new Map<number, TabDebugSession>();

  constructor(api: WebExtApi) {
    this.api = api;
    if (this.api.debugger) {
      this.api.debugger.onDetach.addListener((src) => {
        if (typeof src.tabId === "number") {
          this.clearSession(src.tabId);
        }
      });
      this.api.debugger.onEvent.addListener((src, method, params) => {
        if (typeof src.tabId !== "number" || !params) return;
        const s = this.sessions.get(src.tabId);
        if (!s) return;
        this.onCdpEvent(s, method, params);
      });
    }
    this.api.tabs.onRemoved.addListener((tabId) => {
      this.clearSession(tabId);
    });
  }

  get available(): boolean {
    return Boolean(this.api.debugger);
  }

  private getOrCreate(tabId: number): TabDebugSession {
    let s = this.sessions.get(tabId);
    if (!s) {
      s = {
        attached: false,
        detachTimer: null,
        debugEnabled: false,
        cursorX: 120,
        cursorY: 120,
        consoleLogs: [],
        networkLogs: [],
        pendingReq: new Map(),
      };
      this.sessions.set(tabId, s);
    }
    return s;
  }

  private clearSession(tabId: number): void {
    const s = this.sessions.get(tabId);
    if (!s) return;
    if (s.detachTimer !== null) clearTimeout(s.detachTimer);
    this.sessions.delete(tabId);
  }

  private scheduleDetach(tabId: number, delayMs: number): void {
    const s = this.sessions.get(tabId);
    if (!s) return;
    if (s.detachTimer !== null) clearTimeout(s.detachTimer);
    s.detachTimer = setTimeout(() => {
      void this.detach(tabId);
    }, delayMs);
  }

  async attach(tabId: number): Promise<void> {
    if (!this.api.debugger) {
      throw new Error("chrome.debugger is not available on this browser engine");
    }
    const s = this.getOrCreate(tabId);
    if (s.detachTimer !== null) {
      clearTimeout(s.detachTimer);
      s.detachTimer = null;
    }
    if (s.attached) return;
    try {
      await this.api.debugger.attach({ tabId }, "1.3");
      s.attached = true;
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      if (/already attached/i.test(msg)) {
        s.attached = true;
      } else {
        throw e;
      }
    }
  }

  async detach(tabId: number): Promise<void> {
    const s = this.sessions.get(tabId);
    if (!s) return;
    if (s.detachTimer !== null) {
      clearTimeout(s.detachTimer);
      s.detachTimer = null;
    }
    if (!s.attached || !this.api.debugger) {
      this.sessions.delete(tabId);
      return;
    }
    s.attached = false;
    try {
      await this.api.debugger.detach({ tabId });
    } catch {
      // Tab may already be closed or detached
    }
    this.sessions.delete(tabId);
  }

  async send(tabId: number, method: string, params?: Record<string, unknown>): Promise<Record<string, unknown>> {
    if (!this.api.debugger) {
      throw new Error("chrome.debugger unavailable");
    }
    await this.attach(tabId);
    const res = await this.api.debugger.sendCommand({ tabId }, method, params ?? {});
    return (res as Record<string, unknown>) ?? {};
  }

  /** Attaches, sets file input via DOM.setFileInputFiles, and detaches immediately (zero lingering banner). */
  async uploadFiles(tabId: number, cssSelector: string, files: string[]): Promise<void> {
    const keepDebug = this.sessions.get(tabId)?.debugEnabled ?? false;
    try {
      const doc = await this.send(tabId, "DOM.getDocument", { depth: 1, pierce: true });
      const rootId = (doc.root as { nodeId?: number } | undefined)?.nodeId;
      if (!rootId) throw new Error("CDP DOM.getDocument missing root nodeId");
      const q = await this.send(tabId, "DOM.querySelector", { nodeId: rootId, selector: cssSelector });
      const nodeId = typeof q.nodeId === "number" ? q.nodeId : 0;
      if (!nodeId) throw new Error(`CDP DOM.querySelector did not find: ${cssSelector}`);
      await this.send(tabId, "DOM.setFileInputFiles", { nodeId, files });
    } finally {
      if (!keepDebug) {
        await this.detach(tabId);
      } else {
        this.scheduleDetach(tabId, IDLE_DETACH_MS);
      }
    }
  }

  /** Captures JPEG via Page.captureScreenshot (works on background tabs and fullPage) then detaches cleanly. */
  async captureScreenshot(tabId: number, quality: number, fullPage: boolean): Promise<string> {
    const keepDebug = this.sessions.get(tabId)?.debugEnabled ?? false;
    try {
      const res = await this.send(tabId, "Page.captureScreenshot", {
        format: "jpeg",
        quality: Math.max(40, Math.min(95, quality)),
        captureBeyondViewport: fullPage,
      });
      const data = typeof res.data === "string" ? res.data : "";
      if (!data) throw new Error("CDP screenshot returned empty data");
      return data;
    } finally {
      if (!keepDebug) {
        await this.detach(tabId);
      } else {
        this.scheduleDetach(tabId, IDLE_DETACH_MS);
      }
    }
  }

  /** Evaluates JS via CDP Runtime.evaluate (bypasses strict page CSP) then auto-detaches cleanly. */
  async evalBypassCsp(tabId: number, expression: string, awaitPromise: boolean): Promise<unknown> {
    const keepDebug = this.sessions.get(tabId)?.debugEnabled ?? false;
    try {
      const res = await this.send(tabId, "Runtime.evaluate", {
        expression,
        returnByValue: true,
        awaitPromise,
        userGesture: true,
      });
      const exc = res.exceptionDetails as
        | { exception?: { description?: string }; text?: string }
        | undefined;
      if (exc) {
        throw new Error(exc.exception?.description || exc.text || "CDP Runtime.evaluate exception");
      }
      return (res.result as { value?: unknown } | undefined)?.value;
    } finally {
      if (!keepDebug) {
        await this.detach(tabId);
      } else {
        this.scheduleDetach(tabId, IDLE_DETACH_MS);
      }
    }
  }

  /**
   * Dispatches hardware-trusted (`isTrusted = true`) mouse/key/wheel input via CDP.
   * When `natural: true`, executes Cubic Bézier cursor trajectory, natural typing cadence
   * with thinking pauses, and realistic momentum scroll physics.
   */
  async dispatchTrustedInput(
    tabId: number,
    action: string,
    opts: {
      x?: number;
      y?: number;
      text?: string;
      key?: string;
      natural?: boolean;
      direction?: string;
      amount?: number;
      beforePress?: () => Promise<void>;
    }
  ): Promise<string> {
    const s = this.getOrCreate(tabId);
    const natural = Boolean(opts.natural);
    try {
      if (action === "click" || action === "dblclick" || action === "hover") {
        if (
          (action === "click" || action === "dblclick") &&
          (!Number.isFinite(opts.x) || !Number.isFinite(opts.y))
        ) {
          throw new Error(`INVALID_ACTION: trusted ${action} requires explicit finite x,y coordinates`);
        }
        const x = opts.x ?? s.cursorX;
        const y = opts.y ?? s.cursorY;
        if (natural) {
          const path = bezierMousePath(s.cursorX, s.cursorY, x, y);
          for (const pt of path) {
            await this.send(tabId, "Input.dispatchMouseEvent", {
              type: "mouseMoved",
              x: pt.x,
              y: pt.y,
            });
            await sleep(pt.delayMs);
          }
          await sleep(35 + Math.round(Math.random() * 55));
        } else {
          await this.send(tabId, "Input.dispatchMouseEvent", { type: "mouseMoved", x, y });
        }
        s.cursorX = x;
        s.cursorY = y;

        if (action !== "hover") {
          if (opts.beforePress) {
            await opts.beforePress();
          }
          const clickCount = action === "dblclick" ? 2 : 1;
          await this.send(tabId, "Input.dispatchMouseEvent", {
            type: "mousePressed",
            x,
            y,
            button: "left",
            clickCount,
          });
          if (natural) await sleep(42 + Math.round(Math.random() * 48));
          await this.send(tabId, "Input.dispatchMouseEvent", {
            type: "mouseReleased",
            x,
            y,
            button: "left",
            clickCount,
          });
        }
        return `${natural ? "natural " : "trusted "}${action} @(${Math.round(x)},${Math.round(y)})`;
      }
      if ((action === "type" || action === "fill") && opts.text !== undefined) {
        if (opts.x !== undefined && opts.y !== undefined) {
          await this.dispatchTrustedInput(tabId, "click", {
            x: opts.x,
            y: opts.y,
            natural,
          });
        }
        if (action === "fill") {
          // Select-all + Backspace via CDP so existing input/textarea/contenteditable content is cleared
          await this.send(tabId, "Input.dispatchKeyEvent", {
            type: "keyDown",
            key: "a",
            code: "KeyA",
            windowsVirtualKeyCode: 65,
            modifiers: 4,
            commands: ["selectAll"],
          });
          await this.send(tabId, "Input.dispatchKeyEvent", {
            type: "keyUp",
            key: "a",
            code: "KeyA",
            windowsVirtualKeyCode: 65,
            modifiers: 4,
          });
          await this.send(tabId, "Input.dispatchKeyEvent", {
            type: "keyDown",
            key: "Backspace",
            code: "Backspace",
            windowsVirtualKeyCode: 8,
          });
          await this.send(tabId, "Input.dispatchKeyEvent", {
            type: "keyUp",
            key: "Backspace",
            code: "Backspace",
            windowsVirtualKeyCode: 8,
          });
        }
        if (opts.text.length === 0) {
          return `${natural ? "natural " : "trusted "}${action} cleared (0 chars)`;
        }
        if (natural) {
          const plan = naturalKeystrokePlan(opts.text);
          for (const step of plan) {
            await this.send(tabId, "Input.insertText", { text: step.ch });
            await sleep(step.delayMs);
          }
          return `natural ${action === "fill" ? "filled" : "typed"} ${opts.text.length} chars (${plan.length} steps)`;
        }
        await this.send(tabId, "Input.insertText", { text: opts.text });
        return `trusted ${action === "fill" ? "filled" : "typed"} ${opts.text.length} chars`;
      }
      if (action === "scroll") {
        const amt = (opts.amount ?? 4) * 120;
        const dir = opts.direction || "down";
        const dx = dir === "left" ? -amt : dir === "right" ? amt : 0;
        const dy = dir === "up" ? -amt : dir === "down" ? amt : 0;
        const x = opts.x ?? s.cursorX;
        const y = opts.y ?? s.cursorY;
        const steps = natural ? realisticScrollPlan(dx, dy) : [{ dx, dy, delayMs: 0 }];
        for (const st of steps) {
          await this.send(tabId, "Input.dispatchMouseEvent", {
            type: "mouseWheel",
            x,
            y,
            deltaX: st.dx,
            deltaY: st.dy,
          });
          if (st.delayMs > 0) await sleep(st.delayMs);
        }
        return `${natural ? "natural " : ""}scrolled ${dir} (${dx},${dy}) in ${steps.length} step(s)`;
      }
      if (action === "key" && opts.key) {
        const keyMap: Record<string, string> = { Return: "Enter", Space: " ", Esc: "Escape" };
        const norm = keyMap[opts.key] || opts.key;
        await this.send(tabId, "Input.dispatchKeyEvent", { type: "keyDown", key: norm });
        if (natural) await sleep(35 + Math.round(Math.random() * 45));
        await this.send(tabId, "Input.dispatchKeyEvent", { type: "keyUp", key: norm });
        return `${natural ? "natural " : "trusted "}key ${norm}`;
      }
      throw new Error(`Unsupported trusted input action: ${action}`);
    } finally {
      this.scheduleDetach(tabId, IDLE_DETACH_MS);
    }
  }

  /** Enables Runtime + Network event capture on tab and returns filtered buffered entries. */
  async readDebug(
    tabId: number,
    kind: "console" | "network",
    onlyErrors: boolean,
    pattern: string,
    limit: number
  ): Promise<unknown[]> {
    const s = this.getOrCreate(tabId);
    await this.attach(tabId);
    if (!s.debugEnabled) {
      await this.send(tabId, "Runtime.enable");
      await this.send(tabId, "Network.enable");
      s.debugEnabled = true;
    }
    this.scheduleDetach(tabId, 60_000);

    const pat = pattern.toLowerCase();
    if (kind === "console") {
      return s.consoleLogs
        .filter((e) => !onlyErrors || e.level === "error" || e.level === "warning")
        .filter((e) => !pat || e.text.toLowerCase().includes(pat))
        .slice(-limit);
    }
    return s.networkLogs
      .filter((e) => !pat || e.url.toLowerCase().includes(pat))
      .slice(-limit);
  }

  private onCdpEvent(s: TabDebugSession, method: string, params: Record<string, unknown>): void {
    if (method === "Runtime.consoleAPICalled") {
      const level = String(params.type || "log");
      const args = Array.isArray(params.args) ? params.args : [];
      const text = args
        .map((a: Record<string, unknown>) =>
          typeof a.value === "string"
            ? a.value
            : a.value !== undefined
              ? JSON.stringify(a.value)
              : String(a.description ?? a.type ?? "")
        )
        .join(" ")
        .slice(0, 500);
      s.consoleLogs.push({ ts: Date.now(), level, text });
      if (s.consoleLogs.length > MAX_LOG_CAP) s.consoleLogs.shift();
    } else if (method === "Runtime.exceptionThrown") {
      const det = params.exceptionDetails as
        | { text?: string; exception?: { description?: string } }
        | undefined;
      const text = (det?.exception?.description || det?.text || "Uncaught exception").slice(0, 500);
      s.consoleLogs.push({ ts: Date.now(), level: "error", text });
      if (s.consoleLogs.length > MAX_LOG_CAP) s.consoleLogs.shift();
    } else if (method === "Network.requestWillBeSent") {
      const reqId = String(params.requestId || "");
      const req = params.request as { method?: string; url?: string } | undefined;
      if (reqId && req?.url) {
        s.pendingReq.set(reqId, { method: req.method || "GET", url: req.url.slice(0, 300) });
      }
    } else if (method === "Network.responseReceived") {
      const reqId = String(params.requestId || "");
      const resp = params.response as { status?: number; url?: string } | undefined;
      const prev = s.pendingReq.get(reqId);
      s.pendingReq.delete(reqId);
      s.networkLogs.push({
        ts: Date.now(),
        method: prev?.method || "GET",
        url: (resp?.url || prev?.url || "").slice(0, 300),
        status: Number(resp?.status ?? 0),
      });
      if (s.networkLogs.length > MAX_LOG_CAP) s.networkLogs.shift();
    }
  }
}
