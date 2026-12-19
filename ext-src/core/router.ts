// Tabwire Cross-Browser Command Router (Chromium + Gecko/Firefox/Zen, Apache-2.0).
import type { WebExtApi, WebExtPort, WebExtTab } from "../webext";
import {
  DEFAULT_SETTINGS,
  buildAuditEntry,
  type AuditEntry,
  type ExtensionSettings,
  type HostHelloEvent,
  type IndicatorStyle,
  type WireRequest,
  type WireResponse,
} from "./protocol";
import {
  detectBrowserName,
  detectEngine,
  extractHostname,
  getApi,
  isDomainMuted,
} from "./browser-api";
import { injectedIndicatorUpdater } from "./indicator";
import { AgentTabManager } from "./agent-tabs";
import { RISK_POLICY, isPaymentOrSecurityUrl } from "./risk-policy";
import {
  injectedAct,
  injectedExtractSecret,
  injectedInspectTarget,
  injectedPrepareUpload,
  injectedProbeCondition,
  injectedReadText,
  injectedSnap,
  injectedTier1Debug,
  type UploadPayloadFile,
} from "./dom-engine";
import {
  HardLockManager,
  classifyActionRisk,
  classifyEvalRisk,
  classifyUploadRisk,
  computeActionDigest,
  computeHostGrantDigest,
  extractOrigin,
  fingerprintsMatch,
  isAllowedNavigationUrl,
  isExtensionHostGrantEligible,
  isProtectedBrowserUrl,
  isValidExtensionPageSender,
  parseHardLockPolicy,
  parseHostGrantProof,
  type TargetFingerprint,
} from "./approval";
import { LazyCdpManager } from "../chromium/cdp-lazy";

const NATIVE_HOST_NAME = "com.tabwire.bridge";
export const SETTINGS_KEY = "tabwire_settings";
// Read-fallback for pre-rename extension installs so paused/muted state is never lost.
export const LEGACY_SETTINGS_KEY = "tabwire_v2_settings";
const KEEPALIVE_ALARM = "tabwire_keepalive";

function normalizeSettings(raw: Partial<ExtensionSettings>): ExtensionSettings {
  return {
    paused: Boolean(raw.paused),
    mutedDomains: Array.isArray(raw.mutedDomains)
      ? raw.mutedDomains.filter((x): x is string => typeof x === "string")
      : [],
    indicatorStyle:
      raw.indicatorStyle === "pill" || raw.indicatorStyle === "badge"
        ? raw.indicatorStyle
        : "frame+pill",
  };
}

export async function loadExtensionSettings(
  storage: WebExtApi["storage"]["local"],
  fallback: ExtensionSettings = DEFAULT_SETTINGS
): Promise<ExtensionSettings> {
  try {
    const stored = await storage.get([SETTINGS_KEY, LEGACY_SETTINGS_KEY]);
    const current = stored[SETTINGS_KEY] as Partial<ExtensionSettings> | undefined;
    if (current && typeof current === "object") {
      return normalizeSettings(current);
    }
    const legacy = stored[LEGACY_SETTINGS_KEY] as Partial<ExtensionSettings> | undefined;
    if (legacy && typeof legacy === "object") {
      const migrated = normalizeSettings(legacy);
      try {
        await storage.set({ [SETTINGS_KEY]: migrated });
        await storage.remove?.(LEGACY_SETTINGS_KEY);
      } catch {
        // Keep migrated settings in memory even if persistence/cleanup fails
      }
      return migrated;
    }
  } catch {
    // Fallback to previous/default settings
  }
  return { ...fallback, mutedDomains: [...fallback.mutedDomains] };
}

export function startTabwireRouter(): void {
  const api = getApi();
  const engine = detectEngine(api);
  const browserName = detectBrowserName(engine);
  const cdp = new LazyCdpManager(api);
  const hardLock = new HardLockManager(api);
  const agentTabs = new AgentTabManager(api);

  let port: WebExtPort | null = null;
  let reconnectDelayMs = 800;
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  let settings: ExtensionSettings = {
    ...DEFAULT_SETTINGS,
    mutedDomains: [...DEFAULT_SETTINGS.mutedDomains],
  };
  let activeOps = 0;
  const tabGens = new Map<number, number>();
  let lastActiveTabId: number | null = null;
  let lastCapTs = 0;
  const auditFeed: AuditEntry[] = [];
  const MAX_AUDIT_ENTRIES = 20;

  function recordAudit(entry: AuditEntry | null): void {
    if (!entry) return;
    auditFeed.unshift(entry);
    if (auditFeed.length > MAX_AUDIT_ENTRIES) {
      auditFeed.length = MAX_AUDIT_ENTRIES;
    }
  }

  async function loadSettings(): Promise<void> {
    settings = await loadExtensionSettings(api.storage.local, settings);
    await refreshBadge();
  }

  async function saveSettings(patch: Partial<ExtensionSettings>): Promise<ExtensionSettings> {
    settings = { ...settings, ...patch };
    await api.storage.local.set({ [SETTINGS_KEY]: settings });
    await refreshBadge();
    return settings;
  }

  async function refreshBadge(tier2 = false): Promise<void> {
    void agentTabs.syncGroupAppearance({
      paused: settings.paused,
      cdpActive: tier2,
      activeOps,
    });
    if (!api.action) return;
    try {
      if (settings.paused) {
        await api.action.setBadgeText({ text: "OFF" });
        await api.action.setBadgeBackgroundColor({ color: "#EF4444" });
      } else if (activeOps > 0) {
        await api.action.setBadgeText({ text: tier2 ? "CDP" : "LIVE" });
        await api.action.setBadgeBackgroundColor({ color: tier2 ? "#F59E0B" : "#0EA5E9" });
      } else if (port) {
        const owned = agentTabs.count();
        if (owned > 0) {
          await api.action.setBadgeText({ text: String(owned) });
          await api.action.setBadgeBackgroundColor({ color: "#0284C7" });
        } else {
          await api.action.setBadgeText({ text: "" });
        }
      } else {
        await api.action.setBadgeText({ text: "…" });
        await api.action.setBadgeBackgroundColor({ color: "#64748B" });
      }
    } catch {
      // Ignore badge update races
    }
  }

  // Default to ISOLATED world so window.__tabwire_state & DOM inspection are completely
  // shielded from hostile MAIN-world page scripts; MAIN is opt-in only for eval/debug/modelContext.
  async function execInTab<T>(
    tabId: number,
    func: (...args: any[]) => T,
    args: unknown[],
    world: "MAIN" | "ISOLATED" = "ISOLATED"
  ): Promise<T> {
    try {
      const res = await api.scripting.executeScript({
        target: { tabId },
        func,
        args,
        world,
      });
      return res[0]?.result as T;
    } catch (err) {
      // Graceful fallback for Gecko forks that omit `world` option
      if (world === "MAIN" && engine === "gecko") {
        const res = await api.scripting.executeScript({
          target: { tabId },
          func,
          args,
        });
        return res[0]?.result as T;
      }
      throw err;
    }
  }

  async function updateIndicator(
    tabId: number,
    mode: "active" | "cdp" | "idle" | "hide",
    label: string,
    idleMs = 8000
  ): Promise<void> {
    const owned = agentTabs.isOwned(tabId);
    if (settings.indicatorStyle === "badge" && mode !== "hide" && !owned) return;
    try {
      await execInTab(
        tabId,
        injectedIndicatorUpdater,
        [{ mode, label, style: settings.indicatorStyle, idleMs, owned }],
        "ISOLATED"
      );
    } catch {
      // Non-injectable internal pages (about:*, chrome://*, brave://*) safely ignored
    }
  }

  async function createBackgroundAgentTab(url?: string, active = false): Promise<WebExtTab> {
    let tab: WebExtTab;
    try {
      tab = await api.tabs.create({ url, active });
    } catch {
      if (!api.windows?.create) throw new Error("No current window to create tab");
      const win = await api.windows.create({ url: url ?? "about:blank", focused: active });
      const created = win.tabs?.[0] ?? (await api.tabs.query({}))[0];
      if (!created) throw new Error("Window created without a tab");
      tab = created;
    }
    await agentTabs.adoptTabs([tab]);
    if (typeof tab.id === "number") {
      lastActiveTabId = tab.id;
    }
    void refreshBadge(false);
    return tab;
  }

  async function resolveTab(
    rawTabId: unknown,
    opts?: { preferOwned?: boolean }
  ): Promise<WebExtTab> {
    if (typeof rawTabId === "number" && rawTabId > 0) {
      const t = await api.tabs.get(rawTabId);
      lastActiveTabId = t.id ?? rawTabId;
      return t;
    }
    if (typeof rawTabId === "string" && /^\d+$/.test(rawTabId)) {
      const id = Number.parseInt(rawTabId, 10);
      const t = await api.tabs.get(id);
      lastActiveTabId = t.id ?? id;
      return t;
    }
    if (opts?.preferOwned) {
      if (lastActiveTabId !== null && agentTabs.isOwned(lastActiveTabId)) {
        try {
          return await api.tabs.get(lastActiveTabId);
        } catch {
          lastActiveTabId = null;
        }
      }
      const ownedIds = agentTabs.listOwnedIds();
      for (let i = ownedIds.length - 1; i >= 0; i--) {
        try {
          const t = await api.tabs.get(ownedIds[i]);
          lastActiveTabId = t.id ?? ownedIds[i];
          return t;
        } catch {
          agentTabs.onTabRemoved(ownedIds[i]);
        }
      }
      return createBackgroundAgentTab("about:blank", false);
    }
    if (lastActiveTabId !== null) {
      try {
        return await api.tabs.get(lastActiveTabId);
      } catch {
        lastActiveTabId = null;
      }
    }
    const active = await api.tabs.query({ active: true, currentWindow: true });
    if (active[0]?.id) {
      lastActiveTabId = active[0].id;
      return active[0];
    }
    const all = await api.tabs.query({});
    const first = all.find((t) => typeof t.id === "number");
    if (first?.id) {
      lastActiveTabId = first.id;
      return first;
    }
    return createBackgroundAgentTab("about:blank", false);
  }

  function assertAllowed(tab: WebExtTab, tool: string): void {
    if (settings.paused && tool !== "ping" && tool !== "tabs.list") {
      throw new Error("AGENT_PAUSED_BY_USER: Tabwire is paused from the browser pill/popup.");
    }
    if (tab.url && isDomainMuted(tab.url, settings.mutedDomains) && tool !== "tabs.list") {
      throw new Error(`DOMAIN_MUTED_BY_USER: Tabwire is muted on ${tab.url}`);
    }
  }

  async function waitForTabLoad(
    tabId: number,
    wait: string,
    prevUrl: string,
    targetUrl: string,
    timeoutMs = 15_000
  ): Promise<WebExtTab> {
    if (wait === "none") {
      return api.tabs.get(tabId);
    }
    const targetPrefix = targetUrl.split("#")[0];
    await new Promise<void>((resolve) => {
      let done = false;
      let sawLoading = false;
      const finish = () => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        api.tabs.onUpdated.removeListener(onUpd);
        resolve();
      };
      const isReady = (t: WebExtTab) => {
        if (t.status !== "complete") return false;
        const cur = t.url || "";
        if (!cur || cur === "about:blank") return targetPrefix === "about:blank";
        if (sawLoading) return true;
        if (cur !== prevUrl) return true;
        return cur.startsWith(targetPrefix);
      };
      const onUpd = (id: number, info: { status?: string; url?: string }) => {
        if (id !== tabId) return;
        if (info.status === "loading") sawLoading = true;
        if (info.status === "complete") {
          void api.tabs
            .get(tabId)
            .then((t) => {
              if (isReady(t)) finish();
            })
            .catch(finish);
        }
      };
      api.tabs.onUpdated.addListener(onUpd);
      const timer = setTimeout(finish, timeoutMs);
      setTimeout(() => {
        if (done) return;
        void api.tabs
          .get(tabId)
          .then((t) => {
            if (isReady(t)) finish();
          })
          .catch(finish);
      }, 120);
    });
    if (wait === "networkidle") {
      await new Promise((r) => setTimeout(r, 450));
    }
    return api.tabs.get(tabId);
  }

  async function handleTool(tool: string, args: Record<string, unknown>): Promise<unknown> {
    if (tool === "ping") {
      const manifest = api.runtime.getManifest();
      return {
        ok: true,
        version: manifest.version ?? "0.6.2",
        browser: browserName,
        engine,
        paused: settings.paused,
        indicatorStyle: settings.indicatorStyle,
        mutedDomains: settings.mutedDomains,
        capabilities: {
          scripting: true,
          capture_visible: true,
          lazy_cdp: cdp.available,
          webmcp: true,
          file_datatransfer: true,
        },
      };
    }

    if (tool === "tabs.list") {
      const tabs = await api.tabs.query({});
      return {
        browser: browserName,
        engine,
        ownedCount: agentTabs.count(),
        tabs: tabs.map((t) => ({
          id: t.id,
          windowId: t.windowId,
          groupId: typeof t.groupId === "number" ? t.groupId : -1,
          owned: typeof t.id === "number" ? agentTabs.isOwned(t.id) : false,
          active: Boolean(t.active),
          title: t.title || "",
          url: t.url || "",
          status: t.status || "",
        })),
      };
    }

    if (tool === "tabs.create") {
      if (settings.paused) throw new Error("AGENT_PAUSED_BY_USER");
      const active = args.active === true;
      const rawUrls = Array.isArray(args.urls)
        ? args.urls.filter((u): u is string => typeof u === "string" && u.trim().length > 0).slice(0, 20)
        : [];

      if (rawUrls.length > 0) {
        for (const u of rawUrls) {
          if (!isAllowedNavigationUrl(u) || (u.trim() !== "about:blank" && isProtectedBrowserUrl(u))) {
            throw new Error(`LOCK_PROTECTED_ORIGIN: cannot open disallowed/protected URL: ${u}`);
          }
        }
        const createdTabs = await Promise.all(
          rawUrls.map((u, idx) => api.tabs.create({ url: u, active: active && idx === 0 }))
        );
        const groupId = await agentTabs.adoptTabs(createdTabs);
        const last = createdTabs[createdTabs.length - 1];
        if (typeof last?.id === "number") lastActiveTabId = last.id;
        void refreshBadge(false);
        return {
          groupId: groupId ?? -1,
          tabs: createdTabs.map((t, idx) => ({
            id: t.id,
            windowId: t.windowId,
            groupId: groupId ?? t.groupId ?? -1,
            owned: true,
            active: Boolean(t.active),
            title: t.title || "",
            url: t.url || rawUrls[idx] || "",
          })),
        };
      }

      const url = typeof args.url === "string" && args.url ? args.url : undefined;
      if (url && (!isAllowedNavigationUrl(url) || (url.trim() !== "about:blank" && isProtectedBrowserUrl(url)))) {
        throw new Error(`LOCK_PROTECTED_ORIGIN: cannot open disallowed/protected URL: ${url}`);
      }
      const tab = await createBackgroundAgentTab(url, active);
      return {
        tab: {
          id: tab.id,
          windowId: tab.windowId,
          groupId: tab.groupId ?? -1,
          owned: true,
          active: Boolean(tab.active),
          title: tab.title || "",
          url: tab.url || url || "",
        },
      };
    }

    if (tool === "tabs.close") {
      if (settings.paused) throw new Error("AGENT_PAUSED_BY_USER");
      if (args.allOwned === true) {
        const closedIds = await agentTabs.closeAllOwned(async (id) => {
          tabGens.delete(id);
          await cdp.detach(id);
          if (lastActiveTabId === id) lastActiveTabId = null;
        });
        void refreshBadge(false);
        return { closed: true, closedIds, count: closedIds.length };
      }
      const tab = await resolveTab(args.tabId);
      if (tab.id) {
        tabGens.delete(tab.id);
        await cdp.detach(tab.id);
        agentTabs.onTabRemoved(tab.id);
        await api.tabs.remove(tab.id);
        if (lastActiveTabId === tab.id) lastActiveTabId = null;
        void refreshBadge(false);
      }
      return { closed: true, tabId: tab.id };
    }

    if (tool === "tabs.focus") {
      const tab = await resolveTab(args.tabId);
      const focusWindow = args.focusWindow === true;
      if (tab.id) {
        await api.tabs.update(tab.id, { active: true });
        if (focusWindow && typeof tab.windowId === "number" && api.windows) {
          await api.windows.update(tab.windowId, { focused: true }).catch(() => {});
        }
      }
      return { focused: true, windowFocused: focusWindow, tabId: tab.id };
    }

    const tab = await resolveTab(args.tabId, { preferOwned: tool === "nav.goto" });
    const tabId = tab.id;
    if (typeof tabId !== "number") throw new Error("Could not resolve a valid browser tab");
    assertAllowed(tab, tool);

    if (tool === "indicator.set") {
      const mode =
        args.mode === "cdp" || args.mode === "idle" || args.mode === "hide" ? args.mode : "active";
      const label = typeof args.label === "string" ? args.label : "Active";
      const idleMs = typeof args.idleMs === "number" ? args.idleMs : 8000;
      await updateIndicator(tabId, mode, label, idleMs);
      return { ok: true };
    }

    if (tool === "nav.goto") {
      const url = String(args.url || "");
      if (!url) throw new Error("url is required");
      if (!isAllowedNavigationUrl(url) || (url.trim() !== "about:blank" && isProtectedBrowserUrl(url))) {
        throw new Error(`LOCK_PROTECTED_ORIGIN: cannot navigate to disallowed/protected URL: ${url}`);
      }
      if (isDomainMuted(url, settings.mutedDomains)) {
        throw new Error(`DOMAIN_MUTED_BY_USER: target URL ${url} is muted`);
      }
      const wait = typeof args.wait === "string" ? args.wait : "load";
      // Only invalidate existing tab refs on subsequent navigations so initial snap starts at v1
      if (tabGens.has(tabId)) {
        tabGens.set(tabId, (tabGens.get(tabId) ?? 0) + 1);
      }
      const prevUrl = tab.url || "";
      await api.tabs.update(tabId, { url });
      const updated = await waitForTabLoad(tabId, wait, prevUrl, url);
      await updateIndicator(tabId, "active", "Navigated");
      return {
        tabId,
        url: updated.url || url,
        title: updated.title || "",
        status: updated.status || "complete",
      };
    }

    if (tool === "page.snap") {
      const gen = (tabGens.get(tabId) ?? 0) + 1;
      tabGens.set(tabId, gen);
      await updateIndicator(tabId, "active", "Reading page…");
      const payload = await execInTab(
        tabId,
        injectedSnap,
        [
          {
            gen,
            viewportOnly: args.viewportOnly !== false,
            maxItems: Math.max(10, Math.min(400, Number(args.maxItems ?? 120))),
            includeFiles: args.includeFiles !== false,
            redactSecrets: args.redactSecrets !== false,
            riskPolicy: RISK_POLICY,
          },
        ],
        "ISOLATED"
      );
      // Optional read-only MAIN-world probe strictly for imperative document.modelContext.getTools()
      try {
        const impTools = await execInTab(
          tabId,
          () => {
            try {
              const mc =
                (document as unknown as { modelContext?: { getTools?: () => unknown } }).modelContext ??
                (navigator as unknown as { modelContext?: { getTools?: () => unknown } }).modelContext;
              if (mc && typeof mc.getTools === "function") {
                const raw = mc.getTools();
                if (Array.isArray(raw)) {
                  return raw
                    .filter((t): t is Record<string, unknown> => Boolean(t && typeof (t as Record<string, unknown>).name === "string"))
                    .map((t) => ({
                      name: String(t.name).slice(0, 80),
                      description: typeof t.description === "string" ? t.description.slice(0, 160) : "",
                      source: "imperative" as const,
                      params: [],
                    }));
                }
              }
            } catch {
              // Ignore
            }
            return [];
          },
          [],
          "MAIN"
        );
        if (Array.isArray(impTools) && impTools.length > 0) {
          const seen = new Set(payload.webmcp.map((w) => w.name));
          for (const t of impTools) {
            if (!seen.has(t.name)) payload.webmcp.push(t);
          }
        }
      } catch {
        // Non-fatal if MAIN probe unavailable
      }
      return { ...payload, tabId, browser: browserName, engine };
    }

    if (tool === "page.extract_secret") {
      const tabUrl = tab.url || "";
      if (tabUrl && tabUrl !== "about:blank" && isProtectedBrowserUrl(tabUrl)) {
        throw new Error(`LOCK_PROTECTED_ORIGIN: secret extraction blocked on ${tabUrl}`);
      }
      const target = typeof args.target === "string" ? args.target.trim() : "";
      const expectedGen = Number(args.expectedGen ?? 0);
      const res = await execInTab(
        tabId,
        injectedExtractSecret,
        [{ target, expectedGen }],
        "ISOLATED"
      );
      return { ...res, tabId, browser: browserName, engine };
    }

    if (tool === "page.act") {
      const action = String(args.action || "");
      const trusted = Boolean(args.trusted);
      const motion = args.motion === "natural" ? "natural" : "instant";
      const natural = motion === "natural";
      const target = typeof args.target === "string" && args.target.trim() ? args.target.trim() : undefined;
      const value = typeof args.value === "string" ? args.value : undefined;
      // Never accept both target and coordinate simultaneously (kills inspect/execute split-brain!)
      const coord =
        !target &&
        Array.isArray(args.coordinate) &&
        args.coordinate.length === 2 &&
        Number.isFinite(Number(args.coordinate[0])) &&
        Number.isFinite(Number(args.coordinate[1]))
          ? ([Number(args.coordinate[0]), Number(args.coordinate[1])] as [number, number])
          : undefined;
      const webmcpTool = typeof args.webmcpTool === "string" ? args.webmcpTool : undefined;
      const tabUrl = tab.url || "";

      if (tabUrl && tabUrl !== "about:blank" && isProtectedBrowserUrl(tabUrl)) {
        throw new Error(`LOCK_PROTECTED_ORIGIN: mutating actions are blocked on ${tabUrl}`);
      }

      if ((action === "click" || action === "dblclick") && !target && !coord) {
        throw new Error(
          `INVALID_ACTION: ${action} requires an explicit target (@vN:eK / CSS selector) or coordinate [x, y]`
        );
      }

      const expectedGen =
        typeof args.expectedGen === "number" &&
        Number.isInteger(args.expectedGen) &&
        args.expectedGen > 0
          ? args.expectedGen
          : undefined;
      const inspectInIsolatedWorld = (): Promise<TargetFingerprint> =>
        execInTab<TargetFingerprint>(
          tabId,
          injectedInspectTarget,
          [{ action, target, coordinate: coord, webmcpTool, expectedGen }],
          "ISOLATED"
        );

      // Mandatory Hard Lock chokepoint (runs inspection in ISOLATED world immune to page overrides)
      const hlPolicy = parseHardLockPolicy(args.hardLock);
      const hostGrant = parseHostGrantProof(args.hostGrant);
      let hardLockPrompted = false;
      let sessionApproved = false;
      let hostGrantApproved = false;
      let inspectedFpBefore: TargetFingerprint | null = null;
      if (
        action === "click" ||
        action === "dblclick" ||
        action === "key" ||
        action === "webmcp" ||
        action === "type" ||
        action === "fill"
      ) {
        const fpBefore = await inspectInIsolatedWorld();
        inspectedFpBefore = fpBefore;
        const urlForPolicy = tabUrl || fpBefore.origin || "";
        const decision = classifyActionRisk(action, value, webmcpTool, fpBefore, urlForPolicy, hlPolicy);
        if (decision) {
          const decisionOrigin = fpBefore.origin || urlForPolicy;
          if (hardLock.hasSessionGrant(decisionOrigin, decision)) {
            sessionApproved = true;
          } else {
            let verifiedHostGrant = false;
            if (
              hostGrant &&
              isExtensionHostGrantEligible(action, fpBefore, urlForPolicy, decision) &&
              hostGrant.category === decision.category &&
              extractOrigin(decisionOrigin) === hostGrant.origin
            ) {
              const expectedHostDigest = await computeHostGrantDigest({
                category: decision.category,
                tabId,
                fp: fpBefore,
                payload: value ?? webmcpTool ?? "",
              });
              if (expectedHostDigest === hostGrant.actionDigest) {
                verifiedHostGrant = true;
                hostGrantApproved = true;
              }
            }
            if (!verifiedHostGrant) {
              const digest = await computeActionDigest({
                category: decision.category,
                tabId,
                fp: fpBefore,
                payload: value ?? webmcpTool ?? "",
              });
              hardLockPrompted = true;
              await updateIndicator(tabId, "cdp", "Awaiting human approval…", hlPolicy.timeoutMs);
              const nonce = await hardLock.requestApproval({
                tabId,
                origin: decisionOrigin,
                decision,
                digest,
                timeoutMs: hlPolicy.timeoutMs,
              });
              // Anti-TOCTOU URL/origin + DOM re-inspection in ISOLATED world immediately prior to execution
              const latestTab = await api.tabs.get(tabId);
              const latestUrl = latestTab.url || "";
              const beforeOrigin = extractOrigin(tabUrl || decisionOrigin);
              if (
                !latestUrl ||
                isProtectedBrowserUrl(latestUrl) ||
                !beforeOrigin ||
                beforeOrigin !== extractOrigin(latestUrl)
              ) {
                hardLock.consumeNonce(nonce, "");
                throw new Error(
                  "LOCK_TOCTOU_MISMATCH: tab origin changed during approval"
                );
              }
              const fpAfter = await inspectInIsolatedWorld();
              if (!fingerprintsMatch(fpBefore, fpAfter)) {
                hardLock.consumeNonce(nonce, "");
                throw new Error(
                  "LOCK_TOCTOU_MISMATCH: target element changed between approval and execution"
                );
              }
              if (!hardLock.consumeNonce(nonce, digest)) {
                throw new Error("LOCK_NONCE_INVALID: single-use approval nonce rejected or expired");
              }
            }
          }
        }
      }

      // Tier 2 escalation when explicitly trusted, coordinate-based click, or natural motion on Chromium
      const needsTrusted =
        trusted ||
        ((action === "click" || action === "dblclick" || action === "hover") && !target && Boolean(coord)) ||
        (natural && cdp.available && action !== "webmcp");

      if (needsTrusted) {
        if (!cdp.available) {
          throw new Error(
            `NEEDS_CDP_ENGINE: trusted/${action} with coordinates requires Chromium lazy-CDP (running on ${engine}/${browserName}). Target a @vN:eK ref or CSS selector instead.`
          );
        }
        await refreshBadge(true);
        await updateIndicator(tabId, "cdp", `${natural ? "Natural" : "Trusted"} ${action}…`);
        let x = coord ? Number(coord[0]) : undefined;
        let y = coord ? Number(coord[1]) : undefined;
        if (target && (x === undefined || y === undefined)) {
          const loc = await execInTab(tabId, injectedAct, [{ action: "locate", target, expectedGen }]);
          if (!loc.ok) {
            return {
              ...loc,
              ...(hardLockPrompted ? { hardLockPrompted: true } : {}),
              ...(sessionApproved || hostGrantApproved ? { sessionApproved: true } : {}),
              ...(hostGrantApproved ? { hostGrantApproved: true } : {}),
            };
          }
          x = loc.x;
          y = loc.y;
        }
        const verifyPointBeforePress =
          (hardLockPrompted || hostGrantApproved) &&
          inspectedFpBefore &&
          action !== "hover" &&
          x !== undefined &&
          y !== undefined
            ? async (): Promise<void> => {
                const latestTab = await api.tabs.get(tabId);
                const latestUrl = latestTab.url || "";
                const beforeOrigin = extractOrigin(tabUrl || inspectedFpBefore.origin || "");
                if (
                  !latestUrl ||
                  isProtectedBrowserUrl(latestUrl) ||
                  (hostGrantApproved && isPaymentOrSecurityUrl(latestUrl)) ||
                  !beforeOrigin ||
                  beforeOrigin !== extractOrigin(latestUrl)
                ) {
                  throw new Error("LOCK_TOCTOU_MISMATCH: URL changed before trusted click dispatch");
                }
                const hitFp = await execInTab<TargetFingerprint>(
                  tabId,
                  injectedInspectTarget,
                  [{ action, coordinate: [x, y], webmcpTool }],
                  "ISOLATED"
                );
                if (!fingerprintsMatch(inspectedFpBefore, hitFp)) {
                  throw new Error("LOCK_TOCTOU_MISMATCH: overlay intercepted trusted click coordinates");
                }
              }
            : undefined;
        if (verifyPointBeforePress) {
          await verifyPointBeforePress();
        }
        const detail = await cdp.dispatchTrustedInput(tabId, action, {
          x,
          y,
          text: action === "type" || action === "fill" ? value : undefined,
          key: action === "key" ? value : undefined,
          direction: typeof args.direction === "string" ? args.direction : undefined,
          amount: typeof args.amount === "number" ? args.amount : undefined,
          natural,
          beforePress: verifyPointBeforePress,
        });
        return {
          ok: true,
          tier: "tier2",
          action,
          detail,
          tabId,
          ...(hardLockPrompted ? { hardLockPrompted: true } : {}),
          ...(sessionApproved || hostGrantApproved ? { sessionApproved: true } : {}),
          ...(hostGrantApproved ? { hostGrantApproved: true } : {}),
        };
      }

      // Tier 0 (WebMCP) / Tier 1 (Zero-Infobar DOM scripting, including Gecko natural motion)
      if ((hardLockPrompted || hostGrantApproved) && inspectedFpBefore) {
        const latestTab = await api.tabs.get(tabId);
        const latestUrl = latestTab.url || "";
        const beforeOrigin = extractOrigin(tabUrl || inspectedFpBefore.origin || "");
        if (
          !latestUrl ||
          isProtectedBrowserUrl(latestUrl) ||
          (hostGrantApproved && isPaymentOrSecurityUrl(latestUrl)) ||
          !beforeOrigin ||
          beforeOrigin !== extractOrigin(latestUrl)
        ) {
          throw new Error("LOCK_TOCTOU_MISMATCH: URL changed before action dispatch");
        }
        const fpAfter = await inspectInIsolatedWorld();
        if (!fingerprintsMatch(inspectedFpBefore, fpAfter)) {
          throw new Error("LOCK_TOCTOU_MISMATCH: target element changed before action dispatch");
        }
      }
      await updateIndicator(tabId, "active", `${natural ? "Natural " : ""}${action}…`);
      const res = await execInTab(tabId, injectedAct, [
        {
          action,
          target,
          expectedGen,
          value,
          direction: typeof args.direction === "string" ? args.direction : undefined,
          amount: typeof args.amount === "number" ? args.amount : undefined,
          motion,
          webmcpTool: typeof args.webmcpTool === "string" ? args.webmcpTool : undefined,
          webmcpArgs:
            args.webmcpArgs && typeof args.webmcpArgs === "object"
              ? (args.webmcpArgs as Record<string, unknown>)
              : undefined,
        },
      ]);
      return {
        ...res,
        tabId,
        ...(hardLockPrompted ? { hardLockPrompted: true } : {}),
        ...(sessionApproved || hostGrantApproved ? { sessionApproved: true } : {}),
        ...(hostGrantApproved ? { hostGrantApproved: true } : {}),
      };
    }

    if (tool === "page.upload") {
      const tabUrl = tab.url || "";
      if (tabUrl && tabUrl !== "about:blank" && isProtectedBrowserUrl(tabUrl)) {
        throw new Error(`LOCK_PROTECTED_ORIGIN: uploads are blocked on ${tabUrl}`);
      }
      const target = String(args.target || "");
      const files = Array.isArray(args.files)
        ? args.files.filter((x): x is string => typeof x === "string")
        : [];
      const filePayloads = Array.isArray(args.filePayloads)
        ? (args.filePayloads as UploadPayloadFile[])
        : undefined;

      const hlPolicy = parseHardLockPolicy(args.hardLock);
      const hostGrant = parseHostGrantProof(args.hostGrant);
      const uploadNames = files.length > 0 ? files : (filePayloads || []).map((f) => f.name);
      const uploadBasenames = uploadNames.map((f) => f.split(/[\\/]/).pop() || f);
      const uploadDecision = classifyUploadRisk(tabUrl, uploadNames, hlPolicy);
      let hardLockPrompted = false;
      let sessionApproved = false;
      let hostGrantApproved = false;
      let inspectedUploadFp: TargetFingerprint | null = null;
      if (uploadDecision) {
        if (hardLock.hasSessionGrant(tabUrl, uploadDecision)) {
          sessionApproved = true;
        } else {
          const uploadFp = await execInTab<TargetFingerprint>(
            tabId,
            injectedInspectTarget,
            [{ action: "upload", target }],
            "ISOLATED"
          );
          inspectedUploadFp = uploadFp;
          let verifiedHostGrant = false;
          if (
            hostGrant &&
            isExtensionHostGrantEligible("upload", uploadFp, tabUrl, uploadDecision) &&
            hostGrant.category === uploadDecision.category &&
            extractOrigin(tabUrl) === hostGrant.origin
          ) {
            const expectedHostDigest = await computeHostGrantDigest({
              category: uploadDecision.category,
              tabId,
              fp: uploadFp,
              payload: uploadBasenames.join("|"),
            });
            if (expectedHostDigest === hostGrant.actionDigest) {
              const latestTab = await api.tabs.get(tabId);
              const latestUrl = latestTab.url || "";
              const beforeOrigin = extractOrigin(tabUrl);
              const afterOrigin = extractOrigin(latestUrl);
              if (
                !latestUrl ||
                isProtectedBrowserUrl(latestUrl) ||
                isPaymentOrSecurityUrl(latestUrl) ||
                !beforeOrigin ||
                beforeOrigin !== afterOrigin
              ) {
                throw new Error("LOCK_TOCTOU_MISMATCH: tab origin changed before upload");
              }
              verifiedHostGrant = true;
              hostGrantApproved = true;
            }
          }
          if (!verifiedHostGrant) {
            const digest = await computeActionDigest({
              category: uploadDecision.category,
              tabId,
              fp: uploadFp,
              payload: uploadNames.join("|"),
            });
            hardLockPrompted = true;
            await updateIndicator(tabId, "cdp", "Awaiting upload approval…", hlPolicy.timeoutMs);
            const nonce = await hardLock.requestApproval({
              tabId,
              origin: tabUrl,
              decision: uploadDecision,
              digest,
              timeoutMs: hlPolicy.timeoutMs,
            });
            // Anti-TOCTOU full-origin & protected-URL re-check after upload approval (fail closed)
            const latestTab = await api.tabs.get(tabId);
            const latestUrl = latestTab.url || "";
            const beforeOrigin = extractOrigin(tabUrl);
            const afterOrigin = extractOrigin(latestUrl);
            if (
              !latestUrl ||
              isProtectedBrowserUrl(latestUrl) ||
              !beforeOrigin ||
              beforeOrigin !== afterOrigin
            ) {
              hardLock.consumeNonce(nonce, "");
              throw new Error("LOCK_TOCTOU_MISMATCH: tab origin changed during upload approval");
            }
            if (!hardLock.consumeNonce(nonce, digest)) {
              throw new Error("LOCK_NONCE_INVALID: single-use upload approval nonce rejected");
            }
          }
        }
      }
      const marker = `tw_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;

      if ((hardLockPrompted || hostGrantApproved) && inspectedUploadFp) {
        const latestTab = await api.tabs.get(tabId);
        const latestUrl = latestTab.url || "";
        const beforeOrigin = extractOrigin(tabUrl);
        if (
          !latestUrl ||
          isProtectedBrowserUrl(latestUrl) ||
          (hostGrantApproved && isPaymentOrSecurityUrl(latestUrl)) ||
          !beforeOrigin ||
          beforeOrigin !== extractOrigin(latestUrl)
        ) {
          throw new Error("LOCK_TOCTOU_MISMATCH: tab origin changed before upload dispatch");
        }
        const afterUploadFp = await execInTab<TargetFingerprint>(
          tabId,
          injectedInspectTarget,
          [{ action: "upload", target }],
          "ISOLATED"
        );
        if (!fingerprintsMatch(inspectedUploadFp, afterUploadFp)) {
          throw new Error("LOCK_TOCTOU_MISMATCH: file input changed before upload dispatch");
        }
      }

      // On Chromium with local paths -> Tier 2 lazy CDP DOM.setFileInputFiles (auto-detaches immediately!)
      if (cdp.available && files.length > 0 && (!filePayloads || filePayloads.length === 0)) {
        await refreshBadge(true);
        await updateIndicator(tabId, "cdp", "Uploading…");
        const prep = await execInTab(tabId, injectedPrepareUpload, [{ target, marker }]);
        if (!prep.ok || !prep.selector) {
          throw new Error(prep.error || "Failed to locate file input");
        }
        try {
          await cdp.uploadFiles(tabId, prep.selector, files);
        } finally {
          await execInTab(
            tabId,
            (sel: string) => document.querySelector(sel)?.removeAttribute("data-tabwire-upload"),
            [prep.selector]
          ).catch(() => {});
        }
        return {
          ok: true,
          tier: "tier2",
          method: "cdp_setFileInputFiles",
          count: files.length,
          tabId,
          ...(hardLockPrompted ? { hardLockPrompted: true } : {}),
          ...(sessionApproved || hostGrantApproved ? { sessionApproved: true } : {}),
          ...(hostGrantApproved ? { hostGrantApproved: true } : {}),
        };
      }

      // Cross-browser Gecko / DataTransfer path
      if (!filePayloads || filePayloads.length === 0) {
        throw new Error(
          `Upload on ${browserName} (${engine}) requires filePayloads bytes (no chrome.debugger available)`
        );
      }
      await updateIndicator(tabId, "active", "Uploading…");
      const prep = await execInTab(tabId, injectedPrepareUpload, [{ target, marker, filePayloads }]);
      if (!prep.ok) {
        throw new Error(prep.error || "DataTransfer upload failed");
      }
      return {
        ok: true,
        tier: "tier1",
        method: "datatransfer",
        count: prep.count ?? filePayloads.length,
        tabId,
        ...(hardLockPrompted ? { hardLockPrompted: true } : {}),
        ...(sessionApproved || hostGrantApproved ? { sessionApproved: true } : {}),
        ...(hostGrantApproved ? { hostGrantApproved: true } : {}),
      };
    }

    if (tool === "page.shot") {
      const quality = Math.max(40, Math.min(95, Number(args.quality ?? 72)));
      const fullPage = Boolean(args.fullPage);
      const hideIndicator = args.hideIndicator !== false;

      if (hideIndicator) {
        await updateIndicator(tabId, "hide", "", 0);
      }

      try {
        const now = Date.now();
        const canUseVisible = !fullPage && Boolean(tab.active) && now - lastCapTs > 520;
        if (canUseVisible) {
          try {
            lastCapTs = now;
            const dataUrl = await api.tabs.captureVisibleTab(tab.windowId, {
              format: "jpeg",
              quality,
            });
            const comma = dataUrl.indexOf(",");
            const b64 = comma >= 0 ? dataUrl.slice(comma + 1) : dataUrl;
            return { ok: true, tier: "tier1", mimeType: "image/jpeg", data: b64, tabId };
          } catch {
            // Fall through to Tier 2 lazy CDP on rate-limit or window focus error
          }
        }

        if (cdp.available) {
          await refreshBadge(true);
          const b64 = await cdp.captureScreenshot(tabId, quality, fullPage);
          return { ok: true, tier: "tier2", mimeType: "image/jpeg", data: b64, tabId };
        }

        // Gecko fallback: focus tab and captureVisibleTab
        await api.tabs.update(tabId, { active: true });
        await new Promise((r) => setTimeout(r, 80));
        lastCapTs = Date.now();
        const dataUrl = await api.tabs.captureVisibleTab(tab.windowId, {
          format: "jpeg",
          quality,
        });
        const comma = dataUrl.indexOf(",");
        return {
          ok: true,
          tier: "tier1",
          mimeType: "image/jpeg",
          data: comma >= 0 ? dataUrl.slice(comma + 1) : dataUrl,
          tabId,
        };
      } finally {
        if (hideIndicator) {
          await updateIndicator(tabId, "active", "Captured");
        }
      }
    }

    if (tool === "page.eval") {
      const tabUrl = tab.url || "";
      if (tabUrl && tabUrl !== "about:blank" && isProtectedBrowserUrl(tabUrl)) {
        throw new Error(`LOCK_PROTECTED_ORIGIN: eval is blocked on ${tabUrl}`);
      }
      if (!cdp.available) {
        throw new Error(
          "UNSUPPORTED_ON_GECKO: Arbitrary JS eval is disabled in Gecko builds to comply with Mozilla AMO no-dynamic-code-execution policy. Use snap/text/act/batch/webmcp, or Chromium/Direct CDP for JS eval."
        );
      }
      const expr = String(args.expression || "");
      const awaitPromise = args.awaitPromise !== false;
      const hlPolicy = parseHardLockPolicy(args.hardLock);
      const evalDecision = classifyEvalRisk(tabUrl, expr, hlPolicy);
      let hardLockPrompted = false;
      if (evalDecision) {
        const evalFp: TargetFingerprint = {
          origin: tabUrl,
          tag: "script",
          role: "eval",
          label: "eval",
          inputType: "",
          formAction: "",
          href: "",
          isSubmit: false,
          inForm: false,
        };
        const digest = await computeActionDigest({
          category: evalDecision.category,
          tabId,
          fp: evalFp,
          payload: expr,
        });
        hardLockPrompted = true;
        await updateIndicator(tabId, "cdp", "Awaiting eval approval…", hlPolicy.timeoutMs);
        const nonce = await hardLock.requestApproval({
          tabId,
          origin: tabUrl,
          decision: evalDecision,
          digest,
          timeoutMs: hlPolicy.timeoutMs,
        });
        // Anti-TOCTOU full-origin & protected-URL re-check after eval approval (fail closed)
        const latestTab = await api.tabs.get(tabId);
        const latestUrl = latestTab.url || "";
        const beforeOrigin = extractOrigin(tabUrl);
        const afterOrigin = extractOrigin(latestUrl);
        if (
          !latestUrl ||
          isProtectedBrowserUrl(latestUrl) ||
          !beforeOrigin ||
          beforeOrigin !== afterOrigin
        ) {
          hardLock.consumeNonce(nonce, "");
          throw new Error("LOCK_TOCTOU_MISMATCH: tab origin changed during eval approval");
        }
        if (!hardLock.consumeNonce(nonce, digest)) {
          throw new Error("LOCK_NONCE_INVALID: single-use eval approval nonce rejected");
        }
      }
      await refreshBadge(true);
      await updateIndicator(tabId, "cdp", "Evaluating…");
      const val = await cdp.evalBypassCsp(tabId, expr, awaitPromise);
      return {
        ok: true,
        tier: "tier2",
        value: val,
        tabId,
        ...(hardLockPrompted ? { hardLockPrompted: true } : {}),
      };
    }

    if (tool === "page.inspect") {
      const tabUrl = tab.url || "";
      if (tabUrl && tabUrl !== "about:blank" && isProtectedBrowserUrl(tabUrl)) {
        throw new Error(`LOCK_PROTECTED_ORIGIN: inspect blocked on ${tabUrl}`);
      }
      const action = typeof args.action === "string" ? args.action : "click";
      const target = typeof args.target === "string" && args.target.trim() ? args.target.trim() : undefined;
      const coord =
        !target &&
        Array.isArray(args.coordinate) &&
        args.coordinate.length === 2 &&
        Number.isFinite(Number(args.coordinate[0])) &&
        Number.isFinite(Number(args.coordinate[1]))
          ? ([Number(args.coordinate[0]), Number(args.coordinate[1])] as [number, number])
          : undefined;
      const webmcpTool = typeof args.webmcpTool === "string" ? args.webmcpTool : undefined;
      const expectedGen =
        typeof args.expectedGen === "number" &&
        Number.isInteger(args.expectedGen) &&
        args.expectedGen > 0
          ? args.expectedGen
          : undefined;
      const fp = await execInTab<TargetFingerprint>(
        tabId,
        injectedInspectTarget,
        [{ action, target, coordinate: coord, webmcpTool, expectedGen }],
        "ISOLATED"
      );
      return { ok: true, tabId, url: tabUrl, fp };
    }

    if (tool === "page.text") {
      await updateIndicator(tabId, "active", "Reading text…");
      const maxChars = Math.max(100, Math.min(100_000, Number(args.maxChars ?? 15_000)));
      const offset = Math.max(0, Number(args.offset ?? 0));
      const res = await execInTab(tabId, injectedReadText, [{ maxChars, offset }]);
      return { ...res, tabId };
    }

    if (tool === "page.wait") {
      const kind = args.kind === "text" || args.kind === "url" ? args.kind : "selector";
      const value = String(args.value || "");
      const res = await execInTab(tabId, injectedProbeCondition, [{ kind, value }]);
      return { ...res, tabId };
    }

    if (tool === "debug.read") {
      const kind = args.kind === "network" ? "network" : "console";
      const onlyErrors = args.onlyErrors !== false;
      const pattern = typeof args.pattern === "string" ? args.pattern : "";
      const limit = Math.max(1, Math.min(200, Number(args.limit ?? 50)));
      if (cdp.available && args.useCdp !== false) {
        await refreshBadge(true);
        await updateIndicator(tabId, "cdp", `Inspecting ${kind}…`);
        const entries = await cdp.readDebug(tabId, kind, onlyErrors, pattern, limit);
        return { ok: true, tier: "tier2", kind, entries, tabId };
      }
      const res = await execInTab(
        tabId,
        injectedTier1Debug,
        [{ kind, onlyErrors, pattern, limit }],
        "MAIN"
      );
      return { ok: true, tier: "tier1", kind, entries: res.entries, tabId };
    }

    throw new Error(`Unknown Tabwire extension tool: ${tool}`);
  }

  async function resolveAuditHost(args: Record<string, unknown>, result?: Record<string, unknown>): Promise<string> {
    if (typeof args.url === "string") {
      const h = extractHostname(args.url);
      if (h) return h;
    }
    const tid =
      typeof result?.tabId === "number"
        ? result.tabId
        : typeof args.tabId === "number"
          ? args.tabId
          : lastActiveTabId;
    if (typeof tid === "number") {
      const t = await api.tabs.get(tid).catch(() => undefined);
      const h = extractHostname(t?.url);
      if (h) return h;
    }
    return "browser";
  }

  async function onNativeMessage(raw: unknown): Promise<void> {
    const req = raw as Partial<WireRequest>;
    if (req?.type !== "tool_request" || typeof req.id !== "string" || typeof req.tool !== "string") {
      return;
    }
    const toolArgs = (req.args as Record<string, unknown>) ?? {};
    activeOps++;
    await refreshBadge(false);
    let resp: WireResponse;
    try {
      const result = await handleTool(req.tool, toolArgs);
      const resObj =
        result && typeof result === "object" ? (result as Record<string, unknown>) : undefined;
      const host = await resolveAuditHost(toolArgs, resObj);
      if (req.tool !== "page.extract_secret") {
        recordAudit(buildAuditEntry({ tool: req.tool, args: toolArgs, host, result: resObj }));
      }
      resp = { id: req.id, type: "tool_result", result };
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      const host = await resolveAuditHost(toolArgs);
      const auditErr = req.tool === "page.extract_secret" ? "extract_secret_failed" : errMsg;
      recordAudit(buildAuditEntry({ tool: req.tool, args: toolArgs, host, error: auditErr }));
      resp = {
        id: req.id,
        type: "tool_error",
        error: errMsg,
      };
    } finally {
      activeOps = Math.max(0, activeOps - 1);
      await refreshBadge(false);
    }
    try {
      port?.postMessage(resp);
    } catch {
      // Port disconnected mid-flight
    }
  }

  function connectNative(): void {
    if (port) return;
    try {
      const p = api.runtime.connectNative(NATIVE_HOST_NAME);
      port = p;
      reconnectDelayMs = 800;

      const manifest = api.runtime.getManifest();
      const hello: HostHelloEvent = {
        type: "ext_hello",
        version: manifest.version ?? "0.6.2",
        browser: browserName,
        engine,
        capabilities: {
          scripting: true,
          capture_visible: true,
          lazy_cdp: cdp.available,
          webmcp: true,
          file_datatransfer: true,
        },
      };
      p.postMessage(hello);
      void refreshBadge();

      p.onMessage.addListener((msg) => {
        void onNativeMessage(msg);
      });

      p.onDisconnect.addListener(() => {
        if (port !== p) return;
        port = null;
        void refreshBadge();
        scheduleReconnect();
      });
    } catch {
      port = null;
      scheduleReconnect();
    }
  }

  function scheduleReconnect(): void {
    if (reconnectTimer !== null) return;
    const wait = reconnectDelayMs;
    reconnectDelayMs = Math.min(reconnectDelayMs * 1.6, 15_000);
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null;
      connectNative();
    }, wait);
  }

  // Handle messages from Toolbar Popup, Isolated Approval Window, and Indicator Pause button
  api.runtime.onMessage.addListener((raw, sender, sendResponse) => {
    const msg = raw as {
      type?: string;
      paused?: boolean;
      domain?: string;
      indicatorStyle?: IndicatorStyle;
      challengeId?: string;
      approved?: boolean;
      isTrusted?: boolean;
      grantSession?: boolean;
    };
    const isPopup = isValidExtensionPageSender(sender, api.runtime.id, "popup.html", (p) =>
      api.runtime.getURL(p)
    );
    const isApprove = isValidExtensionPageSender(sender, api.runtime.id, "approve.html", (p) =>
      api.runtime.getURL(p)
    );

    if (msg?.type === "tabwire_approval_get" && typeof msg.challengeId === "string") {
      sendResponse(hardLock.getChallengeForUi(msg.challengeId, sender));
      return false;
    }
    if (
      msg?.type === "tabwire_approval_decide" &&
      typeof msg.challengeId === "string" &&
      typeof msg.approved === "boolean"
    ) {
      sendResponse(
        hardLock.handleUiDecision({
          challengeId: msg.challengeId,
          approved: msg.approved,
          isTrusted: Boolean(msg.isTrusted),
          grantSession: Boolean(msg.grantSession),
          sender,
        })
      );
      return false;
    }
    if (msg?.type === "tabwire_pause_from_pill") {
      // Pill can only pause (never unpause) and immediately clears session approvals
      hardLock.revokeSessionGrants();
      void saveSettings({ paused: true }).then(() => sendResponse({ ok: true }));
      return true;
    }
    if (msg?.type === "tabwire_get_state") {
      if (!isPopup) {
        sendResponse({ ok: false, error: "unauthorized sender" });
        return false;
      }
      void api.tabs
        .query({ active: true, currentWindow: true })
        .then((tabs) => {
          sendResponse({
            connected: Boolean(port),
            browser: browserName,
            engine,
            version: api.runtime.getManifest().version ?? "0.6.2",
            activeUrl: tabs[0]?.url || "",
            settings,
            ownedTabCount: agentTabs.count(),
            sessionOrigins: hardLock.listSessionOrigins(),
            audit: auditFeed.slice(0, 5),
          });
        });
      return true;
    }
    if (msg?.type === "tabwire_close_owned_tabs") {
      if (!isPopup) {
        sendResponse({ ok: false, error: "unauthorized sender" });
        return false;
      }
      void agentTabs
        .closeAllOwned(async (id) => {
          tabGens.delete(id);
          await cdp.detach(id);
          if (lastActiveTabId === id) lastActiveTabId = null;
        })
        .then((closedIds) => {
          void refreshBadge(false);
          sendResponse({ ok: true, closedCount: closedIds.length });
        });
      return true;
    }
    if (msg?.type === "tabwire_revoke_sessions") {
      if (!isPopup) {
        sendResponse({ ok: false, error: "unauthorized sender" });
        return false;
      }
      hardLock.revokeSessionGrants();
      sendResponse({ ok: true, sessionOrigins: [] });
      return false;
    }
    if (msg?.type === "tabwire_clear_audit") {
      if (!isPopup) {
        sendResponse({ ok: false, error: "unauthorized sender" });
        return false;
      }
      auditFeed.length = 0;
      sendResponse({ ok: true, audit: [] });
      return false;
    }
    if (msg?.type === "tabwire_set_paused" && typeof msg.paused === "boolean") {
      const allowed = isPopup || (isApprove && msg.paused === true);
      if (!allowed) {
        sendResponse({ ok: false, error: "unauthorized sender" });
        return false;
      }
      if (msg.paused) {
        hardLock.revokeSessionGrants();
      }
      void saveSettings({ paused: msg.paused }).then((s) => sendResponse({ ok: true, settings: s }));
      return true;
    }
    if (msg?.type === "tabwire_toggle_mute" && typeof msg.domain === "string") {
      if (!isPopup) {
        sendResponse({ ok: false, error: "unauthorized sender" });
        return false;
      }
      const d = msg.domain.toLowerCase();
      const exists = settings.mutedDomains.includes(d);
      const next = exists
        ? settings.mutedDomains.filter((x) => x !== d)
        : [...settings.mutedDomains, d];
      void saveSettings({ mutedDomains: next }).then((s) => sendResponse({ ok: true, settings: s }));
      return true;
    }
    if (msg?.type === "tabwire_set_indicator" && msg.indicatorStyle) {
      if (!isPopup) {
        sendResponse({ ok: false, error: "unauthorized sender" });
        return false;
      }
      void saveSettings({ indicatorStyle: msg.indicatorStyle }).then((s) =>
        sendResponse({ ok: true, settings: s })
      );
      return true;
    }
    if (msg?.type === "tabwire_reconnect") {
      if (!isPopup) {
        sendResponse({ ok: false, error: "unauthorized sender" });
        return false;
      }
      try {
        port?.disconnect();
      } catch {
        // ignore
      }
      port = null;
      connectNative();
      sendResponse({ ok: true });
      return true;
    }
    return false;
  });

  // MV3 Service Worker keepalive alarm
  if (api.alarms) {
    api.alarms.create(KEEPALIVE_ALARM, { periodInMinutes: 0.4 });
    api.alarms.onAlarm.addListener((alarm) => {
      if (alarm.name === KEEPALIVE_ALARM && !port) {
        connectNative();
      }
    });
  }

  api.runtime.onInstalled?.addListener(() => {
    void loadSettings().then(connectNative);
  });
  api.runtime.onStartup?.addListener(() => {
    void loadSettings().then(connectNative);
  });
  api.tabs.onRemoved.addListener((tabId) => {
    tabGens.delete(tabId);
    hardLock.onTabRemoved(tabId);
    agentTabs.onTabRemoved(tabId);
    if (lastActiveTabId === tabId) lastActiveTabId = null;
    void refreshBadge(false);
  });
  api.tabs.onUpdated.addListener((tabId, changeInfo) => {
    if (!agentTabs.isOwned(tabId)) return;
    const titleLostPrefix =
      typeof changeInfo.title === "string" &&
      changeInfo.title.length > 0 &&
      !changeInfo.title.startsWith("● ") &&
      !changeInfo.title.startsWith("○ ");
    if (changeInfo.status === "complete" || titleLostPrefix) {
      void updateIndicator(tabId, "idle", "Agent tab", 0);
    }
  });
  api.tabGroups?.onRemoved?.addListener((group) => {
    agentTabs.onGroupRemoved(group.id);
  });
  api.windows?.onRemoved?.addListener((windowId) => {
    hardLock.onWindowRemoved(windowId);
  });

  void loadSettings().then(connectNative);
}
