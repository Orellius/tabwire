import { describe, expect, test } from "bun:test";
import { buildAuditEntry, isRiskyControl, parseVersionedRef } from "../core/protocol";
import { extractHostname, isDomainMuted } from "../core/browser-api";
import { AgentTabManager } from "../core/agent-tabs";
import type { WebExtApi } from "../webext";
import {
  LEGACY_SETTINGS_KEY,
  SETTINGS_KEY,
  loadExtensionSettings,
} from "../core/router";

describe("parseVersionedRef", () => {
  test("parses versioned @vN:eK refs", () => {
    expect(parseVersionedRef("@v4:e12")).toEqual({
      isRef: true,
      expectedGen: 4,
      key: "e12",
    });
    expect(parseVersionedRef("v1:E3")).toEqual({
      isRef: true,
      expectedGen: 1,
      key: "e3",
    });
  });

  test("parses plain @eK refs", () => {
    expect(parseVersionedRef("@e7")).toEqual({ isRef: true, key: "e7" });
    expect(parseVersionedRef("e1")).toEqual({ isRef: true, key: "e1" });
  });

  test("rejects CSS selectors as non-refs", () => {
    expect(parseVersionedRef("button.primary")).toEqual({ isRef: false });
    expect(parseVersionedRef("#submit-btn")).toEqual({ isRef: false });
  });
});

describe("isRiskyControl", () => {
  test("flags destructive and transactional labels", () => {
    expect(isRiskyControl("Publish Experience", "button", "button")).toBe(true);
    expect(isRiskyControl("Delete Repository", "button", "button")).toBe(true);
    expect(isRiskyControl("Confirm Order ($49)", "button", "submit")).toBe(true);
    expect(isRiskyControl("Send Money", "button", "button")).toBe(true);
  });

  test("does not flag benign navigation or search controls", () => {
    expect(isRiskyControl("Search documentation", "input", "text")).toBe(false);
    expect(isRiskyControl("Open Settings", "a", "")).toBe(false);
  });
});

describe("domain mute matching", () => {
  test("extracts normalized hostnames and matches subdomains", () => {
    expect(extractHostname("https://Create.Roblox.com/dashboard")).toBe("create.roblox.com");
    expect(isDomainMuted("https://mail.google.com/mail/u/0/", ["google.com"])).toBe(true);
    expect(isDomainMuted("https://github.com/Orellius", ["google.com"])).toBe(false);
    expect(isDomainMuted("https://bank.example.com/pay", ["*.example.com"])).toBe(true);
    expect(isDomainMuted("https://notexample.com", ["example.com"])).toBe(false);
  });
});

describe("loadExtensionSettings storage migration", () => {
  function createMemoryStorage(initial: Record<string, unknown>) {
    const data: Record<string, unknown> = { ...initial };
    return {
      data,
      storage: {
        async get(keys?: string | string[] | Record<string, unknown>) {
          const wanted = Array.isArray(keys) ? keys : typeof keys === "string" ? [keys] : Object.keys(data);
          const out: Record<string, unknown> = {};
          for (const k of wanted) {
            if (k in data) out[k] = data[k];
          }
          return out;
        },
        async set(items: Record<string, unknown>) {
          Object.assign(data, items);
        },
        async remove(keys: string | string[]) {
          for (const k of Array.isArray(keys) ? keys : [keys]) {
            delete data[k];
          }
        },
      },
    };
  }

  test("migrates legacy tabwire_v2_settings without dropping paused or muted domains", async () => {
    const mem = createMemoryStorage({
      [LEGACY_SETTINGS_KEY]: {
        paused: true,
        mutedDomains: ["bank.example.com"],
        indicatorStyle: "badge",
      },
    });

    const loaded = await loadExtensionSettings(mem.storage);
    expect(loaded).toEqual({
      paused: true,
      mutedDomains: ["bank.example.com"],
      indicatorStyle: "badge",
    });
    expect(mem.data[SETTINGS_KEY]).toEqual(loaded);
    expect(mem.data[LEGACY_SETTINGS_KEY]).toBe(undefined);
  });

  test("prefers tabwire_settings over legacy key when both exist", async () => {
    const mem = createMemoryStorage({
      [SETTINGS_KEY]: {
        paused: false,
        mutedDomains: ["mail.google.com"],
        indicatorStyle: "pill",
      },
      [LEGACY_SETTINGS_KEY]: {
        paused: true,
        mutedDomains: ["old.example.com"],
        indicatorStyle: "badge",
      },
    });

    const loaded = await loadExtensionSettings(mem.storage);
    expect(loaded).toEqual({
      paused: false,
      mutedDomains: ["mail.google.com"],
      indicatorStyle: "pill",
    });
  });
});

describe("buildAuditEntry privacy and outcomes", () => {
  test("never leaks typed form secrets or full local upload paths", () => {
    const fillEntry = buildAuditEntry({
      tool: "page.act",
      args: { action: "fill", target: "#password", value: "SuperSecretPassword123!" },
      host: "github.com",
      result: { ok: true },
    });
    expect(fillEntry?.outcome).toBe("ok");
    expect(fillEntry?.summary).toBe("fill #password");
    expect(fillEntry?.summary.includes("SuperSecret")).toBe(false);

    const uploadEntry = buildAuditEntry({
      tool: "page.upload",
      args: { files: ["/Users/dev/private-folder/icon128.png"] },
      host: "addons.mozilla.org",
      result: { ok: true, hardLockPrompted: true },
    });
    expect(uploadEntry?.outcome).toBe("approved");
    expect(uploadEntry?.summary).toBe("icon128.png");
    expect(uploadEntry?.summary.includes("/Users/dev")).toBe(false);

    const sessionEntry = buildAuditEntry({
      tool: "page.act",
      args: { action: "click", target: "@v4:e9" },
      host: "addons.mozilla.org",
      result: { ok: true, sessionApproved: true },
    });
    expect(sessionEntry?.outcome).toBe("session");

    const deniedEntry = buildAuditEntry({
      tool: "page.act",
      args: { action: "click", target: "@v4:e19" },
      host: "addons.mozilla.org",
      error: "LOCK_DENIED: human denied HIGH-RISK ACTION",
    });
    expect(deniedEntry?.outcome).toBe("denied");

    // Passive reads without errors stay out of the popup feed to keep it high-signal
    expect(
      buildAuditEntry({
        tool: "page.snap",
        args: {},
        host: "github.com",
        result: { gen: 1 },
      })
    ).toBe(null);
  });
});

describe("AgentTabManager", () => {
  function makeMockApi() {
    const groupCalls: Array<{ tabIds: number | number[]; groupId?: number }> = [];
    const updateCalls: Array<{ groupId: number; props: Record<string, unknown> }> = [];
    const removed: Array<number | number[]> = [];
    let nextGroupId = 100;

    const api = {
      tabs: {
        async group(opts: { tabIds: number | number[]; groupId?: number }) {
          groupCalls.push(opts);
          return opts.groupId ?? nextGroupId++;
        },
        async remove(ids: number | number[]) {
          removed.push(ids);
        },
      },
      tabGroups: {
        async update(groupId: number, props: Record<string, unknown>) {
          updateCalls.push({ groupId, props });
        },
      },
    } as unknown as WebExtApi;

    return { api, groupCalls, updateCalls, removed };
  }

  test("groups multiple adopted tabs into one per-window Tabwire group and updates title/color", async () => {
    const { api, groupCalls, updateCalls, removed } = makeMockApi();
    const mgr = new AgentTabManager(api);

    const gid1 = await mgr.adoptTabs([{ id: 10, windowId: 1 }]);
    expect(gid1).toBe(100);
    expect(mgr.isOwned(10)).toBe(true);
    expect(mgr.count()).toBe(1);
    expect(updateCalls[updateCalls.length - 1]).toEqual({
      groupId: 100,
      props: { title: "Tabwire", color: "blue" },
    });

    const gid2 = await mgr.adoptTabs([
      { id: 11, windowId: 1 },
      { id: 12, windowId: 1 },
    ]);
    expect(gid2).toBe(100);
    expect(groupCalls[1]).toEqual({ tabIds: [11, 12], groupId: 100 });
    expect(mgr.count()).toBe(3);
    expect(updateCalls[updateCalls.length - 1]).toEqual({
      groupId: 100,
      props: { title: "Tabwire (3)", color: "blue" },
    });

    await mgr.syncGroupAppearance({ paused: false, cdpActive: true, activeOps: 1 });
    expect(updateCalls[updateCalls.length - 1]).toEqual({
      groupId: 100,
      props: { title: "● Tabwire (3)", color: "orange" },
    });

    await mgr.syncGroupAppearance({ paused: true, cdpActive: false, activeOps: 0 });
    expect(updateCalls[updateCalls.length - 1]).toEqual({
      groupId: 100,
      props: { title: "Tabwire (Paused)", color: "red" },
    });

    const closed = await mgr.closeAllOwned();
    expect(closed).toEqual([10, 11, 12]);
    expect(mgr.count()).toBe(0);
    expect(removed).toEqual([[10, 11, 12]]);
  });
});
