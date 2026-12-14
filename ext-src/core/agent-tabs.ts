// Manages agent-owned tabs and unifies them into a single colored browser Tab Group per window
// so human and agent tabs coexist cleanly without focus stealing or tab-bar clutter.
import type { TabGroupColor, WebExtApi, WebExtTab } from "../webext";

export interface GroupAppearanceState {
  paused: boolean;
  cdpActive: boolean;
  activeOps: number;
}

export class AgentTabManager {
  private readonly api: WebExtApi;
  private readonly ownedTabs = new Map<number, number | undefined>(); // tabId -> windowId
  private readonly groupByWindow = new Map<number, number>(); // windowId -> groupId
  private lastAppearance: GroupAppearanceState = {
    paused: false,
    cdpActive: false,
    activeOps: 0,
  };

  constructor(api: WebExtApi) {
    this.api = api;
  }

  get hasTabGroupsApi(): boolean {
    return typeof this.api.tabs.group === "function" && Boolean(this.api.tabGroups?.update);
  }

  isOwned(tabId: number): boolean {
    return this.ownedTabs.has(tabId);
  }

  count(): number {
    return this.ownedTabs.size;
  }

  listOwnedIds(): number[] {
    return Array.from(this.ownedTabs.keys());
  }

  /**
   * Registers one or more agent-created tabs and places them into the single per-window
   * "Tabwire" Tab Group (graceful no-op if the browser fork does not support tabGroups).
   */
  async adoptTabs(tabs: WebExtTab[]): Promise<number | undefined> {
    const valid = tabs.filter((t): t is WebExtTab & { id: number } => typeof t.id === "number");
    if (valid.length === 0) return undefined;

    const byWindow = new Map<number, number[]>();
    for (const tab of valid) {
      this.ownedTabs.set(tab.id, tab.windowId);
      if (typeof tab.windowId === "number") {
        const list = byWindow.get(tab.windowId) ?? [];
        list.push(tab.id);
        byWindow.set(tab.windowId, list);
      }
    }

    if (!this.hasTabGroupsApi) {
      return undefined;
    }

    let lastGroupId: number | undefined;
    for (const [windowId, tabIds] of byWindow.entries()) {
      lastGroupId = await this.groupTabsInWindow(windowId, tabIds);
    }
    await this.syncGroupAppearance(this.lastAppearance);
    return lastGroupId;
  }

  private async groupTabsInWindow(windowId: number, tabIds: number[]): Promise<number | undefined> {
    if (!this.api.tabs.group || tabIds.length === 0) return undefined;
    const existingGroupId = this.groupByWindow.get(windowId);

    if (typeof existingGroupId === "number") {
      try {
        const gid = await this.api.tabs.group({ tabIds, groupId: existingGroupId });
        this.groupByWindow.set(windowId, gid);
        return gid;
      } catch {
        // Group may have been manually ungrouped or closed by the user; recreate below.
        this.groupByWindow.delete(windowId);
      }
    }

    // Re-group any still-open owned tabs in this window together with the new tabs
    // so everything stays unified in one Tabwire group.
    const allInWindow = Array.from(this.ownedTabs.entries())
      .filter(([, wid]) => wid === windowId)
      .map(([tid]) => tid);
    const merged = Array.from(new Set([...allInWindow, ...tabIds]));

    try {
      const gid = await this.api.tabs.group({ tabIds: merged });
      this.groupByWindow.set(windowId, gid);
      return gid;
    } catch {
      // Fallback: try grouping only the newly created tabs in case an older tab moved windows
      try {
        const gid = await this.api.tabs.group({ tabIds });
        this.groupByWindow.set(windowId, gid);
        return gid;
      } catch {
        return undefined;
      }
    }
  }

  private countOwnedInWindow(windowId: number): number {
    let n = 0;
    for (const wid of this.ownedTabs.values()) {
      if (wid === windowId) n++;
    }
    return n;
  }

  async syncGroupAppearance(state: GroupAppearanceState): Promise<void> {
    this.lastAppearance = state;
    if (!this.api.tabGroups?.update || this.groupByWindow.size === 0) return;

    const color: TabGroupColor = state.paused
      ? "red"
      : state.cdpActive
        ? "orange"
        : state.activeOps > 0
          ? "cyan"
          : "blue";

    for (const [windowId, groupId] of Array.from(this.groupByWindow.entries())) {
      const n = this.countOwnedInWindow(windowId);
      if (n <= 0) {
        this.groupByWindow.delete(windowId);
        continue;
      }
      const base = n > 1 ? `Tabwire (${n})` : "Tabwire";
      const title = state.paused
        ? `Tabwire (Paused)`
        : state.activeOps > 0
          ? `● ${base}`
          : base;
      try {
        await this.api.tabGroups.update(groupId, { title, color });
      } catch {
        this.groupByWindow.delete(windowId);
      }
    }
  }

  onTabRemoved(tabId: number): void {
    const windowId = this.ownedTabs.get(tabId);
    if (!this.ownedTabs.delete(tabId)) return;
    if (typeof windowId === "number" && this.countOwnedInWindow(windowId) === 0) {
      this.groupByWindow.delete(windowId);
    } else {
      void this.syncGroupAppearance(this.lastAppearance);
    }
  }

  onGroupRemoved(groupId: number): void {
    for (const [windowId, gid] of Array.from(this.groupByWindow.entries())) {
      if (gid === groupId) {
        this.groupByWindow.delete(windowId);
      }
    }
  }

  async closeAllOwned(onBeforeClose?: (tabId: number) => Promise<void> | void): Promise<number[]> {
    const ids = this.listOwnedIds();
    if (ids.length === 0) return [];
    for (const id of ids) {
      try {
        await onBeforeClose?.(id);
      } catch {
        // Continue closing remaining tabs even if detach hook fails
      }
      this.ownedTabs.delete(id);
    }
    this.groupByWindow.clear();
    try {
      await this.api.tabs.remove(ids);
    } catch {
      await Promise.all(ids.map((id) => this.api.tabs.remove(id).catch(() => {})));
    }
    return ids;
  }
}
