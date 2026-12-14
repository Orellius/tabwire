import { extractHostname, getApi } from "../core/browser-api";
import type { AuditEntry, ExtensionSettings, IndicatorStyle } from "../core/protocol";

interface PopupState {
  connected: boolean;
  browser: string;
  engine: string;
  version: string;
  activeUrl: string;
  settings: ExtensionSettings;
  ownedTabCount?: number;
  sessionOrigins?: string[];
  audit?: AuditEntry[];
}

const api = getApi();
const metaEl = document.getElementById("meta")!;
const connPill = document.getElementById("conn-pill")!;
const pauseHint = document.getElementById("pause-hint")!;
const pauseBtn = document.getElementById("pause-btn") as HTMLButtonElement;
const domainText = document.getElementById("domain-text")!;
const muteBtn = document.getElementById("mute-btn") as HTMLButtonElement;
const agentTabsDiv = document.getElementById("agent-tabs-div")!;
const agentTabsRow = document.getElementById("agent-tabs-row")!;
const agentTabsHint = document.getElementById("agent-tabs-hint")!;
const closeOwnedBtn = document.getElementById("close-owned-btn") as HTMLButtonElement;
const sessionDiv = document.getElementById("session-div")!;
const sessionRow = document.getElementById("session-row")!;
const sessionHint = document.getElementById("session-hint")!;
const revokeBtn = document.getElementById("revoke-btn") as HTMLButtonElement;
const clearAuditBtn = document.getElementById("clear-audit-btn") as HTMLButtonElement;
const auditEmpty = document.getElementById("audit-empty")!;
const auditList = document.getElementById("audit-list")!;
const reconnectBtn = document.getElementById("reconnect-btn") as HTMLButtonElement;
const segButtons = Array.from(document.querySelectorAll<HTMLButtonElement>(".seg-btn"));

let state: PopupState | null = null;

function formatAge(ts: number): string {
  const sec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (sec < 5) return "now";
  if (sec < 60) return `${sec}s ago`;
  const min = Math.floor(sec / 60);
  if (min < 60) return `${min}m ago`;
  return `${Math.floor(min / 60)}h ago`;
}

function renderAudit(entries: AuditEntry[]): void {
  auditList.textContent = "";
  const hasEntries = entries.length > 0;
  auditEmpty.hidden = hasEntries;
  auditList.hidden = !hasEntries;
  clearAuditBtn.hidden = !hasEntries;
  if (!hasEntries) return;

  for (const item of entries.slice(0, 5)) {
    const li = document.createElement("li");
    li.className = "audit-item";

    const top = document.createElement("div");
    top.className = "audit-top";

    const sum = document.createElement("span");
    sum.className = "audit-summary mono";
    sum.textContent = item.summary;

    const badge = document.createElement("span");
    badge.className = `audit-badge ${item.outcome}`;
    badge.textContent = item.outcome.toUpperCase();

    top.append(sum, badge);

    const meta = document.createElement("div");
    meta.className = "audit-meta";
    const hostEl = document.createElement("span");
    hostEl.className = "mono";
    hostEl.textContent = item.host;
    const ageEl = document.createElement("span");
    ageEl.textContent = formatAge(item.ts);
    meta.append(hostEl, ageEl);

    li.append(top, meta);
    auditList.append(li);
  }
}

function render(): void {
  if (!state) return;
  metaEl.textContent = `v${state.version} • ${state.browser} (${state.engine})`;

  const paused = state.settings.paused;
  connPill.className = "pill " + (paused ? "paused" : state.connected ? "online" : "");
  connPill.textContent = paused ? "PAUSED" : state.connected ? "ONLINE" : "OFFLINE";

  pauseHint.textContent = paused
    ? "Blocked — agent requests rejected"
    : state.connected
      ? "Ready for local MCP / CLI"
      : "Waiting for native host…";
  pauseBtn.textContent = paused ? "Resume" : "Pause";
  pauseBtn.className = "btn " + (paused ? "btn-primary" : "btn-danger");

  const host = extractHostname(state.activeUrl);
  domainText.textContent = host || "Internal page";
  const muted = host ? state.settings.mutedDomains.includes(host) : false;
  muteBtn.disabled = !host;
  muteBtn.textContent = muted ? "Unmute" : "Mute";
  muteBtn.className = "btn " + (muted ? "btn-primary" : "btn-ghost");

  const ownedCount = state.ownedTabCount ?? 0;
  agentTabsDiv.hidden = ownedCount === 0;
  agentTabsRow.hidden = ownedCount === 0;
  if (ownedCount > 0) {
    agentTabsHint.textContent =
      ownedCount === 1
        ? `1 background tab in Tabwire group`
        : `${ownedCount} background tabs in Tabwire group`;
  }

  const sessions = state.sessionOrigins ?? [];
  sessionDiv.hidden = sessions.length === 0;
  sessionRow.hidden = sessions.length === 0;
  if (sessions.length > 0) {
    sessionHint.textContent =
      sessions.length === 1
        ? `1 site allowed (routine steps only)`
        : `${sessions.length} sites allowed (routine steps only)`;
  }

  renderAudit(state.audit ?? []);

  for (const btn of segButtons) {
    btn.classList.toggle("active", btn.dataset.style === state.settings.indicatorStyle);
  }
}

async function refresh(): Promise<void> {
  state = (await api.runtime.sendMessage({ type: "tabwire_get_state" })) as PopupState;
  render();
}

pauseBtn.addEventListener("click", async () => {
  if (!state) return;
  await api.runtime.sendMessage({
    type: "tabwire_set_paused",
    paused: !state.settings.paused,
  });
  await refresh();
});

muteBtn.addEventListener("click", async () => {
  if (!state) return;
  const host = extractHostname(state.activeUrl);
  if (!host) return;
  await api.runtime.sendMessage({ type: "tabwire_toggle_mute", domain: host });
  await refresh();
});

revokeBtn.addEventListener("click", async () => {
  await api.runtime.sendMessage({ type: "tabwire_revoke_sessions" });
  await refresh();
});

closeOwnedBtn.addEventListener("click", async () => {
  await api.runtime.sendMessage({ type: "tabwire_close_owned_tabs" });
  await refresh();
});

clearAuditBtn.addEventListener("click", async () => {
  await api.runtime.sendMessage({ type: "tabwire_clear_audit" });
  await refresh();
});

for (const btn of segButtons) {
  btn.addEventListener("click", async () => {
    const style = btn.dataset.style as IndicatorStyle;
    await api.runtime.sendMessage({ type: "tabwire_set_indicator", indicatorStyle: style });
    await refresh();
  });
}

reconnectBtn.addEventListener("click", async () => {
  await api.runtime.sendMessage({ type: "tabwire_reconnect" });
  setTimeout(() => void refresh(), 250);
});

void refresh();
