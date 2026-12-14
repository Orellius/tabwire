// Isolated Extension Approval UI controller (chrome-extension:// / moz-extension://).
// Strictly renders untrusted page metadata via textContent (zero innerHTML) and
// enforces event.isTrusted before authorizing any single-use approval.

import { getApi } from "../core/browser-api";
import type { PublicChallengeView } from "../core/approval";

const api = getApi();
const params = new URLSearchParams(location.search);
const challengeId = params.get("id") || "";

const catBadge = document.getElementById("cat-badge")!;
const originVal = document.getElementById("origin-val")!;
const reasonVal = document.getElementById("reason-val")!;
const digestVal = document.getElementById("digest-val")!;
const summaryVal = document.getElementById("summary-val")!;
const detailVal = document.getElementById("detail-val")!;
const timerBar = document.getElementById("timer-bar")!;
const countdownVal = document.getElementById("countdown-val")!;
const denyBtn = document.getElementById("deny-btn") as HTMLButtonElement;
const approveBtn = document.getElementById("approve-btn") as HTMLButtonElement;
const sessionRow = document.getElementById("session-row")!;
const sessionBtn = document.getElementById("session-btn") as HTMLButtonElement;
const hitlLock = document.getElementById("hitl-lock")!;
const pauseBtn = document.getElementById("pause-btn") as HTMLButtonElement;
const errBox = document.getElementById("err-box")!;

let decided = false;
let timerHandle: ReturnType<typeof setInterval> | null = null;

function showError(msg: string): void {
  errBox.textContent = msg;
  errBox.hidden = false;
  approveBtn.disabled = true;
  denyBtn.disabled = true;
  sessionBtn.disabled = true;
  pauseBtn.disabled = true;
}

async function sendDecision(
  approved: boolean,
  isTrusted: boolean,
  pauseGlobal = false,
  grantSession = false
): Promise<void> {
  if (decided) return;
  if (approved && !isTrusted) {
    showError("Rejected non-human synthetic click (event.isTrusted === false).");
    return;
  }
  decided = true;
  if (timerHandle !== null) clearInterval(timerHandle);
  approveBtn.disabled = true;
  denyBtn.disabled = true;
  sessionBtn.disabled = true;
  pauseBtn.disabled = true;

  try {
    if (pauseGlobal) {
      await api.runtime.sendMessage({ type: "tabwire_set_paused", paused: true });
    }
    await api.runtime.sendMessage({
      type: "tabwire_approval_decide",
      challengeId,
      approved,
      isTrusted,
      grantSession,
    });
  } finally {
    window.close();
  }
}

approveBtn.addEventListener("click", (ev) => {
  if (!ev.isTrusted) {
    showError("Blocked synthetic approval attempt.");
    return;
  }
  void sendDecision(true, true, false, false);
});

sessionBtn.addEventListener("click", (ev) => {
  if (!ev.isTrusted) {
    showError("Blocked synthetic session approval attempt.");
    return;
  }
  void sendDecision(true, true, false, true);
});

denyBtn.addEventListener("click", (ev) => {
  void sendDecision(false, Boolean(ev.isTrusted), false, false);
});

pauseBtn.addEventListener("click", (ev) => {
  void sendDecision(false, Boolean(ev.isTrusted), true, false);
});

window.addEventListener("keydown", (ev) => {
  if (ev.key === "Escape") {
    void sendDecision(false, Boolean(ev.isTrusted), false, false);
  }
});

async function centerWindowOnScreen(): Promise<void> {
  try {
    const scr = window.screen as Screen & { availLeft?: number; availTop?: number };
    const availLeft = typeof scr.availLeft === "number" ? scr.availLeft : 0;
    const availTop = typeof scr.availTop === "number" ? scr.availTop : 0;
    const availWidth = scr.availWidth || scr.width || 0;
    const availHeight = scr.availHeight || scr.height || 0;
    const winW = window.outerWidth || 500;
    const winH = window.outerHeight || 520;
    if (availWidth < winW || availHeight < winH) return;
    const left = Math.round(availLeft + (availWidth - winW) / 2);
    const top = Math.round(availTop + (availHeight - winH) / 2);
    if (api.windows?.getCurrent && api.windows?.update) {
      const cur = await api.windows.getCurrent();
      if (typeof cur?.id === "number") {
        await api.windows.update(cur.id, { left, top });
        return;
      }
    }
    window.moveTo(left, top);
  } catch {
    // Non-fatal: keep browser-supplied centered coordinates
  }
}

async function init(): Promise<void> {
  void centerWindowOnScreen();
  if (!challengeId) {
    showError("Missing Hard Lock challenge ID.");
    return;
  }
  const resp = (await api.runtime.sendMessage({
    type: "tabwire_approval_get",
    challengeId,
  })) as { ok?: boolean; challenge?: PublicChallengeView; error?: string } | undefined;

  if (!resp?.ok || !resp.challenge) {
    showError(resp?.error || "Challenge expired or already resolved.");
    return;
  }

  const c = resp.challenge;
  catBadge.textContent = c.categoryLabel;
  originVal.textContent = c.origin;
  reasonVal.textContent = c.reason;
  digestVal.textContent = `sha256:${c.digestShort}`;
  summaryVal.textContent = c.summary;
  detailVal.textContent = c.detail || "(no extra payload)";
  sessionRow.hidden = !c.allowSessionGrant;
  hitlLock.hidden = c.allowSessionGrant;

  const updateTimer = () => {
    const leftMs = Math.max(0, c.expiresAt - Date.now());
    const pct = c.timeoutMs > 0 ? Math.max(0, Math.min(100, (leftMs / c.timeoutMs) * 100)) : 0;
    timerBar.style.width = `${pct.toFixed(1)}%`;
    countdownVal.textContent = `${Math.ceil(leftMs / 1000)}s`;
    if (leftMs <= 0 && !decided) {
      if (timerHandle !== null) clearInterval(timerHandle);
      showError("Approval timed out — action denied.");
    }
  };
  updateTimer();
  timerHandle = setInterval(updateTimer, 250);
  denyBtn.focus();
}

void init();
