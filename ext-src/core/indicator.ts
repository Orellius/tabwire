// Sleek, non-intrusive Agent-Active Indicator injected in the ISOLATED world.
// Uses a closed Shadow DOM mounted on document.documentElement (never inside <body>)
// so page CSS cannot break it, page scripts cannot spoof it, and innerText/snap stay 100% clean.
import type { IndicatorStyle } from "./protocol";

export interface IndicatorUpdateArgs {
  mode: "active" | "cdp" | "idle" | "hide";
  label: string;
  style: IndicatorStyle;
  idleMs: number;
  owned?: boolean;
}

/**
 * Self-contained function executed inside the tab's ISOLATED world via `scripting.executeScript`.
 * MUST NOT capture any outer closure references!
 */
export function injectedIndicatorUpdater(opts: IndicatorUpdateArgs): boolean {
  const HOST_ID = "__tabwire_indicator_host__";
  const STATE_KEY = "__tabwire_indicator_ctrl__";
  const FAVICON_ATTR = "data-tabwire-favicon";
  const SAVED_REL_ATTR = "data-tabwire-saved-rel";
  const ACTIVE_PREFIX = "● ";
  const RESTING_PREFIX = "○ ";

  type CueState = "active" | "cdp" | "resting";

  type Ctrl = {
    host: HTMLElement;
    frame: HTMLElement;
    pill: HTMLElement;
    statusEl: HTMLElement;
    dotEl: HTMLElement;
    timer: number | null;
    tabMarked: boolean;
    addedTitlePrefix: boolean;
    lastIconMode: string;
  };

  // Exact Tabwire Rail-Switch mark from assets/logo.svg with live-state ring & dot
  const makeTabFaviconHref = (state: CueState): string => {
    const isCdp = state === "cdp";
    const isResting = state === "resting";
    const stroke = isCdp ? "%23F59E0B" : isResting ? "%233F3F46" : "%2338BDF8";
    const dot = isCdp
      ? `<circle cx='212' cy='46' r='34' fill='%23F59E0B' stroke='%23FEF3C7' stroke-width='10'/>`
      : isResting
        ? `<circle cx='212' cy='46' r='22' fill='%230284C7'/>`
        : `<circle cx='212' cy='46' r='34' fill='%2338BDF8' stroke='%23E0F2FE' stroke-width='10'/>`;
    return (
      `data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 256 256'>` +
      `<rect x='10' y='10' width='236' height='236' rx='56' fill='%2309090B' stroke='${stroke}' stroke-width='18'/>` +
      `<path d='M138 66H196C200.4 66 204 69.6 204 74V92C204 96.4 200.4 100 196 100H157L138 66Z' fill='%2352525B'/>` +
      `<path d='M52 164C52 159.6 55.6 156 60 156H99L118 190H60C55.6 190 52 186.4 52 182V164Z' fill='%2352525B'/>` +
      `<path d='M52 74C52 69.6 55.6 66 60 66H112C117.8 66 123.1 69.1 126 74.1L160 134C162.9 139 168.2 142 174 142H196C200.4 142 204 145.6 204 150V182C204 186.4 200.4 190 196 190H144C138.2 190 132.9 186.9 130 181.9L96 122C93.1 117 87.8 114 82 114H60C55.6 114 52 110.4 52 106V74Z' fill='%23FAFAFA'/>` +
      `${dot}</svg>`
    );
  };

  const applyTabCue = (c: Ctrl, state: CueState) => {
    if (!c.tabMarked) {
      const existing = Array.from(document.querySelectorAll<HTMLLinkElement>('link[rel*="icon"]'));
      for (const link of existing) {
        if (link.hasAttribute(FAVICON_ATTR)) continue;
        const origRel = link.getAttribute("rel");
        if (origRel && !link.hasAttribute(SAVED_REL_ATTR)) {
          link.setAttribute(SAVED_REL_ATTR, origRel);
          link.setAttribute("rel", "tabwire-saved-icon");
        }
      }
      c.tabMarked = true;
    }
    if (c.lastIconMode !== state) {
      let badgeLink = document.querySelector<HTMLLinkElement>(`link[${FAVICON_ATTR}="1"]`);
      if (!badgeLink) {
        badgeLink = document.createElement("link");
        badgeLink.setAttribute(FAVICON_ATTR, "1");
        badgeLink.setAttribute("rel", "icon");
        badgeLink.setAttribute("type", "image/svg+xml");
        (document.head || document.documentElement).appendChild(badgeLink);
      }
      badgeLink.setAttribute("href", makeTabFaviconHref(state));
      c.lastIconMode = state;
    }
    const wantPrefix = state === "resting" ? RESTING_PREFIX : ACTIVE_PREFIX;
    if (document.title) {
      let baseTitle = document.title;
      if (baseTitle.startsWith(ACTIVE_PREFIX)) {
        baseTitle = baseTitle.slice(ACTIVE_PREFIX.length);
      } else if (baseTitle.startsWith(RESTING_PREFIX)) {
        baseTitle = baseTitle.slice(RESTING_PREFIX.length);
      }
      const nextTitle = `${wantPrefix}${baseTitle}`;
      if (document.title !== nextTitle) {
        document.title = nextTitle;
      }
      c.addedTitlePrefix = true;
    }
  };

  const restoreTabCue = (c?: Ctrl) => {
    const badgeLink = document.querySelector<HTMLLinkElement>(`link[${FAVICON_ATTR}="1"]`);
    if (badgeLink) badgeLink.remove();
    const saved = Array.from(document.querySelectorAll<HTMLLinkElement>(`link[${SAVED_REL_ATTR}]`));
    for (const link of saved) {
      const orig = link.getAttribute(SAVED_REL_ATTR);
      if (orig) link.setAttribute("rel", orig);
      link.removeAttribute(SAVED_REL_ATTR);
    }
    if (c?.addedTitlePrefix) {
      if (document.title.startsWith(ACTIVE_PREFIX)) {
        document.title = document.title.slice(ACTIVE_PREFIX.length);
      } else if (document.title.startsWith(RESTING_PREFIX)) {
        document.title = document.title.slice(RESTING_PREFIX.length);
      }
    }
    if (c) {
      c.tabMarked = false;
      c.addedTitlePrefix = false;
      c.lastIconMode = "";
    }
  };

  const w = window as unknown as Record<string, unknown>;
  let ctrl = w[STATE_KEY] as Ctrl | undefined;

  if (opts.mode === "hide") {
    if (ctrl) {
      if (ctrl.timer !== null) {
        clearTimeout(ctrl.timer);
        ctrl.timer = null;
      }
      ctrl.host.style.display = "none";
    }
    if (!opts.owned) {
      restoreTabCue(ctrl);
    }
    return true;
  }

  if (opts.style === "badge") {
    if (ctrl) {
      if (ctrl.timer !== null) {
        clearTimeout(ctrl.timer);
        ctrl.timer = null;
      }
      ctrl.host.style.display = "none";
    }
    if (opts.owned) {
      const stub = ctrl ?? {
        host: document.documentElement,
        frame: document.documentElement,
        pill: document.documentElement,
        statusEl: document.documentElement,
        dotEl: document.documentElement,
        timer: null,
        tabMarked: false,
        addedTitlePrefix: false,
        lastIconMode: "",
      };
      applyTabCue(stub, opts.mode === "cdp" ? "cdp" : opts.mode === "idle" ? "resting" : "active");
    } else {
      restoreTabCue(ctrl);
    }
    return true;
  }

  if (!ctrl || !ctrl.host.isConnected) {
    if (ctrl?.timer !== null && ctrl?.timer !== undefined) {
      clearTimeout(ctrl.timer);
      ctrl.timer = null;
    }
    const existing = document.getElementById(HOST_ID);
    if (existing) existing.remove();

    const host = document.createElement("div");
    host.id = HOST_ID;
    host.setAttribute("data-tabwire-ui", "1");
    host.style.cssText =
      "position:fixed;inset:0;pointer-events:none;z-index:2147483647;display:block;contain:layout style;";

    const shadow = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = `
      @keyframes tw-pulse {
        0%, 100% { opacity: 0.72; }
        50% { opacity: 1; }
      }
      .tw-frame {
        position: fixed;
        inset: 0;
        pointer-events: none;
        box-sizing: border-box;
        border: 2px solid rgba(56, 189, 248, 0.78);
        box-shadow: inset 0 0 18px rgba(56, 189, 248, 0.20);
        transition: opacity 220ms ease, border-color 180ms ease, box-shadow 180ms ease;
      }
      .tw-frame.cdp {
        border-color: rgba(245, 158, 11, 0.86);
        box-shadow: inset 0 0 22px rgba(245, 158, 11, 0.24);
      }
      .tw-pill {
        position: fixed;
        top: 12px;
        right: 14px;
        pointer-events: auto;
        display: inline-flex;
        align-items: center;
        gap: 8px;
        padding: 5px 7px 5px 10px;
        border-radius: 7px;
        background: rgba(9, 9, 11, 0.92);
        backdrop-filter: blur(10px);
        -webkit-backdrop-filter: blur(10px);
        border: 1px solid rgba(56, 189, 248, 0.48);
        box-shadow: 0 8px 24px rgba(0, 0, 0, 0.42), 0 0 0 1px rgba(255, 255, 255, 0.04) inset;
        color: #FAFAFA;
        font: 600 12px/1 -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", system-ui, sans-serif;
        letter-spacing: 0.01em;
        user-select: none;
        transition: opacity 220ms ease, transform 220ms ease, border-color 180ms ease;
      }
      .tw-pill.cdp {
        border-color: rgba(245, 158, 11, 0.65);
      }
      .tw-pill.resting {
        opacity: 0.42;
        border-color: rgba(56, 189, 248, 0.28);
      }
      .tw-pill.resting:hover {
        opacity: 1;
      }
      .tw-dot.resting {
        animation: none;
        opacity: 0.65;
        box-shadow: none;
      }
      .tw-logo-wrap {
        position: relative;
        width: 18px;
        height: 18px;
        flex-shrink: 0;
        display: inline-flex;
        align-items: center;
        justify-content: center;
      }
      .tw-logo {
        width: 18px;
        height: 18px;
        display: block;
      }
      .tw-dot {
        position: absolute;
        top: -2px;
        right: -2px;
        width: 6px;
        height: 6px;
        border-radius: 999px;
        background: #38BDF8;
        box-shadow: 0 0 8px #38BDF8;
        border: 1px solid #09090B;
        animation: tw-pulse 1.2s ease-in-out infinite;
        flex-shrink: 0;
      }
      .tw-dot.cdp {
        background: #F59E0B;
        box-shadow: 0 0 8px #F59E0B;
      }
      .tw-brand {
        color: #FAFAFA;
        font-weight: 700;
      }
      .tw-sep {
        color: rgba(161, 161, 170, 0.55);
      }
      .tw-status {
        color: #93C5FD;
        font-weight: 500;
        max-width: 170px;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
      }
      .tw-pill.cdp .tw-status {
        color: #FCD34D;
      }
      .tw-pause {
        margin-left: 2px;
        padding: 4px 8px;
        border-radius: 5px;
        border: 1px solid rgba(248, 113, 113, 0.45);
        background: rgba(239, 68, 68, 0.16);
        color: #FCA5A5;
        font: 600 11px/1 inherit;
        cursor: pointer;
        transition: background 120ms ease, color 120ms ease;
      }
      .tw-pause:hover {
        background: rgba(239, 68, 68, 0.34);
        color: #FFFFFF;
      }
    `;

    const frame = document.createElement("div");
    frame.className = "tw-frame";

    const pill = document.createElement("div");
    pill.className = "tw-pill";

    const logoWrap = document.createElement("span");
    logoWrap.className = "tw-logo-wrap";

    const SVG_NS = "http://www.w3.org/2000/svg";
    const logoSvg = document.createElementNS(SVG_NS, "svg");
    logoSvg.setAttribute("class", "tw-logo");
    logoSvg.setAttribute("viewBox", "0 0 256 256");
    logoSvg.setAttribute("fill", "none");
    logoSvg.setAttribute("aria-hidden", "true");

    const bgRect = document.createElementNS(SVG_NS, "rect");
    bgRect.setAttribute("x", "8");
    bgRect.setAttribute("y", "8");
    bgRect.setAttribute("width", "240");
    bgRect.setAttribute("height", "240");
    bgRect.setAttribute("rx", "56");
    bgRect.setAttribute("fill", "#18181B");
    bgRect.setAttribute("stroke", "#27272A");
    bgRect.setAttribute("stroke-width", "6");

    const rail1 = document.createElementNS(SVG_NS, "path");
    rail1.setAttribute(
      "d",
      "M138 66 H196 C200.4 66 204 69.6 204 74 V92 C204 96.4 200.4 100 196 100 H157 L138 66 Z"
    );
    rail1.setAttribute("fill", "#52525B");

    const rail2 = document.createElementNS(SVG_NS, "path");
    rail2.setAttribute(
      "d",
      "M52 164 C52 159.6 55.6 156 60 156 H99 L118 190 H60 C55.6 190 52 186.4 52 182 V164 Z"
    );
    rail2.setAttribute("fill", "#52525B");

    const wire = document.createElementNS(SVG_NS, "path");
    wire.setAttribute(
      "d",
      "M52 74 C52 69.6 55.6 66 60 66 H112 C117.8 66 123.1 69.1 126 74.1 L160 134 C162.9 139 168.2 142 174 142 H196 C200.4 142 204 145.6 204 150 V182 C204 186.4 200.4 190 196 190 H144 C138.2 190 132.9 186.9 130 181.9 L96 122 C93.1 117 87.8 114 82 114 H60 C55.6 114 52 110.4 52 106 V74 Z"
    );
    wire.setAttribute("fill", "#FAFAFA");

    logoSvg.append(bgRect, rail1, rail2, wire);

    const dotEl = document.createElement("span");
    dotEl.className = "tw-dot";
    logoWrap.append(logoSvg, dotEl);

    const brand = document.createElement("span");
    brand.className = "tw-brand";
    brand.textContent = "Tabwire";

    const sep = document.createElement("span");
    sep.className = "tw-sep";
    sep.textContent = "•";

    const statusEl = document.createElement("span");
    statusEl.className = "tw-status";
    statusEl.textContent = "Active";

    const pauseBtn = document.createElement("button");
    pauseBtn.className = "tw-pause";
    pauseBtn.type = "button";
    pauseBtn.title = "Pause Tabwire immediately";
    pauseBtn.textContent = "Pause";
    pauseBtn.addEventListener("click", (ev) => {
      ev.stopPropagation();
      ev.preventDefault();
      const rt =
        (globalThis as unknown as { browser?: { runtime?: { sendMessage?: (m: unknown) => void } }; chrome?: { runtime?: { sendMessage?: (m: unknown) => void } } })
          .browser?.runtime ??
        (globalThis as unknown as { chrome?: { runtime?: { sendMessage?: (m: unknown) => void } } })
          .chrome?.runtime;
      try {
        rt?.sendMessage?.({ type: "tabwire_pause_from_pill" });
      } catch {
        // Ignore disconnected runtime
      }
      if (ctrl?.timer !== null && ctrl?.timer !== undefined) {
        clearTimeout(ctrl.timer);
        ctrl.timer = null;
      }
      host.style.display = "none";
      restoreTabCue(ctrl);
    });

    pill.append(logoWrap, brand, sep, statusEl, pauseBtn);
    shadow.append(style, frame, pill);
    (document.documentElement || document.body).appendChild(host);

    ctrl = {
      host,
      frame,
      pill,
      statusEl,
      dotEl,
      timer: null,
      tabMarked: false,
      addedTitlePrefix: false,
      lastIconMode: "",
    };
    w[STATE_KEY] = ctrl;
  }

  if (ctrl.timer !== null) {
    clearTimeout(ctrl.timer);
    ctrl.timer = null;
  }

  const isCdp = opts.mode === "cdp";
  const isIdle = opts.mode === "idle";
  const isOwned = Boolean(opts.owned);
  ctrl.host.style.display = "block";
  ctrl.frame.style.display = opts.style === "frame+pill" ? "block" : "none";
  ctrl.frame.classList.toggle("cdp", isCdp);
  ctrl.pill.classList.toggle("cdp", isCdp);
  ctrl.dotEl.classList.toggle("cdp", isCdp);
  ctrl.pill.classList.toggle("resting", isIdle && isOwned);
  ctrl.dotEl.classList.toggle("resting", isIdle && isOwned);
  ctrl.frame.style.opacity = isIdle ? (isOwned ? "0" : "0.25") : "1";
  ctrl.pill.style.opacity = isIdle && isOwned ? "" : "1";
  const cueState: CueState = isCdp ? "cdp" : isIdle ? "resting" : "active";
  ctrl.statusEl.textContent = opts.label || (isCdp ? "CDP Active" : isIdle ? "Agent tab" : "Active");
  applyTabCue(ctrl, cueState);

  if (opts.idleMs > 0) {
    const activeCtrl = ctrl;
    activeCtrl.timer = window.setTimeout(() => {
      activeCtrl.frame.style.opacity = "0";
      if (isOwned) {
        activeCtrl.pill.classList.remove("cdp");
        activeCtrl.dotEl.classList.remove("cdp");
        activeCtrl.pill.classList.add("resting");
        activeCtrl.dotEl.classList.add("resting");
        activeCtrl.pill.style.opacity = "";
        activeCtrl.statusEl.textContent = "Agent tab";
        applyTabCue(activeCtrl, "resting");
        return;
      }
      activeCtrl.pill.style.opacity = "0";
      restoreTabCue(activeCtrl);
      window.setTimeout(() => {
        if (activeCtrl.pill.style.opacity === "0") {
          activeCtrl.host.style.display = "none";
        }
      }, 240);
    }, opts.idleMs);
  }

  return true;
}
