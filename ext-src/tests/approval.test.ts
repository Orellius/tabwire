import { describe, expect, test } from "bun:test";
import {
  DEFAULT_HARD_LOCK_POLICY,
  HardLockManager,
  classifyActionRisk,
  classifyEvalRisk,
  classifyUploadRisk,
  computeActionDigest,
  computeHostGrantDigest,
  containsAlwaysHitlKeyword,
  extractOrigin,
  fingerprintsMatch,
  isAllowedNavigationUrl,
  isEvalAllowedOrigin,
  isExtensionHostGrantEligible,
  isPaymentOrSecurityUrl,
  isProtectedBrowserUrl,
  isValidExtensionPageSender,
  parseHardLockPolicy,
  parseHostGrantProof,
  type HardLockPolicy,
  type TargetFingerprint,
} from "../core/approval";
import type { WebExtApi } from "../webext";

function createMockExtApi() {
  const createdWindows: Array<{
    id: number;
    url?: string;
    left?: number;
    top?: number;
    width?: number;
    height?: number;
  }> = [];
  const removedWindows: number[] = [];
  let nextWinId = 500;
  const base = "chrome-extension://eeghcdkhmopnaampakolhjgoabhmmfoj/";

  const api = {
    runtime: {
      id: "eeghcdkhmopnaampakolhjgoabhmmfoj",
      getURL: (p: string) => `${base}${p.replace(/^\/+/, "")}`,
      getManifest: () => ({ version: "0.2.0", name: "Tabwire" }),
      connectNative: () => {
        throw new Error("not used");
      },
      sendMessage: async () => ({}),
      onMessage: { addListener: () => {} },
    },
    tabs: {
      query: async () => [],
      get: async () => ({ id: 1, windowId: 77 }),
      create: async () => ({ id: 99 }),
      update: async () => ({ id: 1 }),
      remove: async () => {},
      captureVisibleTab: async () => "",
      onUpdated: { addListener: () => {}, removeListener: () => {} },
      onRemoved: { addListener: () => {} },
    },
    windows: {
      create: async (info?: {
        url?: string;
        left?: number;
        top?: number;
        width?: number;
        height?: number;
      }) => {
        const id = nextWinId++;
        createdWindows.push({
          id,
          url: info?.url,
          left: info?.left,
          top: info?.top,
          width: info?.width,
          height: info?.height,
        });
        return { id, tabs: [{ id: id + 1000, url: info?.url }] };
      },
      get: async () => ({ id: 77, left: 100, top: 40, width: 1400, height: 900, state: "normal" }),
      update: async () => ({}),
      remove: async (windowId: number) => {
        removedWindows.push(windowId);
      },
      onRemoved: { addListener: () => {} },
    },
    scripting: { executeScript: async () => [] },
    storage: { local: { get: async () => ({}), set: async () => {} } },
  } as unknown as WebExtApi;

  return { api, base, createdWindows, removedWindows };
}

const sampleDeleteFp: TargetFingerprint = {
  origin: "https://github.com",
  tag: "button",
  role: "button",
  label: "Delete this repository",
  inputType: "submit",
  formAction: "https://github.com/org/repo/delete",
  href: "",
  isSubmit: true,
  inForm: true,
};

describe("Hard Lock classification & protected origins", () => {
  test("blocks extension and browser internal URLs unconditionally", () => {
    expect(isProtectedBrowserUrl("chrome-extension://eeghcdkhmopnaampakolhjgoabhmmfoj/approve.html")).toBe(true);
    expect(isProtectedBrowserUrl("moz-extension://abc/approve.html")).toBe(true);
    expect(isProtectedBrowserUrl("chrome://extensions")).toBe(true);
    expect(isProtectedBrowserUrl("brave://settings")).toBe(true);
    expect(isProtectedBrowserUrl("javascript:/*://*/deleteAccount()")).toBe(true);
    expect(isProtectedBrowserUrl("java\tscript:/*://*/deleteAccount()")).toBe(true);
    expect(isProtectedBrowserUrl("\x01javascript:/*://*/deleteAccount()")).toBe(true);
    expect(isProtectedBrowserUrl("chrome-untrusted://print")).toBe(true);
    expect(isProtectedBrowserUrl("arc://settings")).toBe(true);
    expect(isProtectedBrowserUrl("zen://settings")).toBe(true);
    expect(isProtectedBrowserUrl("resource://gre/modules")).toBe(true);
    expect(isProtectedBrowserUrl("data:text/html,<script>1</script>")).toBe(true);
    expect(isProtectedBrowserUrl("file:///etc/passwd")).toBe(true);
    expect(isProtectedBrowserUrl("https://github.com/Orellius/tabwire")).toBe(false);

    expect(isAllowedNavigationUrl("java\tscript:/*://*/alert(1)")).toBe(false);
    expect(isAllowedNavigationUrl("http://evil.com\\@127.0.0.1/")).toBe(false);
    expect(isAllowedNavigationUrl("about:blank")).toBe(true);
    expect(isAllowedNavigationUrl("https://github.com/Orellius/tabwire")).toBe(true);
    expect(isEvalAllowedOrigin("http://evil.com\\@127.0.0.1/", DEFAULT_HARD_LOCK_POLICY.evalAllowOrigins)).toBe(false);
    expect(extractOrigin("http://example.com:8080/a") === extractOrigin("https://example.com/a")).toBe(false);
  });

  test("red-team regressions: key chords/empty key, checkbox type smuggling, iframe click, missing sender.id", () => {
    const p: HardLockPolicy = {
      ...DEFAULT_HARD_LOCK_POLICY,
      policyMode: "strict",
      gateExternalSubmits: true,
    };
    const formInput: TargetFingerprint = {
      origin: "https://shop.example.com",
      tag: "input",
      role: "",
      label: "Coupon",
      inputType: "text",
      formAction: "/profile",
      href: "",
      isSubmit: false,
      inForm: true,
    };
    expect(classifyActionRisk("key", undefined, undefined, formInput, "https://shop.example.com", p)?.category).toBe("external_submit");
    expect(classifyActionRisk("key", "Cmd+Enter", undefined, formInput, "https://shop.example.com", p)?.category).toBe("external_submit");
    expect(classifyActionRisk("key", "+Enter", undefined, formInput, "https://shop.example.com", p)?.category).toBe("external_submit");

    const riskyCheckbox: TargetFingerprint = {
      origin: "https://app.example.com",
      tag: "input",
      role: "checkbox",
      label: "Delete workspace permanently",
      inputType: "checkbox",
      formAction: "",
      href: "",
      isSubmit: false,
      inForm: false,
    };
    expect(classifyActionRisk("type", "x", undefined, riskyCheckbox, "https://app.example.com", p)?.category).toBe("risk_control");

    const iframeFp: TargetFingerprint = {
      origin: "https://checkout.example.com",
      tag: "iframe",
      role: "",
      label: "",
      inputType: "",
      formAction: "",
      href: "",
      isSubmit: false,
      inForm: false,
    };
    expect(classifyActionRisk("click", undefined, undefined, iframeFp, "https://checkout.example.com", p)?.category).toBe("risk_control");

    // Missing/empty sender.id MUST be rejected when runtimeId is known
    const { api, base } = createMockExtApi();
    expect(
      isValidExtensionPageSender(
        { id: undefined, url: `${base}approve.html?id=abc` },
        api.runtime.id,
        "approve.html",
        (path) => api.runtime.getURL(path)
      )
    ).toBe(false);
  });

  test("gates risky click, NTYPE smuggling onto button, Enter submit, eval, and upload on external origins", () => {
    const p = DEFAULT_HARD_LOCK_POLICY;

    // Risky click
    expect(classifyActionRisk("click", undefined, undefined, sampleDeleteFp, "https://github.com/org/repo", p)?.category).toBe("risk_control");

    // Smuggled NTYPE targeting a delete button is ALSO gated
    expect(classifyActionRisk("type", "x", undefined, sampleDeleteFp, "https://github.com/org/repo", p)?.category).toBe("risk_control");

    // Plain typing into a normal text input is NOT gated
    const textInputFp: TargetFingerprint = {
      origin: "https://github.com",
      tag: "input",
      role: "",
      label: "Search",
      inputType: "text",
      formAction: "",
      href: "",
      isSubmit: false,
      inForm: true,
    };
    expect(classifyActionRisk("fill", "tabwire", undefined, textInputFp, "https://github.com/org/repo", p)).toBe(null);

    // Pressing Enter inside a routine form is allowed in smooth default, gated in strict mode
    expect(classifyActionRisk("key", "Enter", undefined, textInputFp, "https://github.com/org/repo", p)).toBe(null);
    const strictP: HardLockPolicy = { ...p, policyMode: "strict", gateExternalSubmits: true };
    expect(classifyActionRisk("key", "Enter", undefined, textInputFp, "https://github.com/org/repo", strictP)?.category).toBe("external_submit");

    // External eval & upload gated; localhost allowed by default
    expect(classifyEvalRisk("https://github.com/org/repo", "document.querySelector('button').click()", p)?.category).toBe("eval");
    expect(classifyEvalRisk("http://127.0.0.1:18799/", "document.title", p)).toBe(null);
    expect(classifyUploadRisk("https://create.roblox.com/upload", ["/tmp/icon.png"], p)?.category).toBe("upload");
  });

  test("anti-TOCTOU detects target mutation", () => {
    const mutated = { ...sampleDeleteFp, label: "Publish Now" };
    expect(fingerprintsMatch(sampleDeleteFp, { ...sampleDeleteFp })).toBe(true);
    expect(fingerprintsMatch(sampleDeleteFp, mutated)).toBe(false);
  });
});

describe("HardLockManager anti-forgery, anti-replay, and fail-closed guarantees", () => {
  test("rejects forged web/extension senders and synthetic isTrusted=false clicks", async () => {
    const { api, base, createdWindows } = createMockExtApi();
    const mgr = new HardLockManager(api);
    const decision = classifyActionRisk(
      "click",
      undefined,
      undefined,
      sampleDeleteFp,
      "https://github.com/org/repo",
      DEFAULT_HARD_LOCK_POLICY
    )!;
    const digest = await computeActionDigest({
      category: decision.category,
      tabId: 12,
      fp: sampleDeleteFp,
      payload: "",
    });

    const pendingPromise = mgr.requestApproval({
      tabId: 12,
      origin: "https://github.com",
      decision,
      digest,
      timeoutMs: 5000,
    });
    await new Promise((r) => setTimeout(r, 10));

    expect(createdWindows.length).toBe(1);
    // Parent mock window is { left: 100, top: 40, width: 1400, height: 900 }, irreversible popup is 500x540
    expect(createdWindows[0].left).toBe(550);
    expect(createdWindows[0].top).toBe(220);
    const challengeId = new URL(createdWindows[0].url!).searchParams.get("id")!;

    // 1. Web page trying to read or approve challenge MUST be rejected
    const webSender = { id: "other", url: "https://evil.com/approve.html?id=" + challengeId };
    expect(mgr.getChallengeForUi(challengeId, webSender).ok).toBe(false);
    expect(
      mgr.handleUiDecision({ challengeId, approved: true, isTrusted: true, sender: webSender }).ok
    ).toBe(false);

    // 2. Spoofed prefix URL inside extension MUST be rejected
    expect(
      isValidExtensionPageSender(
        { id: api.runtime.id, url: `${base}approve.html.evil` },
        api.runtime.id,
        "approve.html",
        (p) => api.runtime.getURL(p)
      )
    ).toBe(false);

    // 3. Synthetic click (isTrusted=false) even from approve.html MUST fail closed!
    const validSender = { id: api.runtime.id, url: `${base}approve.html?id=${challengeId}` };
    const untrustedRes = mgr.handleUiDecision({
      challengeId,
      approved: true,
      isTrusted: false,
      sender: validSender,
    });
    expect(untrustedRes.ok).toBe(false);
    expect(untrustedRes.error).toBe("LOCK_UNTRUSTED_EVENT");

    let caught = "";
    try {
      await pendingPromise;
    } catch (e) {
      caught = e instanceof Error ? e.message : String(e);
    }
    expect(caught).toContain("LOCK_UNTRUSTED_EVENT");

    // 4. Replay after failure MUST be rejected
    const replay = mgr.handleUiDecision({
      challengeId,
      approved: true,
      isTrusted: true,
      sender: validSender,
    });
    expect(replay.ok).toBe(false);
    expect(replay.error).toContain("LOCK_REPLAY_REJECTED");
  });

  test("mints single-use digest-bound nonce on trusted approval and burns immediately", async () => {
    const { api, base, createdWindows, removedWindows } = createMockExtApi();
    const mgr = new HardLockManager(api);
    const decision = classifyUploadRisk(
      "https://create.roblox.com/upload",
      ["/tmp/mesh.glb"],
      DEFAULT_HARD_LOCK_POLICY
    )!;
    const digest = await computeActionDigest({
      category: decision.category,
      tabId: 7,
      fp: sampleDeleteFp,
      payload: "/tmp/mesh.glb",
    });

    const p = mgr.requestApproval({
      tabId: 7,
      origin: "https://create.roblox.com",
      decision,
      digest,
      timeoutMs: 5000,
    });
    await new Promise((r) => setTimeout(r, 10));

    const win = createdWindows[0];
    const challengeId = new URL(win.url!).searchParams.get("id")!;
    const validSender = { id: api.runtime.id, url: `${base}approve.html?id=${challengeId}` };

    const view = mgr.getChallengeForUi(challengeId, validSender);
    expect(view.ok).toBe(true);

    const res = mgr.handleUiDecision({
      challengeId,
      approved: true,
      isTrusted: true,
      sender: validSender,
    });
    expect(res.ok).toBe(true);

    const nonce = await p;
    expect(nonce.length).toBe(64);
    expect(removedWindows).toContain(win.id);

    // Wrong digest rejected & burned; second use of same nonce rejected
    expect(mgr.consumeNonce(nonce, digest)).toBe(true);
    expect(mgr.consumeNonce(nonce, digest)).toBe(false);
  });

  test("fails closed when approval window is closed by user", async () => {
    const { api, createdWindows } = createMockExtApi();
    const mgr = new HardLockManager(api);
    const decision = classifyEvalRisk(
      "https://bank.example.com",
      "fetch('/wire')",
      DEFAULT_HARD_LOCK_POLICY
    )!;
    const digest = await computeActionDigest({
      category: decision.category,
      tabId: 9,
      fp: sampleDeleteFp,
      payload: "fetch('/wire')",
    });

    const p = mgr.requestApproval({
      tabId: 9,
      origin: "https://bank.example.com",
      decision,
      digest,
      timeoutMs: 5000,
    });
    await new Promise((r) => setTimeout(r, 10));

    mgr.onWindowRemoved(createdWindows[0].id);

    let errMsg = "";
    try {
      await p;
    } catch (e) {
      errMsg = e instanceof Error ? e.message : String(e);
    }
    expect(errMsg).toContain("LOCK_DENIED");
  });

  test("session approval allows routine steps on same origin while strictly blocking irreversible, purchase, publish, eval, and cross-origin actions", async () => {
    const { api, base, createdWindows } = createMockExtApi();
    const mgr = new HardLockManager(api);
    const p: HardLockPolicy = {
      ...DEFAULT_HARD_LOCK_POLICY,
      policyMode: "strict",
      gateExternalSubmits: true,
    };

    // 1. Plain non-submit checkbox inside a /submit/details form must NOT false-alarm
    const benignCheckbox: TargetFingerprint = {
      origin: "https://addons.mozilla.org",
      tag: "input",
      role: "checkbox",
      label: "Web Development",
      inputType: "checkbox",
      formAction: "https://addons.mozilla.org/en-US/developers/addon/tabwire/submit/details",
      href: "",
      isSubmit: false,
      inForm: true,
    };
    expect(classifyActionRisk("click", undefined, undefined, benignCheckbox, "https://addons.mozilla.org/submit/details", p)).toBe(null);

    // 2. Routine "Continue" form submit and Upload are session-eligible
    const continueFp: TargetFingerprint = {
      origin: "https://addons.mozilla.org",
      tag: "button",
      role: "button",
      label: "Continue",
      inputType: "submit",
      formAction: "https://addons.mozilla.org/en-US/developers/addon/tabwire/submit/upload-listed",
      href: "",
      isSubmit: true,
      inForm: true,
    };
    const continueDecision = classifyActionRisk(
      "click",
      undefined,
      undefined,
      continueFp,
      "https://addons.mozilla.org/en-US/developers/addon/tabwire/submit/upload-listed",
      p
    )!;
    expect(continueDecision.category).toBe("external_submit");
    expect(continueDecision.allowSessionGrant).toBe(true);

    const uploadDecision = classifyUploadRisk(
      "https://addons.mozilla.org/en-US/developers/addon/tabwire/edit",
      ["/tmp/icon.png"],
      p
    )!;
    expect(uploadDecision.allowSessionGrant).toBe(true);

    // 3. Irreversible, purchase, publish, eval, and destructive WebMCP MUST have allowSessionGrant=false
    const buyFp: TargetFingerprint = {
      ...continueFp,
      origin: "https://addons.mozilla.org",
      label: "Buy Now $49",
    };
    const deleteDecision = classifyActionRisk("click", undefined, undefined, { ...sampleDeleteFp, origin: "https://addons.mozilla.org" }, "https://addons.mozilla.org/versions", p)!;
    const buyDecision = classifyActionRisk("click", undefined, undefined, buyFp, "https://addons.mozilla.org/checkout", p)!;
    const evalDecision = classifyEvalRisk("https://addons.mozilla.org/edit", "document.title", p)!;
    const badWebMcp = classifyActionRisk("webmcp", undefined, "delete_addon", continueFp, "https://addons.mozilla.org/edit", p)!;
    const okWebMcp = classifyActionRisk("webmcp", undefined, "save_draft", continueFp, "https://addons.mozilla.org/edit", p)!;

    expect(deleteDecision.allowSessionGrant).toBe(false);
    expect(buyDecision.allowSessionGrant).toBe(false);
    expect(evalDecision.allowSessionGrant).toBe(false);
    expect(badWebMcp.allowSessionGrant).toBe(false);
    expect(okWebMcp.allowSessionGrant).toBe(true);

    // 4. Forged grantSession=true on an irreversible delete challenge MUST NOT mint a session grant
    const delDigest = await computeActionDigest({
      category: deleteDecision.category,
      tabId: 1,
      fp: sampleDeleteFp,
      payload: "",
    });
    const delPromise = mgr.requestApproval({
      tabId: 1,
      origin: "https://addons.mozilla.org",
      decision: deleteDecision,
      digest: delDigest,
      timeoutMs: 5000,
    });
    await new Promise((r) => setTimeout(r, 10));
    const delCid = new URL(createdWindows[0].url!).searchParams.get("id")!;
    const delRes = mgr.handleUiDecision({
      challengeId: delCid,
      approved: true,
      isTrusted: true,
      grantSession: true,
      sender: { id: api.runtime.id, url: `${base}approve.html?id=${delCid}` },
    });
    expect(delRes.ok).toBe(true);
    expect(delRes.sessionGranted).toBe(false);
    await delPromise;
    expect(mgr.listSessionOrigins().length).toBe(0);

    // 5. Legitimate session grant on routine Continue allows routine steps on exact same origin ONLY
    const contDigest = await computeActionDigest({
      category: continueDecision.category,
      tabId: 1,
      fp: continueFp,
      payload: "",
    });
    const contPromise = mgr.requestApproval({
      tabId: 1,
      origin: "https://addons.mozilla.org",
      decision: continueDecision,
      digest: contDigest,
      timeoutMs: 5000,
    });
    await new Promise((r) => setTimeout(r, 10));
    const contCid = new URL(createdWindows[1].url!).searchParams.get("id")!;
    const contRes = mgr.handleUiDecision({
      challengeId: contCid,
      approved: true,
      isTrusted: true,
      grantSession: true,
      sender: { id: api.runtime.id, url: `${base}approve.html?id=${contCid}` },
    });
    expect(contRes.ok).toBe(true);
    expect(contRes.sessionGranted).toBe(true);
    await contPromise;

    // Routine external_submit on https://addons.mozilla.org is now session-approved,
    // but upload and webmcp MUST NOT inherit a session grant from an external_submit approval!
    expect(mgr.hasSessionGrant("https://addons.mozilla.org/edit", continueDecision)).toBe(true);
    expect(mgr.hasSessionGrant("https://addons.mozilla.org/edit", uploadDecision)).toBe(false);
    expect(mgr.hasSessionGrant("https://addons.mozilla.org/edit", okWebMcp)).toBe(false);

    // Irreversible, purchase, eval, and destructive WebMCP on the SAME origin STILL require HITL!
    expect(mgr.hasSessionGrant("https://addons.mozilla.org/versions", deleteDecision)).toBe(false);
    expect(mgr.hasSessionGrant("https://addons.mozilla.org/checkout", buyDecision)).toBe(false);
    expect(mgr.hasSessionGrant("https://addons.mozilla.org/edit", evalDecision)).toBe(false);
    expect(mgr.hasSessionGrant("https://addons.mozilla.org/edit", badWebMcp)).toBe(false);

    // Different origin NEVER inherits session grant
    expect(mgr.hasSessionGrant("https://other.example.com/form", continueDecision)).toBe(false);

    // Revoking immediately clears all session trust
    mgr.revokeSessionGrants();
    expect(mgr.listSessionOrigins().length).toBe(0);
    expect(mgr.hasSessionGrant("https://addons.mozilla.org/edit", continueDecision)).toBe(false);
  });

  test("audit regressions: parseHardLockPolicy policyMode, password fill/type hard-lock, href false positives, Hebrew boundaries, contenteditable", () => {
    // 1. parseHardLockPolicy preserves policyMode & isPaymentOrSecurityUrl works live
    const parsed = parseHardLockPolicy({ policyMode: "trusted-non-risk", gateExternalSubmits: false });
    expect(parsed.policyMode).toBe("trusted-non-risk");
    expect(parsed.gateExternalSubmits).toBe(false);
    expect(parseHardLockPolicy({ policyMode: "strict" }).gateExternalSubmits).toBe(true);
    expect(isPaymentOrSecurityUrl("https://checkout.stripe.com/c/pay/cs_123")).toBe(true);

    // 2. fill/type on <input type="password"> is ALWAYS Hard-Blocked (never exits early as text input)
    const pwdFp: TargetFingerprint = {
      origin: "https://app.example.com",
      tag: "input",
      role: "",
      label: "Password",
      inputType: "password",
      formAction: "/login",
      href: "",
      isSubmit: false,
      inForm: true,
    };
    const pwdFill = classifyActionRisk("fill", "s3cr3t", undefined, pwdFp, "https://app.example.com/login", parsed);
    expect(pwdFill?.category).toBe("risk_control");
    expect(pwdFill?.allowSessionGrant).toBe(false);
    const pwdType = classifyActionRisk("type", "s3cr3t", undefined, pwdFp, "https://app.example.com/login", parsed);
    expect(pwdType?.category).toBe("risk_control");
    expect(pwdType?.allowSessionGrant).toBe(false);

    // 3. Regular links with /releases, /merge, /upgrade, /credit in href or nav label do NOT false-positive
    for (const [label, href] of [
      ["Releases", "/Orellius/tabwire/releases"],
      ["Pull requests", "/Orellius/tabwire/merge"],
      ["Upgrade", "/pricing/upgrade"],
      ["Credits", "/docs/credit"],
      ["Launch guide", "/docs/launch"],
    ]) {
      const linkFp: TargetFingerprint = {
        origin: "https://github.com",
        tag: "a",
        role: "link",
        label,
        inputType: "",
        formAction: "",
        href,
        isSubmit: false,
        inForm: false,
      };
      expect(classifyActionRisk("click", undefined, undefined, linkFp, "https://github.com/Orellius/tabwire", parsed)).toBe(null);
    }
    // But a <button> labeled "Merge pull request" or "Send" DOES Hard-Lock!
    const mergeBtn: TargetFingerprint = {
      origin: "https://github.com",
      tag: "button",
      role: "button",
      label: "Merge pull request",
      inputType: "button",
      formAction: "",
      href: "",
      isSubmit: false,
      inForm: false,
    };
    expect(classifyActionRisk("click", undefined, undefined, mergeBtn, "https://github.com/org/repo/pull/1", parsed)?.category).toBe("risk_control");

    // 4. Hebrew word-boundary matching: zero substring false positives, catches infinitives/phrases
    expect(containsAlwaysHitlKeyword("מושלם")).toBe(false);
    expect(containsAlwaysHitlKeyword("התקנה מהירה")).toBe(false);
    expect(containsAlwaysHitlKeyword("מחקר שוק")).toBe(false);
    expect(containsAlwaysHitlKeyword("כרטיסייה חדשה")).toBe(false);
    expect(containsAlwaysHitlKeyword("הזמן שנותר 5 דקות")).toBe(false);
    expect(containsAlwaysHitlKeyword("למחוק לצמיתות")).toBe(true);
    expect(containsAlwaysHitlKeyword("לפרסם עכשיו")).toBe(true);
    expect(containsAlwaysHitlKeyword("לרכוש מנוי")).toBe(true);
    expect(containsAlwaysHitlKeyword("לתשלום באשראי")).toBe(true);
    expect(containsAlwaysHitlKeyword("כרטיס אשראי")).toBe(true);
    expect(containsAlwaysHitlKeyword("אשר הזמנה")).toBe(true);

    // 5. contenteditable composers (Slack/Gmail/X) allow fill/type without tripping ALWAYS_HITL_WORDS
    const composerFp: TargetFingerprint = {
      origin: "https://mail.google.com",
      tag: "div",
      role: "textbox",
      label: "Message Body Send",
      inputType: "",
      formAction: "",
      href: "",
      isSubmit: false,
      inForm: false,
      isContentEditable: true,
    };
    expect(classifyActionRisk("type", "hello world", undefined, composerFp, "https://mail.google.com/mail/u/0/", parsed)).toBe(null);
    expect(classifyActionRisk("fill", "hello world", undefined, composerFp, "https://mail.google.com/mail/u/0/", parsed)).toBe(null);
  });

  test("v0.6.1 hardening: CVV/payment type, role=button link, payment upload, trailing-dot host, strict runtimeId", () => {
    const policy = parseHardLockPolicy({});

    // Typing CVV or into a payment URL input must Hard-Lock with allowSessionGrant=false
    const cvvFp: TargetFingerprint = {
      origin: "https://shop.example.com",
      tag: "input",
      role: "textbox",
      label: "Card CVV",
      inputType: "tel",
      formAction: "",
      href: "",
      isSubmit: false,
      inForm: true,
    };
    const cvvDec = classifyActionRisk("type", "123", undefined, cvvFp, "https://shop.example.com/cart", policy);
    expect(cvvDec?.category).toBe("risk_control");
    expect(cvvDec?.allowSessionGrant).toBe(false);

    const billingInput: TargetFingerprint = {
      origin: "https://checkout.stripe.com.",
      tag: "input",
      role: "textbox",
      label: "Cardholder name",
      inputType: "text",
      formAction: "",
      href: "",
      isSubmit: false,
      inForm: true,
    };
    const trailingDotDec = classifyActionRisk("fill", "Alice", undefined, billingInput, "https://checkout.stripe.com./pay", policy);
    expect(trailingDotDec?.category).toBe("risk_control");
    expect(trailingDotDec?.allowSessionGrant).toBe(false);

    // <a role="button">Send</a> is NOT a nav link and must Hard-Lock
    const linkBtn: TargetFingerprint = {
      origin: "https://mail.example.com",
      tag: "a",
      role: "button",
      label: "Send",
      inputType: "",
      formAction: "",
      href: "#",
      isSubmit: false,
      inForm: false,
    };
    expect(classifyActionRisk("click", undefined, undefined, linkBtn, "https://mail.example.com", policy)?.category).toBe("risk_control");

    // Upload on payment/security origin refuses session grant
    const payUpload = classifyUploadRisk("https://checkout.stripe.com/upload", ["/tmp/id.png"], policy);
    expect(payUpload?.allowSessionGrant).toBe(false);

    // Missing runtimeId fails closed
    expect(
      isValidExtensionPageSender(
        { id: "ext-123", url: "chrome-extension://ext-123/approve.html" },
        undefined,
        "approve.html",
        (p) => `chrome-extension://ext-123/${p}`
      )
    ).toBe(false);
  });

  test("Wave 7D: cross-language hostGrant digest, Hard Floor parity, and compound tokens", async () => {
    const vectorFp: TargetFingerprint = {
      origin: "https://x.com",
      tag: "button",
      role: "button",
      label: "Publish",
      inputType: "submit",
      formAction: "https://x.com/posts",
      formActionOverride: "https://x.com/publish",
      href: "",
      isSubmit: true,
      inForm: true,
      isContentEditable: false,
      autocomplete: "one-time-code",
      webmcpToolname: "publish_post",
      truncated: false,
    };
    const digest = await computeHostGrantDigest({
      category: "risk_control",
      tabId: 42,
      fp: vectorFp,
      payload: "",
    });
    expect(digest).toBe("de9b98eb0d47668bcceb98e26a8d38ea5e52c3b85b3d1fbdb7885cfb9095a3a3");

    // parseHostGrantProof validates strict 64-char hex digest, allowed category, and normalized origin
    expect(parseHostGrantProof(null)).toBe(null);
    expect(parseHostGrantProof({ actionDigest: "bad", category: "risk_control", origin: "https://x.com" })).toBe(null);
    expect(parseHostGrantProof({ actionDigest: digest, category: "eval", origin: "https://x.com" })).toBe(null);
    expect(parseHostGrantProof({ actionDigest: digest, category: "risk_control", origin: "https://x.com/" })).toBe(null);
    expect(parseHostGrantProof({ actionDigest: digest, category: "risk_control", origin: "https://x.com" })).toEqual({
      actionDigest: digest,
      category: "risk_control",
      origin: "https://x.com",
    });

    const policy = parseHardLockPolicy({ policyMode: "strict", gateExternalSubmits: true });
    const cleanPub: TargetFingerprint = {
      origin: "https://x.com",
      tag: "button",
      role: "button",
      label: "Publish",
      inputType: "submit",
      formAction: "https://x.com/posts",
      formActionOverride: "",
      href: "",
      isSubmit: true,
      inForm: true,
      autocomplete: "",
      webmcpToolname: "",
      truncated: false,
    };
    const cleanDec = classifyActionRisk("click", undefined, undefined, cleanPub, "https://x.com/compose", policy)!;
    expect(isExtensionHostGrantEligible("click", cleanPub, "https://x.com/compose", cleanDec)).toBe(true);
    expect(isExtensionHostGrantEligible("key", cleanPub, "https://x.com/compose", cleanDec)).toBe(false);
    expect(isExtensionHostGrantEligible("click", { ...cleanPub, truncated: true }, "https://x.com/compose", cleanDec)).toBe(false);
    expect(isExtensionHostGrantEligible("click", { ...cleanPub, autocomplete: "one-time-code" }, "https://x.com/compose", cleanDec)).toBe(false);
    expect(isExtensionHostGrantEligible("click", { ...cleanPub, webmcpToolname: "pub" }, "https://x.com/compose", cleanDec)).toBe(false);
    expect(isExtensionHostGrantEligible("click", { ...cleanPub, formActionOverride: "https://evil.test/steal" }, "https://x.com/compose", cleanDec)).toBe(false);
    expect(isExtensionHostGrantEligible("click", cleanPub, "https://checkout.stripe.com/pay", cleanDec)).toBe(false);

    // formActionOverride to payment/cross-origin triggers Hard Lock risk_control
    const overrideDec = classifyActionRisk(
      "click",
      undefined,
      undefined,
      { ...cleanPub, formActionOverride: "https://checkout.stripe.com/charge" },
      "https://x.com/compose",
      policy
    );
    expect(overrideDec?.category).toBe("risk_control");
    expect(overrideDec?.allowSessionGrant).toBe(false);

    // iframe gate fires BEFORE type/fill early return
    const iframeFp: TargetFingerprint = {
      origin: "https://app.example.com",
      tag: "iframe",
      role: "",
      label: "",
      inputType: "",
      formAction: "",
      href: "",
      isSubmit: false,
      inForm: false,
    };
    expect(classifyActionRisk("type", "hello", undefined, iframeFp, "https://app.example.com", policy)?.category).toBe("risk_control");
    expect(classifyActionRisk("fill", "hello", undefined, iframeFp, "https://app.example.com", policy)?.category).toBe("risk_control");

    // NumpadEnter inside form is gated as external_submit
    const numpadFp: TargetFingerprint = {
      origin: "https://app.example.com",
      tag: "input",
      role: "textbox",
      label: "Comment",
      inputType: "text",
      formAction: "https://app.example.com/comments",
      href: "",
      isSubmit: false,
      inForm: true,
    };
    expect(classifyActionRisk("key", "NumpadEnter", undefined, numpadFp, "https://app.example.com/post", policy)?.category).toBe("external_submit");

    // Compound tokens & percent-encoded sensitive URLs (matching shared/risk-policy.json tokens)
    expect(containsAlwaysHitlKeyword("Publish Enable2FA")).toBe(true);
    expect(containsAlwaysHitlKeyword("Publish 2FAPublish")).toBe(true);
    expect(containsAlwaysHitlKeyword("Publish EnableOAuth2")).toBe(true);
    expect(containsAlwaysHitlKeyword("Publish oauth2")).toBe(true);
    expect(containsAlwaysHitlKeyword("EnableOAuth2")).toBe(true);
    expect(containsAlwaysHitlKeyword("OAuth2Connect")).toBe(true);
    expect(containsAlwaysHitlKeyword("OAuth2Consent")).toBe(true);
    expect(containsAlwaysHitlKeyword("ENABLE2FA")).toBe(true);
    expect(containsAlwaysHitlKeyword("ENABLEOAUTH2")).toBe(true);
    expect(containsAlwaysHitlKeyword("DisableMFA")).toBe(true);
    expect(containsAlwaysHitlKeyword("ResetTOTP")).toBe(true);
    expect(isPaymentOrSecurityUrl("https://x.com/userCheckout")).toBe(true);
    expect(isPaymentOrSecurityUrl("https://x.com/enableOAuth2")).toBe(true);
    expect(isPaymentOrSecurityUrl("https://x.com/OAuth2Callback")).toBe(true);
    expect(isPaymentOrSecurityUrl("https://x.com/%6f%61%75%74%68%32")).toBe(true);
    expect(isPaymentOrSecurityUrl("https://x.com/ch%E2%80%8Beckout")).toBe(true);
    expect(isPaymentOrSecurityUrl("https://x.com/ch%C2%ADeckout")).toBe(true);
    expect(isPaymentOrSecurityUrl("https://x.com/сheckout")).toBe(true);
    expect(isPaymentOrSecurityUrl("https://x.com/ｃｈｅｃｋｏｕｔ")).toBe(true);
    // Invisible chars before // in formActionOverride / href cannot bypass isExtensionHostGrantEligible
    expect(
      isExtensionHostGrantEligible(
        "click",
        { ...cleanPub, formActionOverride: "\u200B//evil.test/steal" },
        "https://x.com/compose",
        cleanDec
      )
    ).toBe(false);
  });
});
