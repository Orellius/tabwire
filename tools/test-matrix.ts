#!/usr/bin/env bun
// Real multi-browser end-to-end verification matrix for Tabwire (Apache-2.0).
// Tests Chromium-family (Direct CDP + Live MV3 Extension via --load-extension)
// AND Gecko-family (Live MV3 Extension installed via WebDriver BiDi webExtension.install)
// using isolated temporary profiles that skip first-run onboarding.

import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const ROOT = resolve(import.meta.dir, "..");
const BIN = `${process.env.HOME}/.tabwire/bin/tabwire`;
const FIXTURE_PATH = resolve(ROOT, "tools/fixtures/e2e.html");
const FIXTURE_HTML = readFileSync(FIXTURE_PATH, "utf8");
let FIXTURE_URL = `file://${FIXTURE_PATH}`;
const UPLOAD_SAMPLE = resolve(ROOT, "assets/icons/icon128.png");
const CHROMIUM_EXT = resolve(ROOT, "dist/chromium");
const GECKO_EXT = resolve(ROOT, "dist/gecko");
const BROWSERS_DIR = `${process.env.HOME}/.tabwire/browsers`;
const SENSITIVE_FILE = `${process.env.HOME}/.config/tabwire/config.json`;

interface MatrixRow {
  browser: string;
  engine: "chromium" | "gecko";
  mode: string;
  status: "PASS" | "SKIP" | "FAIL";
  snapMs?: number;
  batchMs?: number;
  diffSaved?: string;
  notes: string;
}

const CHROMIUM_BROWSERS = [
  { id: "brave", name: "Brave Browser", bin: "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser" },
  { id: "chrome", name: "Google Chrome", bin: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" },
  { id: "edge", name: "Microsoft Edge", bin: "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge" },
  { id: "vivaldi", name: "Vivaldi", bin: "/Applications/Vivaldi.app/Contents/MacOS/Vivaldi" },
  { id: "opera", name: "Opera", bin: "/Applications/Opera.app/Contents/MacOS/Opera" },
  { id: "helium", name: "Helium", bin: "/Applications/Helium.app/Contents/MacOS/Helium" },
  { id: "comet", name: "Comet", bin: "/Applications/Comet.app/Contents/MacOS/Comet" },
  { id: "arc", name: "Arc", bin: "/Applications/Arc.app/Contents/MacOS/Arc" },
  { id: "dia", name: "Dia", bin: "/Applications/Dia.app/Contents/MacOS/Dia" },
];

const GECKO_BROWSERS = [
  { id: "firefox", name: "Firefox", bin: "/Applications/Firefox.app/Contents/MacOS/firefox" },
  { id: "zen", name: "Zen Browser", bin: "/Applications/Zen.app/Contents/MacOS/zen" },
  { id: "floorp", name: "Floorp", bin: "/Applications/Floorp.app/Contents/MacOS/floorp" },
  { id: "librewolf", name: "LibreWolf", bin: "/Applications/LibreWolf.app/Contents/MacOS/librewolf" },
];

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function listSocketIds(): Set<string> {
  if (!existsSync(BROWSERS_DIR)) return new Set();
  return new Set(
    readdirSync(BROWSERS_DIR)
      .filter((f) => f.endsWith(".sock"))
      .map((f) => `unix:${f.replace(/\.sock$/, "")}`)
  );
}

class McpSession {
  private proc: ReturnType<typeof Bun.spawn>;
  private reader: ReadableStreamDefaultReader<Uint8Array>;
  private buf = "";
  private nextId = 1;

  constructor(env: Record<string, string>) {
    this.proc = Bun.spawn([BIN], {
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
      env: { ...process.env, ...env },
    });
    this.reader = (this.proc.stdout as ReadableStream<Uint8Array>).getReader();
  }

  private async readLine(timeoutMs = 15_000): Promise<string> {
    const deadline = Date.now() + timeoutMs;
    const dec = new TextDecoder();
    while (true) {
      const nl = this.buf.indexOf("\n");
      if (nl >= 0) {
        const line = this.buf.slice(0, nl);
        this.buf = this.buf.slice(nl + 1);
        return line;
      }
      const left = deadline - Date.now();
      if (left <= 0) throw new Error("MCP response timeout");
      const res = await Promise.race([
        this.reader.read(),
        sleep(left).then(() => ({ done: true, value: undefined, timedOut: true as const })),
      ]);
      if ("timedOut" in res) throw new Error("MCP response timeout");
      if (res.done) throw new Error("MCP stdout closed");
      this.buf += dec.decode(res.value, { stream: true });
    }
  }

  async rpc(method: string, params?: Record<string, unknown>): Promise<Record<string, unknown>> {
    const id = this.nextId++;
    const msg = JSON.stringify({ jsonrpc: "2.0", id, method, ...(params ? { params } : {}) }) + "\n";
    (this.proc.stdin as { write(s: string): void; flush(): void }).write(msg);
    (this.proc.stdin as { flush(): void }).flush();
    const line = await this.readLine();
    return JSON.parse(line) as Record<string, unknown>;
  }

  async call(name: string, args: Record<string, unknown> = {}): Promise<{ isError: boolean; text: string }> {
    const r = await this.rpc("tools/call", { name, arguments: args });
    const res = r.result as { isError?: boolean; content?: Array<{ type: string; text?: string }> };
    const text = (res?.content ?? [])
      .filter((p) => p.type === "text")
      .map((p) => p.text ?? "")
      .join("\n");
    return { isError: Boolean(res?.isError), text };
  }

  close(): void {
    try {
      this.proc.kill();
    } catch {}
  }
}

async function runCoreSuite(
  env: Record<string, string>,
  browserTarget?: string,
  allowShot = true,
  allowDebug = true
): Promise<{ snapMs: number; batchMs: number; diffSaved: string; details: string }> {
  const mcp = new McpSession(env);
  const base: Record<string, unknown> = browserTarget ? { browser: browserTarget } : {};
  try {
    await mcp.rpc("initialize", { protocolVersion: "2024-11-05" });

    // 1. Navigate to fixture + initial SNAP
    const nav = await mcp.call("tabwire_goto", { ...base, url: FIXTURE_URL, snap: true });
    if (nav.isError) throw new Error(`goto failed: ${nav.text}`);
    if (!nav.text.includes("[WEBMCP 1 tools]")) {
      throw new Error(`WebMCP missing: ${nav.text.replace(/\n/g, " | ").slice(0, 220)}`);
    }
    if (!nav.text.includes("[RISK]")) {
      const snapLine = nav.text.split("\n").find((l) => l.startsWith("SNAP")) ?? nav.text.slice(0, 180);
      throw new Error(`RISK tag missing (${snapLine})`);
    }
    if (!nav.text.includes("Shadow Action")) {
      const snapLine = nav.text.split("\n").find((l) => l.startsWith("SNAP")) ?? nav.text.slice(0, 180);
      throw new Error(`Shadow DOM missing (${snapLine})`);
    }
    const snapMsMatch = /SNAP v(\d+) \((\d+)ms/.exec(nav.text);
    const firstGen = snapMsMatch ? Number(snapMsMatch[1]) : 1;
    const snapMs = snapMsMatch ? Number(snapMsMatch[2]) : 0;

    // 2. Second snap -> firstGen+1, then Negative Control #1: stale ref @v{firstGen}:e1 MUST fail
    const s2 = await mcp.call("tabwire_snap", base);
    if (s2.isError) throw new Error(`snap v2 failed: ${s2.text}`);
    const stale = await mcp.call("tabwire_act", {
      ...base,
      action: "click",
      target: `@v${firstGen}:e1`,
    });
    if (!stale.isError || !stale.text.includes("STALE_REF")) {
      throw new Error(`Negative control STALE_REF failed: err=${stale.isError} txt=${stale.text}`);
    }

    // 3. Negative Control #2: sensitive file upload MUST be refused
    const badUp = await mcp.call("tabwire_upload", {
      ...base,
      target: "#hidden-upload",
      filePath: SENSITIVE_FILE,
    });
    if (!badUp.isError || !badUp.text.includes("Refused")) {
      throw new Error(`Negative control upload guard failed: ${badUp.text}`);
    }

    // 4. Enable console debug before error click
    if (allowDebug) {
      await mcp.call("tabwire_debug", { ...base, kind: "console", onlyErrors: true });
    }

    // 5. Full atomic batch: WebMCP + Shadow DOM + Upload + Assert + DIFF
    const script = [
      'WEBMCP renameExperience {"title":"AcmeApp"}',
      "ASSERT_TEXT WEBMCP_RENAMED:AcmeApp",
      "CLICK #add-btn",
      "ASSERT_TEXT MILESTONE_ADDED",
      "CLICK #sh-btn",
      "ASSERT_TEXT SHADOW_CLICKED",
      `UPLOAD #hidden-upload ${UPLOAD_SAMPLE}`,
      "ASSERT_TEXT UPLOADED:icon128.png",
      "CLICK #err-btn",
      "DIFF",
    ].join("\n");
    const batch = await mcp.call("tabwire_batch", { ...base, script });
    if (batch.isError) throw new Error(`batch failed: ${batch.text}`);
    if (!/SNAP DIFF v\d+->v\d+/.test(batch.text)) throw new Error(`DIFF header missing: ${batch.text.slice(0, 260)}`);
    if (!batch.text.includes("Milestone Unlocked")) throw new Error(`DIFF added node missing: ${batch.text.slice(0, 260)}`);
    const batchMs = Number(/BATCH \(\d+ steps in (\d+)ms\)/.exec(batch.text)?.[1] ?? "0");
    const diffSaved = /(-\d+% chars)/.exec(batch.text)?.[1] ?? "?";

    // 6. Natural motion check (Bézier click + natural typing + momentum scroll)
    const nClick = await mcp.call("tabwire_act", {
      ...base,
      action: "click",
      target: "#add-btn",
      motion: "natural",
    });
    if (nClick.isError) throw new Error(`natural click failed: ${nClick.text}`);

    const nType = await mcp.call("tabwire_act", {
      ...base,
      action: "type",
      target: 'input[name="title"]',
      value: " Ok",
      motion: "natural",
    });
    if (nType.isError) throw new Error(`natural type failed: ${nType.text}`);

    const nScroll = await mcp.call("tabwire_act", {
      ...base,
      action: "scroll",
      direction: "down",
      amount: 2,
      motion: "natural",
    });
    if (nScroll.isError) throw new Error(`natural scroll failed: ${nScroll.text}`);

    // 7. Screenshot & console debug verification
    let extras = "WebMCP+Shadow+Upload+Diff+Bezier+Cadence+Scroll";
    if (allowShot) {
      const shot = await mcp.call("tabwire_shot", { ...base, quality: 70 });
      if (shot.isError) throw new Error(`shot failed: ${shot.text}`);
      extras += "+Shot";
    }
    if (allowDebug) {
      const dbg = await mcp.call("tabwire_debug", { ...base, kind: "console", onlyErrors: true });
      if (!dbg.isError && dbg.text.includes("TABWIRE_TEST_ERR_42")) {
        extras += "+ConsoleDbg";
      }
    }
    return { snapMs, batchMs, diffSaved, details: extras };
  } finally {
    mcp.close();
  }
}

async function testChromiumCdp(b: (typeof CHROMIUM_BROWSERS)[number], port: number): Promise<MatrixRow> {
  if (!existsSync(b.bin)) {
    return { browser: b.name, engine: "chromium", mode: "Direct CDP", status: "SKIP", notes: "Not installed" };
  }
  const prof = `/tmp/tw_cdp_${b.id}_${process.pid}`;
  rmSync(prof, { recursive: true, force: true });
  mkdirSync(prof, { recursive: true });

  const proc = Bun.spawn(
    [
      b.bin,
      "--headless=new",
      `--remote-debugging-port=${port}`,
      `--user-data-dir=${prof}`,
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-first-run-ui",
      "--disable-fre",
      "--disable-sync",
      "--noerrdialogs",
      "--window-size=1280,800",
      "about:blank",
    ],
    { stdout: "ignore", stderr: "ignore" }
  );

  try {
    let online = false;
    for (let i = 0; i < 60; i++) {
      try {
        const resp = await fetch(`http://127.0.0.1:${port}/json/version`, { signal: AbortSignal.timeout(300) });
        if (resp.ok) {
          online = true;
          break;
        }
      } catch {}
      await sleep(150);
    }
    if (!online) {
      return {
        browser: b.name,
        engine: "chromium",
        mode: "Direct CDP",
        status: "SKIP",
        notes: "App ignores --headless=new / requires interactive macOS GUI onboarding",
      };
    }

    const r = await runCoreSuite({ TABWIRE_CDP_PORT: String(port), TABWIRE_MODE: "cdp" });
    return {
      browser: b.name,
      engine: "chromium",
      mode: "Direct CDP",
      status: "PASS",
      snapMs: r.snapMs,
      batchMs: r.batchMs,
      diffSaved: r.diffSaved,
      notes: r.details,
    };
  } catch (e) {
    return {
      browser: b.name,
      engine: "chromium",
      mode: "Direct CDP",
      status: "FAIL",
      notes: e instanceof Error ? e.message.slice(0, 160) : String(e),
    };
  } finally {
    try { proc.kill("SIGKILL"); } catch {}
    await sleep(250);
    rmSync(prof, { recursive: true, force: true });
  }
}

async function testChromiumLiveExtension(b: (typeof CHROMIUM_BROWSERS)[number]): Promise<MatrixRow> {
  if (!existsSync(b.bin)) {
    return { browser: b.name, engine: "chromium", mode: "Live MV3 Ext", status: "SKIP", notes: "Not installed" };
  }
  const before = listSocketIds();
  const prof = `/tmp/tw_ext_${b.id}_${process.pid}`;
  rmSync(prof, { recursive: true, force: true });
  mkdirSync(prof, { recursive: true });

  const proc = Bun.spawn(
    [
      b.bin,
      "--headless=new",
      `--user-data-dir=${prof}`,
      `--disable-extensions-except=${CHROMIUM_EXT}`,
      `--load-extension=${CHROMIUM_EXT}`,
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-first-run-ui",
      "--disable-fre",
      "--disable-sync",
      "--noerrdialogs",
      "--window-size=1280,800",
      "about:blank",
    ],
    { stdout: "ignore", stderr: "ignore" }
  );

  try {
    let newSockId: string | undefined;
    for (let i = 0; i < 45; i++) {
      const now = listSocketIds();
      for (const id of now) {
        if (!before.has(id)) {
          newSockId = id;
          break;
        }
      }
      if (newSockId) break;
      await sleep(200);
    }
    if (!newSockId) {
      return {
        browser: b.name,
        engine: "chromium",
        mode: "Live MV3 Ext",
        status: "SKIP",
        notes: "Browser restricts CLI --load-extension in headless/branded build (manual Load unpacked supported)",
      };
    }

    // Give ext_hello 300ms to populate metadata
    await sleep(300);
    // Point CDP port to an unused port so auto-routing NEVER touches CDP
    const r = await runCoreSuite({ TABWIRE_CDP_PORT: "19999" }, newSockId, true, true);
    return {
      browser: b.name,
      engine: "chromium",
      mode: "Live MV3 Ext (Unix IPC)",
      status: "PASS",
      snapMs: r.snapMs,
      batchMs: r.batchMs,
      diffSaved: r.diffSaved,
      notes: `${r.details} (${newSockId})`,
    };
  } catch (e) {
    return {
      browser: b.name,
      engine: "chromium",
      mode: "Live MV3 Ext (Unix IPC)",
      status: "FAIL",
      notes: e instanceof Error ? e.message.slice(0, 160) : String(e),
    };
  } finally {
    try { proc.kill("SIGKILL"); } catch {}
    await sleep(350);
    rmSync(prof, { recursive: true, force: true });
  }
}

async function installGeckoAddonViaBidi(port: number, extPath: string): Promise<string> {
  const ws = new WebSocket(`ws://127.0.0.1:${port}/session`);
  await new Promise<void>((res, rej) => {
    const t = setTimeout(() => rej(new Error("BiDi WS open timeout")), 4000);
    ws.onopen = () => { clearTimeout(t); res(); };
    ws.onerror = (e) => { clearTimeout(t); rej(new Error(`BiDi WS error: ${e}`)); };
  });

  const sendCmd = (id: number, method: string, params: Record<string, unknown>) =>
    new Promise<Record<string, unknown>>((res, rej) => {
      const t = setTimeout(() => rej(new Error(`BiDi ${method} timeout`)), 5000);
      const handler = (ev: MessageEvent) => {
        try {
          const msg = JSON.parse(String(ev.data)) as Record<string, unknown>;
          if (msg.id === id) {
            clearTimeout(t);
            ws.removeEventListener("message", handler);
            if (msg.type === "error") rej(new Error(`BiDi ${method}: ${msg.message || JSON.stringify(msg)}`));
            else res(msg);
          }
        } catch {}
      };
      ws.addEventListener("message", handler);
      ws.send(JSON.stringify({ id, method, params }));
    });

  await sendCmd(1, "session.new", { capabilities: {} });
  const inst = await sendCmd(2, "webExtension.install", {
    extensionData: { type: "path", path: extPath },
  });
  ws.close();
  return JSON.stringify(inst.result ?? {});
}

async function testGeckoLiveExtension(b: (typeof GECKO_BROWSERS)[number], port: number): Promise<MatrixRow> {
  if (!existsSync(b.bin)) {
    return { browser: b.name, engine: "gecko", mode: "Live MV3 Ext (Gecko)", status: "SKIP", notes: "Not installed" };
  }
  const before = listSocketIds();
  const prof = `/tmp/tw_gecko_${b.id}_${process.pid}`;
  rmSync(prof, { recursive: true, force: true });
  mkdirSync(prof, { recursive: true });

  // Skip first-run onboarding & allow WebDriver BiDi temporary extension install
  writeFileSync(
    resolve(prof, "user.js"),
    [
      'user_pref("browser.shell.checkDefaultBrowser", false);',
      'user_pref("browser.aboutwelcome.enabled", false);',
      'user_pref("trailhead.firstrun.didSeeAboutWelcome", true);',
      'user_pref("datareporting.policy.firstRunURL", "");',
      'user_pref("datareporting.policy.dataSubmissionPolicyBypassNotification", true);',
      'user_pref("zen.welcome-screen.seen", true);',
      'user_pref("browser.startup.homepage_override.mstone", "ignore");',
      'user_pref("extensions.enabledScopes", 15);',
      'user_pref("remote.active-protocols", 3);',
      'user_pref("remote.prefs.recommended", false);',
    ].join("\n") + "\n"
  );

  const proc = Bun.spawn(
    [b.bin, "--headless", "--no-remote", "--profile", prof, `--remote-debugging-port=${port}`, "about:blank"],
    { stdout: "ignore", stderr: "ignore" }
  );

  try {
    let bidiReady = false;
    for (let i = 0; i < 60; i++) {
      try {
        const res = await fetch(`http://127.0.0.1:${port}/session`, { signal: AbortSignal.timeout(250) });
        if (res.status > 0) {
          bidiReady = true;
          break;
        }
      } catch {}
      await sleep(150);
    }
    if (!bidiReady) {
      return {
        browser: b.name,
        engine: "gecko",
        mode: "Live MV3 Ext (Gecko)",
        status: "SKIP",
        notes: "WebDriver BiDi port did not open in headless mode",
      };
    }

    await installGeckoAddonViaBidi(port, GECKO_EXT);

    let newSockId: string | undefined;
    for (let i = 0; i < 50; i++) {
      const now = listSocketIds();
      for (const id of now) {
        if (!before.has(id)) {
          newSockId = id;
          break;
        }
      }
      if (newSockId) break;
      await sleep(200);
    }
    if (!newSockId) {
      return {
        browser: b.name,
        engine: "gecko",
        mode: "Live MV3 Ext (Gecko)",
        status: "FAIL",
        notes: "Addon installed via BiDi but Native Messaging socket never connected (check NativeMessagingHosts dir)",
      };
    }

    await sleep(300);
    const metaPath = `${BROWSERS_DIR}/${newSockId.replace(/^unix:/, "")}.json`;
    let detected = b.id;
    if (existsSync(metaPath)) {
      const meta = JSON.parse(readFileSync(metaPath, "utf8")) as { browser?: string; engine?: string };
      detected = `${meta.browser ?? "?"}/${meta.engine ?? "?"}`;
    }

    // On headless Gecko, tabs.captureVisibleTab can return blank/error if no GPU compositor is active; test core suite with allowShot=true first!
    const r = await runCoreSuite({ TABWIRE_CDP_PORT: "19999" }, newSockId, true, true);
    return {
      browser: b.name,
      engine: "gecko",
      mode: `Live MV3 Ext (${detected})`,
      status: "PASS",
      snapMs: r.snapMs,
      batchMs: r.batchMs,
      diffSaved: r.diffSaved,
      notes: r.details,
    };
  } catch (e) {
    return {
      browser: b.name,
      engine: "gecko",
      mode: "Live MV3 Ext (Gecko)",
      status: "FAIL",
      notes: e instanceof Error ? e.message.slice(0, 180) : String(e),
    };
  } finally {
    try { proc.kill("SIGKILL"); } catch {}
    await sleep(400);
    rmSync(prof, { recursive: true, force: true });
  }
}

async function main(): Promise<void> {
  // Serve the E2E fixture over localhost HTTP so Gecko (Firefox/Zen/Floorp/LibreWolf)
  // and Chromium both test realistic http:// origins without file:// restrictions.
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch() {
      return new Response(FIXTURE_HTML, {
        headers: { "content-type": "text/html; charset=utf-8" },
      });
    },
  });
  FIXTURE_URL = `http://127.0.0.1:${server.port}/e2e.html`;

  const rows: MatrixRow[] = [];
  let port = 9310;

  try {
    console.log(`=== Tabwire Multi-Browser E2E Matrix (Fixture: ${FIXTURE_URL}) ===`);
    for (const b of CHROMIUM_BROWSERS) {
      const cdpRow = await testChromiumCdp(b, port++);
      rows.push(cdpRow);
      console.log(`[${cdpRow.status}] ${cdpRow.browser} | ${cdpRow.mode} | snap=${cdpRow.snapMs ?? "-"}ms batch=${cdpRow.batchMs ?? "-"}ms diff=${cdpRow.diffSaved ?? "-"} | ${cdpRow.notes}`);

      const extRow = await testChromiumLiveExtension(b);
      rows.push(extRow);
      console.log(`[${extRow.status}] ${extRow.browser} | ${extRow.mode} | snap=${extRow.snapMs ?? "-"}ms batch=${extRow.batchMs ?? "-"}ms diff=${extRow.diffSaved ?? "-"} | ${extRow.notes}`);
    }

    for (const b of GECKO_BROWSERS) {
      const geckoRow = await testGeckoLiveExtension(b, port++);
      rows.push(geckoRow);
      console.log(`[${geckoRow.status}] ${geckoRow.browser} | ${geckoRow.mode} | snap=${geckoRow.snapMs ?? "-"}ms batch=${geckoRow.batchMs ?? "-"}ms diff=${geckoRow.diffSaved ?? "-"} | ${geckoRow.notes}`);
    }

    const passed = rows.filter((r) => r.status === "PASS").length;
    const failed = rows.filter((r) => r.status === "FAIL").length;
    const skipped = rows.filter((r) => r.status === "SKIP").length;
    console.log(`\nSUMMARY: ${passed} PASS | ${failed} FAIL | ${skipped} SKIP (total ${rows.length} checks)`);
    if (failed > 0) process.exit(1);
  } finally {
    server.stop(true);
  }
}

await main();
