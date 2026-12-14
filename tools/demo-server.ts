#!/usr/bin/env bun
// Tabwire Interactive Live Arena Server (127.0.0.1)
// Serves tools/fixtures/demo.html and invokes the real installed `tabwire` CLI
// against the matching Brave demo tab for side-by-side Natural Motion vs Tier-1 Fast Path comparison.

import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

const ROOT = resolve(import.meta.dir, "..");
const HTML_PATH = resolve(ROOT, "tools/fixtures/demo.html");
const DEFAULT_PORT = Number(process.env.TABWIRE_DEMO_PORT || 18799);
const BROWSER = process.env.TABWIRE_DEMO_BROWSER || "brave";
const DEMO_TOKEN = crypto.randomUUID();

function resolveTabwireBin(): string {
  const home = process.env.HOME || "";
  if (home) {
    const installed = resolve(home, ".tabwire/bin/tabwire");
    if (existsSync(installed)) return installed;
  }
  const targetRelease = resolve(ROOT, "target/release/tabwire");
  if (existsSync(targetRelease)) return targetRelease;
  return "tabwire";
}

const TABWIRE_BIN = resolveTabwireBin();

interface CmdResult {
  exitCode: number;
  wallMs: number;
  stdout: string;
  stderr: string;
}

async function runTabwire(args: string[], timeoutMs = 25_000): Promise<CmdResult> {
  const t0 = performance.now();
  const proc = Bun.spawn([TABWIRE_BIN, ...args], {
    stdout: "pipe",
    stderr: "pipe",
  });
  const timer = setTimeout(() => {
    try {
      proc.kill("SIGTERM");
    } catch {
      // Ignore already exited
    }
  }, timeoutMs);
  try {
    const [stdout, stderr, exitCode] = await Promise.all([
      new Response(proc.stdout).text(),
      new Response(proc.stderr).text(),
      proc.exited,
    ]);
    return {
      exitCode,
      wallMs: Math.round(performance.now() - t0),
      stdout: stdout.trim(),
      stderr: stderr.trim(),
    };
  } finally {
    clearTimeout(timer);
  }
}

async function findDemoTabId(baseUrl: string): Promise<string> {
  const listed = await runTabwire(["--browser", BROWSER, "tabs", "list"]);
  if (listed.exitCode !== 0) {
    throw new Error(listed.stderr || listed.stdout || "Failed to list Brave tabs");
  }
  const lines = listed.stdout.split("\n");
  for (const line of lines) {
    const m = /^[*-\s]+id=(\d+)\s+\|.*\|\s+(https?:\/\/\S+)\s*$/.exec(line.trim());
    if (m) {
      try {
        if (new URL(m[2]).origin === baseUrl) return m[1];
      } catch {
        // Ignore malformed URLs
      }
    }
  }
  throw new Error(`No open ${BROWSER} tab matches ${baseUrl}`);
}

const FAST_BATCH = [
  "FILL #fast-name Maya Lin",
  "FILL #fast-email maya@tabwire.dev",
  "FILL #fast-plan hybrid-lazy",
  "CLICK #fast-radio-t1",
  "CLICK #fast-cb-diff",
  "CLICK #fast-cb-webmcp",
  "CLICK #fast-cb-shadow",
  "FILL #fast-notes Zero-infobar Tier-1 batch executed across inputs, Shadow DOM, and scroll.",
  "CLICK #shadow-btn",
  "SCROLL down 3",
  "W 25",
  "SCROLL up 3",
  "CLICK #fast-submit",
].join("\n");

const NATURAL_BATCH = [
  "NCLICK #pad-1",
  "NCLICK #pad-2",
  "NCLICK #pad-3",
  "NCLICK #pad-4",
  "NTYPE #nat-input Smooth, human cadence. Pauses naturally!",
  "NCLICK #nat-scroll-anchor",
  "NSCROLL down 4",
  "NSCROLL up 2",
].join("\n");

let inFlight = false;
let baseUrl = "";

function startServer(port: number) {
  const rawHtml = readFileSync(HTML_PATH, "utf8");
  const html = rawHtml.replace("__TABWIRE_DEMO_TOKEN__", DEMO_TOKEN);

  return Bun.serve({
    hostname: "127.0.0.1",
    port,
    async fetch(req) {
      const url = new URL(req.url);
      if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) {
        return new Response(html, {
          headers: {
            "Content-Type": "text/html; charset=utf-8",
            "Cache-Control": "no-store",
          },
        });
      }

      if (req.method === "GET" && url.pathname === "/api/health") {
        return Response.json({ ok: true, browser: BROWSER, url: baseUrl });
      }

      if (req.method === "POST" && url.pathname === "/api/run") {
        const tok = req.headers.get("X-Demo-Token");
        const origin = req.headers.get("Origin");
        if (tok !== DEMO_TOKEN || (origin && origin !== baseUrl)) {
          return Response.json({ ok: false, error: "Unauthorized demo request" }, { status: 403 });
        }
        if (inFlight) {
          return Response.json({ ok: false, error: "A run is already in progress" }, { status: 409 });
        }
        let mode: string;
        try {
          const body = (await req.json()) as { mode?: string };
          mode = String(body.mode || "");
        } catch {
          return Response.json({ ok: false, error: "Invalid JSON body" }, { status: 400 });
        }
        if (mode !== "natural" && mode !== "fast" && mode !== "both") {
          return Response.json({ ok: false, error: "mode must be natural | fast | both" }, { status: 400 });
        }

        inFlight = true;
        try {
          const tabId = await findDemoTabId(baseUrl);
          const out: {
            ok: boolean;
            tabId: string;
            fast?: CmdResult;
            natural?: CmdResult;
          } = { ok: true, tabId };

          if (mode === "fast" || mode === "both") {
            out.fast = await runTabwire(["--browser", BROWSER, "--tab", tabId, "batch", FAST_BATCH]);
            if (out.fast.exitCode !== 0) {
              throw new Error(out.fast.stderr || out.fast.stdout || "Fast Path batch failed");
            }
          }
          if (mode === "both") {
            await new Promise((r) => setTimeout(r, 450));
          }
          if (mode === "natural" || mode === "both") {
            // Ensure the demo tab is active so Chromium compositor delivers real CDP pointer/wheel frames
            await runTabwire(["--browser", BROWSER, "tabs", "focus", tabId], 5000);
            out.natural = await runTabwire(["--browser", BROWSER, "--tab", tabId, "batch", NATURAL_BATCH]);
            if (out.natural.exitCode !== 0) {
              throw new Error(out.natural.stderr || out.natural.stdout || "Natural Motion batch failed");
            }
          }
          return Response.json(out);
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          return Response.json({ ok: false, error: msg }, { status: 500 });
        } finally {
          inFlight = false;
        }
      }

      return new Response("Not Found", { status: 404 });
    },
  });
}

let server;
try {
  server = startServer(DEFAULT_PORT);
} catch {
  server = startServer(0);
}

baseUrl = `http://127.0.0.1:${server.port}`;
console.log(`TABWIRE_DEMO_URL=${baseUrl}`);
console.log(`TABWIRE_DEMO_BIN=${TABWIRE_BIN}`);
console.log(`TABWIRE_DEMO_BROWSER=${BROWSER}`);
