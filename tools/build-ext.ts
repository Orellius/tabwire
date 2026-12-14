#!/usr/bin/env bun
// Builds clean-room Tabwire WebExtension bundles for:
//   - dist/chromium/ (Brave, Chrome, Arc, Edge, Vivaldi, Opera, Dia, Comet, Helium, Chromium)
//   - dist/gecko/    (Firefox, Zen Browser, Floorp, LibreWolf, Waterfox)
import { cpSync, mkdirSync, rmSync } from "node:fs";
import { resolve } from "node:path";

const ROOT = resolve(import.meta.dir, "..");

async function buildTarget(name: "chromium" | "gecko", outDir: string): Promise<void> {
  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(resolve(outDir, "icons"), { recursive: true });

  const bg = await Bun.build({
    entrypoints: [resolve(ROOT, `ext-src/${name}/background.ts`)],
    outdir: outDir,
    target: "browser",
    format: "iife",
    minify: false,
    naming: "background.js",
  });
  if (!bg.success) {
    console.error(`[build-ext] ${name} background failed:`, bg.logs);
    process.exit(1);
  }

  const popup = await Bun.build({
    entrypoints: [resolve(ROOT, "ext-src/popup/popup.ts")],
    outdir: outDir,
    target: "browser",
    format: "iife",
    minify: false,
    naming: "popup.js",
  });
  if (!popup.success) {
    console.error(`[build-ext] ${name} popup failed:`, popup.logs);
    process.exit(1);
  }

  const approve = await Bun.build({
    entrypoints: [resolve(ROOT, "ext-src/approval/approve.ts")],
    outdir: outDir,
    target: "browser",
    format: "iife",
    minify: false,
    naming: "approve.js",
  });
  if (!approve.success) {
    console.error(`[build-ext] ${name} approve failed:`, approve.logs);
    process.exit(1);
  }

  cpSync(resolve(ROOT, `ext-src/${name}/manifest.json`), resolve(outDir, "manifest.json"));
  cpSync(resolve(ROOT, "ext-src/popup/popup.html"), resolve(outDir, "popup.html"));
  cpSync(resolve(ROOT, "ext-src/popup/popup.css"), resolve(outDir, "popup.css"));
  cpSync(resolve(ROOT, "ext-src/approval/approve.html"), resolve(outDir, "approve.html"));
  cpSync(resolve(ROOT, "ext-src/approval/approve.css"), resolve(outDir, "approve.css"));
  cpSync(resolve(ROOT, "assets/icons"), resolve(outDir, "icons"), { recursive: true });
}

const chromiumOut = resolve(ROOT, "dist/chromium");
const geckoOut = resolve(ROOT, "dist/gecko");

await buildTarget("chromium", chromiumOut);
await buildTarget("gecko", geckoOut);

console.log("Built clean-room Tabwire extensions:");
console.log("  Chromium (Brave/Chrome/Arc/Edge/Vivaldi/Opera/Dia/Comet/Helium):", chromiumOut);
console.log("  Gecko    (Firefox/Zen/Floorp/LibreWolf):                        ", geckoOut);
