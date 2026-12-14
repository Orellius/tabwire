#!/usr/bin/env bun
// Packages store-ready and sideload extension archives:
//   1. dist/store/tabwire-chromium-cws-v<ver>.zip      (strips `key` field as required by CWS)
//   2. dist/store/tabwire-chromium-unpacked-v<ver>.zip (keeps pinned `key` for unpacked Load Unpacked)
//   3. dist/store/tabwire-gecko-amo-v<ver>.zip         (includes gecko data_collection_permissions)
//   4. dist/store/tabwire-amo-source-v<ver>.zip        (clean reproducible TypeScript source for AMO review)

import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const ROOT = resolve(import.meta.dir, "..");
const STORE_DIR = resolve(ROOT, "dist/store");
const STAGE_DIR = resolve(STORE_DIR, "_stage");

function runChecked(cmd: string[], cwd = ROOT): string {
  const proc = Bun.spawnSync(cmd, { cwd, stdout: "pipe", stderr: "pipe" });
  const stdout = new TextDecoder().decode(proc.stdout).trim();
  const stderr = new TextDecoder().decode(proc.stderr).trim();
  if (proc.exitCode !== 0) {
    throw new Error(`Command failed (${cmd.join(" ")}): ${stderr || stdout}`);
  }
  return stdout;
}

// 1. Ensure fresh bundles
runChecked(["bun", "run", "tools/build-ext.ts"]);

// 2. Verify versions match across package.json, Cargo.toml, and both manifests
const pkg = JSON.parse(readFileSync(resolve(ROOT, "package.json"), "utf8")) as { version: string };
const version = pkg.version;
const cargoToml = readFileSync(resolve(ROOT, "Cargo.toml"), "utf8");
const cargoMatch = /^version\s*=\s*"([^"]+)"/m.exec(cargoToml);
if (!cargoMatch || cargoMatch[1] !== version) {
  throw new Error(
    `Version mismatch: package.json=${version} vs Cargo.toml=${cargoMatch?.[1] ?? "missing"}`
  );
}

const serverJsonPath = resolve(ROOT, "server.json");
if (!existsSync(serverJsonPath)) {
  throw new Error("Missing required server.json for MCP Registry version lockstep check");
}
const serverJson = JSON.parse(readFileSync(serverJsonPath, "utf8")) as { version?: string };
if (serverJson.version !== version) {
  throw new Error(
    `Version mismatch: package.json=${version} vs server.json=${serverJson.version ?? "missing"}`
  );
}

const chromiumManifestRaw = JSON.parse(
  readFileSync(resolve(ROOT, "dist/chromium/manifest.json"), "utf8")
) as Record<string, unknown>;
const geckoManifestRaw = JSON.parse(
  readFileSync(resolve(ROOT, "dist/gecko/manifest.json"), "utf8")
) as Record<string, unknown>;

if (chromiumManifestRaw.version !== version || geckoManifestRaw.version !== version) {
  throw new Error(
    `Manifest version mismatch: expected ${version}, got chromium=${String(chromiumManifestRaw.version)} gecko=${String(geckoManifestRaw.version)}`
  );
}

const cwsDesc = String(chromiumManifestRaw.description || "");
if (cwsDesc.length === 0 || cwsDesc.length > 132) {
  throw new Error(`Chrome Web Store description must be 1..132 chars (got ${cwsDesc.length})`);
}

const geckoSettings = (geckoManifestRaw.browser_specific_settings as
  | { gecko?: { id?: string; data_collection_permissions?: { required?: string[] } } }
  | undefined)?.gecko;
if (!geckoSettings?.id) {
  throw new Error("Gecko manifest missing browser_specific_settings.gecko.id");
}
if (!geckoSettings.data_collection_permissions?.required?.includes("none")) {
  throw new Error("Gecko manifest missing data_collection_permissions.required=['none'] for AMO");
}

// 3. Stage clean upload folders
rmSync(STORE_DIR, { recursive: true, force: true });
const cwsStage = resolve(STAGE_DIR, "chromium");
const amoStage = resolve(STAGE_DIR, "gecko");
const srcStage = resolve(STAGE_DIR, "source");
mkdirSync(cwsStage, { recursive: true });
mkdirSync(amoStage, { recursive: true });
mkdirSync(srcStage, { recursive: true });

try {
  // 3a. Chrome Web Store bundle (MUST strip `"key"` for CWS upload!)
  if (typeof chromiumManifestRaw.key !== "string" || chromiumManifestRaw.key.length === 0) {
    throw new Error("dist/chromium/manifest.json missing pinned dev manifest.key");
  }
  cpSync(resolve(ROOT, "dist/chromium"), cwsStage, { recursive: true });
  const cwsManifest = { ...chromiumManifestRaw };
  delete cwsManifest.key;
  writeFileSync(resolve(cwsStage, "manifest.json"), JSON.stringify(cwsManifest, null, 2) + "\n");

  const requiredExtFiles = [
    "manifest.json",
    "background.js",
    "popup.html",
    "popup.css",
    "popup.js",
    "approve.html",
    "approve.css",
    "approve.js",
    "icons/icon16.png",
    "icons/icon48.png",
    "icons/icon128.png",
  ];
  for (const f of requiredExtFiles) {
    if (!existsSync(resolve(cwsStage, f))) {
      throw new Error(`CWS bundle missing required file: ${f}`);
    }
  }

  // 3b. Firefox AMO bundle
  cpSync(resolve(ROOT, "dist/gecko"), amoStage, { recursive: true });
  for (const f of requiredExtFiles) {
    if (!existsSync(resolve(amoStage, f))) {
      throw new Error(`AMO bundle missing required file: ${f}`);
    }
  }

  // 3c. Firefox AMO source archive (reproducible TypeScript source for reviewers)
  cpSync(resolve(ROOT, "ext-src"), resolve(srcStage, "ext-src"), { recursive: true });
  cpSync(resolve(ROOT, "shared"), resolve(srcStage, "shared"), { recursive: true });
  cpSync(resolve(ROOT, "sdk/ts"), resolve(srcStage, "sdk/ts"), { recursive: true });
  cpSync(resolve(ROOT, "assets/icons"), resolve(srcStage, "assets/icons"), { recursive: true });
  mkdirSync(resolve(srcStage, "tools"), { recursive: true });
  cpSync(resolve(ROOT, "tools/build-ext.ts"), resolve(srcStage, "tools/build-ext.ts"));
  cpSync(resolve(ROOT, "package.json"), resolve(srcStage, "package.json"));
  cpSync(resolve(ROOT, "tsconfig.json"), resolve(srcStage, "tsconfig.json"));
  cpSync(resolve(ROOT, "LICENSE"), resolve(srcStage, "LICENSE"));
  writeFileSync(
    resolve(srcStage, "BUILD_INSTRUCTIONS.md"),
    [
      `# Building Tabwire v${version} for Firefox (AMO Review)`,
      "",
      "## Prerequisites",
      "- Bun >= 1.2 (https://bun.sh) - zero npm dependencies required (no `node_modules`).",
      "",
      "## Exact Build Steps",
      "```bash",
      "bun run build",
      "```",
      "",
      "## Output",
      "- Built Firefox MV3 extension: `dist/gecko/`",
      "- Entrypoints bundled with `Bun.build` (`format: \"iife\"`, `minify: false`):",
      "  - `ext-src/gecko/background.ts` -> `dist/gecko/background.js`",
      "  - `ext-src/popup/popup.ts` -> `dist/gecko/popup.js`",
      "  - `ext-src/approval/approve.ts` -> `dist/gecko/approve.js`",
      "",
    ].join("\n")
  );

  // 4. Zip all four archives cleanly (excluding .DS_Store)
  const cwsZip = resolve(STORE_DIR, `tabwire-chromium-cws-v${version}.zip`);
  const unpackedZip = resolve(STORE_DIR, `tabwire-chromium-unpacked-v${version}.zip`);
  const amoZip = resolve(STORE_DIR, `tabwire-gecko-amo-v${version}.zip`);
  const srcZip = resolve(STORE_DIR, `tabwire-amo-source-v${version}.zip`);

  runChecked(["zip", "-q", "-r", "-X", cwsZip, ".", "-x", "*.DS_Store"], cwsStage);
  runChecked(["zip", "-q", "-r", "-X", unpackedZip, ".", "-x", "*.DS_Store"], resolve(ROOT, "dist/chromium"));
  runChecked(["zip", "-q", "-r", "-X", amoZip, ".", "-x", "*.DS_Store"], amoStage);
  runChecked(["zip", "-q", "-r", "-X", srcZip, ".", "-x", "*.DS_Store"], srcStage);

  // 5. Sanity-verify CWS zip has no `"key"` and unpacked zip retains `"key"`
  const packedCwsManifest = JSON.parse(runChecked(["unzip", "-p", cwsZip, "manifest.json"])) as Record<
    string,
    unknown
  >;
  if ("key" in packedCwsManifest) {
    throw new Error("CWS archive still contains manifest.key!");
  }
  const packedUnpackedManifest = JSON.parse(
    runChecked(["unzip", "-p", unpackedZip, "manifest.json"])
  ) as Record<string, unknown>;
  if (typeof packedUnpackedManifest.key !== "string" || packedUnpackedManifest.key.length === 0) {
    throw new Error("Unpacked Chromium archive is missing pinned manifest.key!");
  }

  console.log(`Packaged Tabwire v${version} store archives:`);
  console.log("  Chrome Web Store:  ", cwsZip);
  console.log("  Chromium Unpacked: ", unpackedZip);
  console.log("  Firefox AMO XPI:   ", amoZip);
  console.log("  Firefox Source:    ", srcZip);
} finally {
  rmSync(STAGE_DIR, { recursive: true, force: true });
}
