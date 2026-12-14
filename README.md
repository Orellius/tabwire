<p align="center">
  <img src="assets/logo.svg" alt="Tabwire Logo" width="112" />
</p>

<h1 align="center">tabwire</h1>

<p align="center">
  <strong>Cross-browser Rust MCP server and CLI for AI agents.</strong><br/>
  Zero-Infobar Fast Path, Auto-Detaching Lazy CDP, DOM Diffs, WebMCP, and Hard Lock across Chromium and Firefox/Zen.
</p>

<p align="center">
  <a href="https://github.com/Orellius/tabwire/releases/latest"><img src="https://img.shields.io/github/v/release/Orellius/tabwire?label=release&color=0ea5e9" alt="Latest Release" /></a>
  <a href="https://github.com/Orellius/tabwire/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-0ea5e9.svg" alt="License: Apache-2.0" /></a>
  <a href="https://addons.mozilla.org/firefox/addon/tabwire/"><img src="https://img.shields.io/badge/Firefox%20%2F%20Zen-AMO%20Live-34d399.svg" alt="Firefox AMO" /></a>
  <img src="https://img.shields.io/badge/MCP-12%20tools%20(~3.2k%20tokens)-green.svg" alt="MCP: 12 tools" />
  <a href="https://glama.ai/mcp/servers/Orellius/tabwire"><img src="https://glama.ai/mcp/servers/Orellius/tabwire/badges/score.svg" alt="Glama MCP Server" /></a>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> &middot;
  <a href="#comparison">Comparison</a> &middot;
  <a href="#the-loop">The Loop</a> &middot;
  <a href="#mcp-tools">MCP Tools</a> &middot;
  <a href="#security-and-hard-lock">Security</a> &middot;
  <a href="#architecture">Architecture</a> &middot;
  <a href="#license">License</a>
</p>

---

**Tabwire** is a ~2.2 MB Rust binary (stdio MCP server + shell CLI) paired with a lightweight MV3 extension for **Brave, Chrome, Arc, Edge, Vivaldi, Opera, Dia, Comet, Firefox, Zen, Floorp, and LibreWolf**. It drives your real signed-in browser sessions in background Tab Groups without Chrome's yellow debugger infobar, cuts snapshot tokens by 70 to 90% with semantic DOM diffs, redacts secrets before they reach the LLM, and enforces a human-in-the-loop Hard Lock in Rust and the extension.

Need native macOS app automation alongside your browser? Pair Tabwire with **[Axle](https://github.com/Orellius/axle)** (accessibility-first macOS GUI automation in Rust).

<p align="center">
  <img src="assets/demo.gif" alt="Tabwire real-time capture on Brave: 12-action Tier-1 Fast Path in 53ms followed by Natural Motion Bezier cursor, typing cadence, and momentum scroll" width="880" />
</p>

<p align="center">
  <sub><strong>Unedited 1:1 capture on Brave:</strong> 12-action Tier-1 Fast Path (inputs, select, radio, checkboxes, Shadow DOM pierce, scroll, submit) finishes in <strong>53 ms CLI / 44.7 ms in-page</strong> with zero debugger infobar, followed by Natural Motion (Cubic Bezier glide, typing pauses, inertia scroll). Reproduce locally with <code>bun run tools/demo-server.ts</code>.</sub>
</p>

## Quick Start

### 1. Install (macOS Apple Silicon or Linux x86_64, No Rust or Bun Required)

**Via Homebrew:**

```bash
brew install orellius/tap/tabwire
tabwire setup
```

**Or one-line installer (SHA-256 verified):**

```bash
curl -fsSL https://raw.githubusercontent.com/Orellius/tabwire/main/tools/install-release.sh | bash
```

Both install the stripped Rust binary, unpack the Chromium extension locally, register Native Messaging hosts across all detected Chromium and Gecko browsers, and wire `mcpServers.tabwire` into detected MCP clients (Antigravity, Claude Desktop, Claude Code, Cursor, Windsurf, Codex CLI). Run `tabwire setup --dry-run` first to preview changes.

### 2. Install the Browser Extension

- **Firefox, Zen Browser, Floorp, LibreWolf:** install directly from **[Firefox Add-ons (AMO)](https://addons.mozilla.org/firefox/addon/tabwire/)**.
- **Brave, Chrome, Edge, Vivaldi, Opera, Arc, Dia, Comet:** open `chrome://extensions` (or `brave://extensions`), turn on **Developer mode**, click **Load unpacked**, and select `~/.tabwire/ext/chromium` (or `$(brew --prefix)/share/tabwire/ext/chromium` for Homebrew).

### 3. Connect an MCP Client (or Use the CLI)

`tabwire setup` configures this automatically. Manual stdio MCP entry:

```json
{
  "mcpServers": {
    "tabwire": {
      "command": "/Users/<you>/.tabwire/bin/tabwire"
    }
  }
}
```

Verify connected browsers from any terminal:

```bash
tabwire status
tabwire goto https://example.com
tabwire --browser firefox snap
tabwire --browser brave batch "FILL @v1:e2 AcmeApp; CLICK @v1:e5; WT Saved 4000; DIFF"
```

<details>
<summary>Build from source (Rust + Bun)</summary>

```bash
git clone https://github.com/Orellius/tabwire.git
cd tabwire
./tools/install.sh
```

</details>

## Comparison

| Capability | Tabwire (Rust + MV3, Apache-2.0) | Playwright MCP | Chrome DevTools MCP | Browser-Use / Extension Bridges |
| :--- | :--- | :--- | :--- | :--- |
| **Signed-in daily browser** | Connects to your real profiles over `0600` Unix sockets (2FA/SSO intact) | Launches isolated headless/clean browser profile | Requires `--remote-debugging-port` (blocked on default Chrome profile) | Often requires separate profile or eager debugger attach |
| **Yellow debugger infobar** | **Zero-Infobar Fast Path** (`scripting.executeScript` + `captureVisibleTab`); lazy `chrome.debugger` auto-detaches | N/A (controlled instance) | Attached for entire session | Eagerly attached or persistent banner |
| **Browser engines** | **Chromium + Gecko** simultaneously (Brave, Chrome, Arc, Edge, Vivaldi, Opera, Firefox, Zen, Floorp, LibreWolf) | Chromium, Firefox, WebKit (isolated) | Chromium only | Chromium only |
| **Background coexistence** | **Background-first tabs** in one auto-colored `Tabwire` Tab Group, 0 OS focus steals, parallel multi-tab execution | Separate window/headless | Steals active tab/focus | Often hijacks active tab |
| **Token budget** | **12 tools (~3.2k tokens)**, versioned `@vN:eK` refs, `snap(diff=true)` cuts 70 to 90% chars, multi-step `batch` in 1 turn | Full accessibility tree every turn, 1 action per turn | Large CDP payloads, 1 action per turn | Full DOM or screenshot per turn |
| **Secret protection** | **Zero-LLM redaction** (`[TABWIRE:REDACTED_SECRET#hash]`), blocks screenshots/oracles on secret tabs, direct `blindenv` store bridge | Raw DOM and screenshots sent to LLM | Raw DOM and screenshots sent to LLM | Raw DOM and screenshots sent to LLM |
| **Human safety gate** | **Unbypassable Hard Lock** in Rust + extension (`approve.html` + `isTrusted` + anti-TOCTOU origin/target check) | Prompt or client-level only | Prompt or client-level only | Prompt-level only |
| **Runtime footprint** | **~2.2 MB** single Rust binary (MCP + CLI) | Node.js + Playwright + browser downloads | Node.js + Chrome | Python/Node stack |

## The Loop

`snap` returns versioned `@vN:eK` refs and declarative `WEBMCP` tools; `batch` executes multi-step flows in one LLM round-trip and returns only the semantic DOM diff:

```text
# tabwire_batch { script: "FILL @v1:e2 AcmeApp\nCLICK @v1:e5\nWT Saved 4000\nDIFF" }
BATCH (4 steps in 24ms) [brave/tier1 tab=14]
SNAP DIFF v1->v2 (-77% chars)
~ [@v2:e2] input:text "Title" val="AcmeApp" (was val="Old")
+ [@v2:e19] status "Saved"
```

**Core capabilities included in `v0.6.2`:**
- **Background-first tabs and auto Tab Groups:** Agent tabs open in the background (`active: false`) inside a single colored `Tabwire` group per window (`● Tabwire (N)` while active, `Tabwire (N)` while resting, red when paused) with a closed Shadow DOM perimeter glow and instant **Pause** chip.
- **Parallel multi-tab MCP:** Open multiple URLs at once (`tabwire_tabs` with `urls: [...]`) and fan out batches across tabs concurrently (`tabwire_batch` with `tabIds: [...]`) with per-tab lock serialization.
- **Visual diff:** Pass `diff_against` to `tabwire_shot` or run `tabwire visual-diff <current> <baseline>` offline to get `changed_pct`, `diff_pixels`, clustered bounding boxes, and an optional annotated diff image.
- **Async jobs and MCP Tasks (`2025-11-25`):** Pass `wait_ms` to `tabwire_goto` or `tabwire_batch` to promote slow flows into background jobs with Unix socket wakeup notifications.
- **Natural motion physics:** Add `--natural` (or `natural: true`) for Cubic Bezier pointer paths, variable typing cadence with punctuation pauses, and inertia scroll.

## MCP Tools

12 stdio MCP tools (~3.2k schema tokens total), all mirrored as `tabwire <subcommand>` shell commands:

| Tool | Purpose |
| :--- | :--- |
| `tabwire_status` | List connected Chromium, Gecko, and Direct CDP browsers, plus manage async jobs |
| `tabwire_tabs` | List, open (background-first, multi-URL), focus, close, or `close_owned` agent tabs |
| `tabwire_goto` | Navigate to `http(s)://` or `about:blank` (enforcing `policy.toml`) with optional snapshot |
| `tabwire_snap` | Compact interactive DOM + Shadow DOM + WebMCP snapshot with versioned `@vN:eK` refs and `diff=true` |
| `tabwire_act` | Single action (`click`, `dblclick`, `hover`, `fill`, `type`, `key`, `scroll`, `wait_selector`, `wait_text`, `wait_url`) |
| `tabwire_batch` | Multi-step DSL (`GOTO`, `FILL`, `CLICK`, `UPLOAD`, `WEBMCP`, `ASSERT_TEXT`, `DIFF`, `SHOT`) in 1 turn, single or parallel `tabIds` |
| `tabwire_upload` | Attach local files to `<input type="file">` (lazy CDP on Chromium, `DataTransfer` on Gecko) |
| `tabwire_shot` | Fast JPEG screenshot (`captureVisibleTab` on active tab, lazy CDP on background tab) plus optional visual diff |
| `tabwire_eval` | Evaluate JavaScript in the page `MAIN` world (Hard Lock gated on external sites) |
| `tabwire_text` | Extract bounded plain text without HTML noise or Tabwire overlay chrome |
| `tabwire_blind_store` | Extract a redacted page secret directly into `blindenv` with zero LLM token exposure |
| `tabwire_debug` | Read recent console errors or network requests across Chromium and Gecko |

## Security and Hard Lock

Guardrails run in both the Rust host and the MV3 extension (see [SECURITY.md](SECURITY.md) and [PRIVACY.md](PRIVACY.md)):

- **Unbypassable Hard Lock (enabled by default):** Gates high-risk controls (`publish`, `delete`, `pay`, `checkout`, `transfer`, `submit`, `approve`, `grant access`), external form submissions, external uploads, WebMCP tool calls, opaque `<iframe>` clicks, and external `eval`. Confirmation runs in an isolated `approve.html` window (or macOS native modal in Direct CDP mode) verifying `event.isTrusted === true`, `sender.id`, SHA-256 `actionDigest`, single-use 256-bit `approvalNonce`, and post-approval anti-TOCTOU origin and target checks. Closing or timing out fails closed.
- **Zero-LLM-exposure secret redaction:** `tabwire_snap` redacts API keys, tokens, JWTs, PEM blocks, and high-entropy secrets into `[TABWIRE:REDACTED_SECRET#hash len=N]` before returning to the model, blocks screenshots and text-oracle checks on secret-bearing tabs, and lets `tabwire_blind_store` move the secret straight into `blindenv`.
- **`ISOLATED`-world shielding and strict URL policy:** Refs and target checks run in the `ISOLATED` world away from hostile page scripts. Navigation allows only `http://`, `https://`, and `about:blank`. Sensitive credential files (`.env`, `.pem`, `.key`, `.ssh/*`, `.aws/credentials`, `credentials.json`, `token.json`) are unconditionally blocked from upload.

Optional user-owned policy at `~/.config/tabwire/policy.toml` (never overridable by MCP/CLI flags):

```toml
blocked_domains = ["*.chase.com", "bank.example.com"]
readonly_domains = ["mail.google.com"]
upload_roots = ["~/Projects", "~/Downloads"]

[hard_lock]
hard_lock = true
hard_lock_gate_risk_controls = true
hard_lock_gate_uploads = true
hard_lock_gate_external_submits = true
hard_lock_gate_eval = true
hard_lock_local_dev_exempt = true       # Set false (or TABWIRE_HARD_LOCK_STRICT=1) to lock localhost too
hard_lock_timeout_secs = 60             # Auto-denies on timeout (10..180s)
eval_allow_origins = ["http://127.0.0.1", "http://localhost"]
hard_lock_trusted_domains = []
```

## Architecture

```mermaid
flowchart LR
  Agent["AI Agent (MCP) or Shell (CLI)"] --> Bin["tabwire (Rust ~2.2 MB)\nDiff Engine, Policy, Hard Lock, Blind Redactor"]
  Bin -->|"Unix 0600 IPC"| NH["Native Host\n~/.tabwire/browsers/*.sock"]
  NH --> ExtC["Chromium MV3 Ext\nBrave, Chrome, Arc, Edge, Vivaldi, Opera, Dia, Comet"]
  NH --> ExtG["Gecko MV3 Ext\nFirefox, Zen, Floorp, LibreWolf"]
  Bin -->|"1-Hop Direct CDP (:9222)"| CDP["Chromium DevTools WS"]
```

<details>
<summary>Verified cross-browser matrix and benchmarks (macOS Apple Silicon)</summary>

Reproducible via `bun run tools/test-matrix.ts` against `tools/fixtures/e2e.html` (10-step batch: `WEBMCP` form + Shadow DOM click + hidden file `UPLOAD` + `ASSERT_TEXT` + `DIFF` + Bezier `NCLICK` + typing cadence + momentum scroll + JPEG `SHOT` + console `DEBUG` + negative controls for `STALE_REF` and sensitive upload refusal):

| Browser | Engine | Direct CDP (`:9222`) | Live MV3 Extension (Unix IPC `0600`) | Measured `snap` / 10-step `batch` | DOM Diff Savings |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Brave Browser** (158) | Chromium | **PASS** | **PASS** (GitHub SPA: `17ms` snap / `21ms` JPEG shot) | `3-6ms` / `16-41ms` | `-77% chars` |
| **Google Chrome** (158) | Chromium | **PASS** | Manual Load unpacked (CLI `--load-extension` restricted in branded Chrome) | `3ms` / `21ms` | `-77% chars` |
| **Microsoft Edge** (158) | Chromium | **PASS** | **PASS** | `3-6ms` / `28-50ms` | `-77% chars` |
| **Vivaldi** (8.3) | Chromium | **PASS** | **PASS** | `2-7ms` / `17-46ms` | `-77% chars` |
| **Opera** (141) | Chromium | **PASS** | **PASS** | `2-8ms` / `24-49ms` | `-77% chars` |
| **Comet** (158) | Chromium | **PASS** | **PASS** | `2-12ms` / `14-36ms` | `-77% chars` |
| **Helium** (0.22) | Chromium | **PASS** | Unix IPC verified | `2ms` / `17ms` | `-77% chars` |
| **Firefox** (161) | Gecko | N/A | **PASS** (`DataTransfer` upload + Tier-1 motion + shot + debug) | `5ms` / `32ms` | `-77% chars` |
| **Zen Browser** (1.25b) | Gecko | N/A | **PASS** (detected as `zen/gecko`) | `5ms` / `37ms` | `-77% chars` |
| **Floorp** (12.21) | Gecko | N/A | **PASS** (detected as `floorp/gecko`) | `3ms` / `39ms` | `-77% chars` |
| **LibreWolf** (161) | Gecko | N/A | **PASS** (detected as `librewolf/gecko`) | `3ms` / `28ms` | `-77% chars` |
| **Arc** (1.176) and **Dia** (1.60) | Chromium | Interactive onboarding | Native Host registered and connected; requires interactive sign-in | N/A | N/A |

</details>

<details>
<summary>Playwright, Puppeteer, Selenium, and HTTP bridge</summary>

```bash
# Print CDP and HTTP endpoints for Playwright, Puppeteer, and Selenium
tabwire endpoint

# Start authenticated localhost HTTP JSON-RPC bridge
tabwire serve --port 18768
```

Wrap an existing browser driver with Tabwire's natural motion helpers from [`sdk/ts/index.ts`](sdk/ts/index.ts):

```ts
import { wrapPlaywrightPage, wrapPuppeteerPage, wrapSeleniumDriver } from "./sdk/ts";

const natural = wrapPlaywrightPage(page);
await natural.smoothClick(420, 280);
await natural.naturalType("Natural cadence, with thinking pauses.");
await natural.smoothScroll(0, 640);
```

</details>

<details>
<summary>Development, tests, and store packaging</summary>

```bash
# Rust checks (49 passing tests)
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test

# TypeScript / Extension / SDK checks (27 passing tests)
bun run typecheck
bun test
bun run build

# Build Chrome Web Store, Chromium Unpacked, and Firefox AMO archives (dist/store/*.zip)
bun run package:store
```

- **Store submission guide:** [docs/STORE_SUBMISSION.md](docs/STORE_SUBMISSION.md)
- **Security architecture:** [SECURITY.md](SECURITY.md)
- **Privacy policy:** [PRIVACY.md](PRIVACY.md)
- **Release history:** [CHANGELOG.md](CHANGELOG.md)

</details>

## License

Licensed under the **Apache License, Version 2.0**. See [LICENSE](LICENSE).
