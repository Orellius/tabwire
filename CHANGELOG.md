# Changelog

All notable changes to Tabwire are documented in this file.

## 0.7.0 (2026-12-20)

### Added
- **Hardware-Backed Scoped Capability Grants (`src/grant.rs`, `src/cli.rs`, `src/guard.rs`, `src/engine.rs`):**
  - Added `GrantPayload` / `GrantRecord` schema v1 with canonical sorted-key UTF-8 JSON signing bytes, ECDSA P-256 DER verification (`p256`), strict exact `scheme://host[:port]` origin matching (no wildcards, no subdomain match, no `http://` downgrade), strict grantable subset (`publish`, `post`, `submit`, `reply`, `send`, `upload`, `release`, `launch`, `פרסם`, `שלח`), and unbypassable Hard Floor denylist covering `paymentHosts`, `sensitiveUrlTokens`, credential/OTP/card/`iframe` controls, destructive/billing/security words (English + Hebrew), `tabwire_blind_store`, `tabwire_eval`, and `webmcp`.
  - Added CLI-only `tabwire grant create|list|revoke|verify` (never exposed as an MCP tool) with macOS Secure Enclave + Touch ID P-256 signing (`kSecAttrTokenIDSecureEnclave`, `kSecAccessControlPrivateKeyUsage | kSecAccessControlUserPresence`; fails closed on `-34018` without software-key fallback).
  - Added `O_NOFOLLOW` + `fstat` (`0600`, EUID, `nlink == 1`) storage under `~/.config/tabwire/` with a dedicated `flock(LOCK_EX)` lockfile (`grants.ledger.lock`), atomic burn-before-dispatch `grants.ledger.json`, and append-only `grants.audit.jsonl`.
  - Wired `GrantVerifier` into `guard.rs` (`classify_action_with_grant`, `classify_upload_with_grant`, `ActionCheck`) with post-burn anti-TOCTOU re-inspection in `engine.rs` (Direct CDP mode and WebExtension Hub mode via digest-bound `hostGrant` proofs) and read-only active count/TTL summary in `tabwire_status`.
  - Added Hub/WebExtension digest-bound scoped grant proof forwarding (`page.inspect` + `hostGrant` with canonical cross-language SHA-256 digest `tabwire-host-grant-v1\0`, verified identically by `src/guard.rs` and `ext-src/core/approval.ts`), post-motion `elementFromPoint(x, y)` and URL/origin TOCTOU re-checks in `ext-src/core/router.ts`, and `ISOLATED`-world `dom-engine.ts` / `approval.ts` Hard Floor parity (`formaction`, `alt`, `img[alt],area[alt]`, `aria-labelledby`, `autocomplete`, `webmcpToolname`, `truncated`, `iframe` gating before `type`/`fill`, `NumpadEnter`).

### Changed
- Tightened `classify_upload_with_grant` so `allow_session_grant` is `false` on payment/security URLs, matching the MV3 extension policy.
- Hardened compound token and URL detection across Rust and TypeScript (`oauth2` in `alwaysHitlWords` and `sensitiveUrlTokens`, case-only and keep-digits ASCII tokenization catching `Enable2FA`, `2FAPublish`, `EnableOAuth2`, `/userLogin`, and `/enableOAuth2`).

## 0.6.2 (2026-12-14)

### Fixed
- **UTF-8 URL Redaction Safety (`src/blind.rs`):** Guarded redacted-tag boundary slicing with ASCII `b'['` checks inside byte loops in `redact_urls_in_text` and `redact_url`, preventing panics on non-ASCII UTF-8 URLs (such as Hebrew paths and queries).

## 0.6.1 (2026-12-14)

### Fixed
- **Deep Security Hardening (`src/engine.rs`, `src/blind.rs`, `src/cdp.rs`, `src/setup.rs`, `ext-src/`):**
  - Hardened `validate_mcp_diff_out_path` against trailing `/` and `/.` symlink traversal, ascending only on `NotFound` and re-checking `symlink_metadata` after resolution.
  - Enforced exact `[TABWIRE:REDACTED_SECRET#<6-hex> len=<digits>]` marker syntax in `src/blind.rs` so forged prefixes cannot skip secret redaction.
  - Prevented truncated `viewport_only=false` snaps (`max_items`) from clearing `redacted_tabs`, and made `<tabwire_page_content>` fence neutralization ASCII case-insensitive.
  - Scoped Direct CDP `..` path validation to the pre-query segment so legitimate URLs containing `...` (such as GitHub compare links) open cleanly.
  - Switched `src/setup.rs::atomic_write` to unique `create_new` temp files created with preserved permissions before writing bytes.
  - Forwarded `expectedGen` to Tier-2 `locate`, fixed `expectedGen: 0` truthiness asymmetry, preserved `iframe` tag inside `<form>` during target inspection, added `Number.isFinite` checks on trusted coordinates, and stripped trailing FQDN dots across extension URL/host helpers.

## 0.6.0 (2026-12-14)

### Added
- **Visual Diff Capability (`src/img.rs`, `tabwire_shot`, `tabwire visual-diff`):** Added optional baseline image comparison on `tabwire_shot` (`diff_against`, `diff_threshold`, `diff_out` with MCP `temp_dir` containment) and standalone offline `tabwire visual-diff <current> <baseline>` CLI, computing `changed_pct`, `diff_pixels`, `total_pixels`, clustered tight `changed_boxes`, optional annotated diff output, and panic-free dimension mismatch reporting.
- **Zero-Clone Release Bundles & Homebrew Support (`.github/workflows/release.yml`, `tools/install-release.sh`, `tools/package-store.ts`, `src/setup.rs`):** Bundled the unpacked Chromium MV3 extension (`ext/chromium/`) inside release tarballs and added standalone `tabwire-chromium-unpacked-vX.Y.Z.zip`. `install-release.sh` extracts `~/.tabwire/ext/chromium` automatically, and `tabwire setup` detects both `~/.tabwire` and Homebrew Cellar installs.
- **Official MCP Registry Metadata (`server.json`, `.github/workflows/mcp-registry.yml`):** Added `io.github.Orellius/tabwire` manifest and GitHub OIDC publish workflow.

### Fixed
- **Secret Redactor False Positives on GitHub URLs & Repo Slugs (`src/blind.rs`, `src/snap_js.rs`, `ext-src/core/dom-engine.ts`):** Required digits in the unprefixed 3-class entropy heuristic and added schemeless URL and tightened `org/repo` slug exemptions so GitHub URLs and hyphenated slugs (e.g. `Tripo-Developer/ComfyUI-Tripo`) are preserved while real secrets, JWTs, hex/base64 tokens, and split-half high-entropy tokens remain redacted.

## 0.5.0 (2026-12-12)

### Added
- **Background-First Coexistence & Auto Tab Groups (`ext-src/core/agent-tabs.ts`):** Agent-created tabs open in the background (`active: false` by default) and automatically join one colored **`Tabwire`** Tab Group per window (`● Tabwire (N)` while active, `Tabwire (N)` while resting, red on Pause). `tabs.focus` no longer steals macOS OS window focus unless `focus_window: true` is passed, and `tabwire_goto` without an explicit `tabId` reuses/creates an agent tab instead of hijacking the user's active tab.
- **Branded Live/Resting Tab Indicator & Popup Controls (`ext-src/core/indicator.ts`, `ext-src/popup/`):** Embedded the Tabwire Rail-Switch SVG logo directly inside the floating chip and tab favicon, distinguishing active execution (`● ` + glowing dot) from resting agent tabs (`○ ` + subtle pill, preserved across SPA title rewrites). Added toolbar owned-tab counter badge and a one-click **Close All** Agent Tabs control in the popup.
- **Parallel Multi-Tab MCP Execution (`src/main.rs`, `src/engine.rs`, `src/protocol.rs`):** Concurrent worker-thread `tools/call` dispatch with per-tab `TabLockMap` serialization, multi-URL background creation (`tabwire_tabs` with `urls: [...]` and `action: "close_owned"`), and parallel multi-tab batch fan-out (`tabwire_batch` with `tabIds: [...]`).
- **Blind Secret Redaction & `blindenv` Bridge (`src/blind.rs`, `tabwire_blind_store`):** Zero-LLM-exposure secret redaction in DOM snapshots/URLs (`[TABWIRE:REDACTED_SECRET#hash]`) with direct TOCTOU-verified secret extraction into `blindenv`.
- **Async Jobs & MCP Tasks `2025-11-25` (`src/jobs.rs`):** Optional `wait_ms` promotion for slow `tabwire_goto` / `tabwire_batch` calls with Unix socket wakeup notifications and delta-only output reads.
- **Trusted Non-Risk Policy Mode (`src/policy.rs`, `src/guard.rs`):** Configurable `trusted-non-risk` mode allowing routine non-risk actions while keeping payment, security, and irreversible actions strictly hard-locked.

### Fixed
- **Unified Hard Lock & IPC Reliability:** Aligned Hard Lock policy across Rust and extension layers and hardened transient socket/IPC error handling.

## 0.4.0 (2026-12-04)

### Added
- **Auto-Setup CLI (`tabwire setup`):** Auto-detects and registers Browser Native Messaging Hosts (all Chromium & Gecko browsers) and AI Agent MCP configs (Claude Desktop, Claude Code, Cursor, Windsurf, Codex CLI, and Antigravity) safely via atomic writes with `--dry-run`, `--client <id>`, and `--cws-id <id>` flags.
- **One-Line Checksum-Verified Release Installer (`tools/install-release.sh` & `site/install.sh`):** Downloads prebuilt `darwin-arm64` / `linux-x86_64` binaries from GitHub Releases, enforces SHA-256 verification against `SHA256SUMS.txt`, and invokes `tabwire setup` with zero Rust or Bun toolchain required.
- **Popup Live Audit Feed (`ext-src/popup/`):** Displays the 5 most recent non-sensitive agent actions directly inside the toolbar popup with color-coded outcome badges (`APPROVED`, `SESSION`, `DENIED`, `BLOCKED`, `OK`), hostnames, relative timestamps, and one-click `Clear` (never logs typed form secrets or full local paths).
- **Static Landing & Privacy Policy Site (`site/`):** Zero-dependency dark-mode launch page for `https://tabwire.orellius.ai` plus standalone public Privacy Policy at `https://tabwire.orellius.ai/privacy` for Chrome Web Store and Firefox AMO listings.

## 0.3.0 (2026-12-04)

### Added
- **Hard Lock Session Approvals (`Always Allow for Current Session`):** Routine reversible workflow steps (form `Continue`/`Save`, non-sensitive file uploads, benign WebMCP tools) can now be granted per-origin for the current session (30-minute in-memory TTL, auto-revoked on Pause or one-click **Revoke** in the popup).
- **Strict Human-in-the-Loop Exclusion:** Irreversible, destructive, financial/purchase, public-publish/deploy/send, opaque `<iframe>`, and arbitrary `eval` controls strictly refuse session grants (`allowSessionGrant: false`) and always enforce explicit per-action confirmation.
- **Centered Approval Window & macOS Focus Restoration:** Hard Lock approval popups open dead-center on the active monitor and automatically return macOS focus to the previously active IDE/app (e.g., Antigravity or Roblox Studio) after approval or denial (`lsappinfo` + `open -b`, zero Accessibility prompts).

### Fixed
- **Non-Submit Checkbox/Radio False Positives:** Clicking plain checkboxes or radios inside forms whose `action` URL contains `/submit/` no longer falsely triggers Hard Lock while keeping destructive checkbox labels strictly gated.
- **Zero-Warning Mozilla AMO Build:** Removed `new Function` from `page.eval` (Chromium routes directly via lazy CDP `Runtime.evaluate`; Gecko returns `UNSUPPORTED_ON_GECKO`), bumped Gecko `strict_min_version` to `142.0`, and pinned Gecko ID to `tabwire@orellius.ai`.

## 0.2.0 (2026-12-04)

Initial clean-room Apache-2.0 release unifying a single ~1.5 MB Rust MCP/CLI binary with Chromium & Gecko MV3 WebExtensions, Zero-Infobar Fast Path, Natural Motion Physics, and Unbypassable Hard Lock.

### Added
- **Dual MCP + CLI Rust Host (`src/`):** Single native binary serving stdio MCP JSON-RPC 2.0, shell CLI (`tabwire status|tabs|goto|snap|act|batch|upload|shot|eval|text|debug|endpoint|serve`), authenticated localhost HTTP bridge, simultaneous multi-browser `0600` Unix socket Native Messaging Host, and 1-hop Direct CDP (`:9222`).
- **Cross-Browser MV3 WebExtensions (`ext-src/`):** Clean-room TypeScript bundles for Chromium (`dist/chromium/`: Brave, Chrome, Edge, Vivaldi, Opera, Comet, Helium, Arc, Dia) and Gecko (`dist/gecko/`: Firefox, Zen Browser, Floorp, LibreWolf) with Zero-Infobar Tier-1 Fast Path and auto-detaching Lazy `chrome.debugger` (Tier-2).
- **Agent-Native Token Compression & WebMCP:** Versioned refs (`@vN:eK` + `STALE_REF`), semantic DOM Diff snapshots (`-77%` chars), atomic multi-step `batch` scripts with server-side waits & assertions, and WebMCP discovery (`<form toolname>` + `document.modelContext`).
- **Natural Motion Physics & Framework SDK (`sdk/ts/`):** Cubic Bézier pointer trajectories with minimum-jerk easing, human typing cadence with thinking pauses, momentum scroll inertia, plus clean-room adapters for Playwright, Puppeteer, and Selenium WebDriver.
- **Unbypassable Hard Lock (`src/guard.rs`, `ext-src/core/approval.ts`, `ext-src/approval/`):** Mandatory isolated human confirmation (`chrome-extension://` / `moz-extension://` `approve.html` with `event.isTrusted`, strict `sender.id`/`sender.url` checks, SHA-256 action digest, background-only 256-bit single-use nonce, anti-TOCTOU target & full-origin checks, `ISOLATED`-world ref storage, strict navigation URL allowlist, and macOS native OS dialog fallback for Direct CDP).
- **Sleek Active Indicator & Tab-Strip Cue (`ext-src/core/indicator.ts`):** Subtle-corner (`7px`/`5px`) closed-Shadow-DOM perimeter glow + floating `[Pause]` chip and auto-restoring live tab-strip favicon & title indicator.
- **Interactive Live Arena & Store Packaging (`tools/`):** Reproducible head-to-head benchmark (`bun run tools/demo-server.ts`), unedited 1:1 real-time README GIF (`assets/demo.gif`), and Chrome Web Store / Firefox AMO packager (`bun run package:store`).
