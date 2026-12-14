# Store Submission Guide — Chrome Web Store & Firefox Add-ons (AMO)

This guide contains ready-to-paste metadata, permission justifications, and the exact build/upload flow for submitting **Tabwire** to both the **Chrome Web Store (CWS)** and **Mozilla Add-ons (AMO)**.

---

## 1. Build Verified Store Archives

```bash
bun test
bun run package:store
```

Outputs in `dist/store/`:
- `tabwire-chromium-cws-v<ver>.zip` — Chrome Web Store package (`manifest.json` has local dev `"key"` stripped automatically; description `<= 132` chars).
- `tabwire-gecko-amo-v<ver>.zip` — Firefox Add-ons package (`strict_min_version: "142.0"` + `data_collection_permissions: { required: ["none"] }`).
- `tabwire-amo-source-v<ver>.zip` — Clean zero-dependency TypeScript source + `BUILD_INSTRUCTIONS.md` for AMO source-code review.

---

## 2. Store Listing Copy (Ready to Paste)

- **Name:** `Tabwire`
- **Category:** `Developer Tools`
- **Language:** `English`
- **Homepage URL:** `https://tabwire.orellius.ai`
- **Privacy Policy URL:** `https://tabwire.orellius.ai/privacy` (mirrors `PRIVACY.md`)
- **Support URL:** `https://github.com/Orellius/tabwire/issues`

**Short Summary (107 chars, under CWS 132-char limit):**
> Ultra-fast local AI browser bridge: Zero-Infobar Fast Path, auto-detaching lazy CDP, WebMCP, and Hard Lock.

**Full Description:**
> Tabwire connects your local AI coding agents (MCP or CLI) directly to your running signed-in browser — with zero remote servers, zero telemetry, and zero account lock-in.
>
> **Key Features:**
> - **Zero-Infobar Fast Path:** Executes DOM snapshots, form fills, clicks, Shadow DOM traversal, and visible screenshots through standard extension scripting with no persistent yellow debugging banner.
> - **Auto-Detaching Lazy CDP (Chromium):** Attaches `chrome.debugger` only on demand for local file uploads, hardware-trusted input, or background captures, then detaches automatically.
> - **Unbypassable Hard Lock:** Blocks destructive, publish, payment, upload, external form submission, and arbitrary JS evaluation actions until you explicitly confirm in an isolated extension approval window (`Deny` focused by default).
> - **Visible Control & Instant Kill Switch:** Subtle perimeter glow, live tab-strip cue, floating `[Pause]` button, and one-click per-domain mute.
> - **100% Local & Open Source (Apache-2.0):** Communicates exclusively with the local `tabwire` Rust Native Messaging Host over private `0600` Unix sockets. No data ever leaves your machine.

---

## 3. Single Purpose & Permission Justifications (CWS + AMO)

**Single Purpose Statement:**
> Bridge user-initiated local MCP/CLI automation commands on the user's machine to browser tabs with explicit visual feedback and human-in-the-loop approval for risky actions.

| Permission | Reviewer Justification |
| :--- | :--- |
| `nativeMessaging` | Required to communicate with the user's locally installed `com.tabwire.bridge` Rust binary over stdio Native Messaging. No remote network connections are made. |
| `tabs` | Required to list, focus, open, close, navigate, and capture visible screenshots of tabs when instructed by the local host. |
| `scripting` | Required to inject self-contained `ISOLATED`-world DOM snapshot/action functions and the closed Shadow DOM active-indicator overlay on user-selected tabs. |
| `activeTab` | Allows immediate interaction with the user's active tab when invoked locally. |
| `host_permissions: <all_urls>` | Users automate arbitrary websites and local dev servers (`localhost`, GitHub, admin dashboards, etc.) via their local AI agent; domain access can be muted per-site in the popup or restricted in `~/.config/tabwire/policy.toml`. |
| `debugger` *(Chromium only)* | Used lazily and auto-detached immediately for operations impossible via `scripting` alone: attaching local files (`DOM.setFileInputFiles`), hardware-trusted input (`Input.dispatchMouseEvent`/`insertText`), background-tab screenshots, and console/network debugging. Never attached eagerly. |
| `storage` | Persists local-only UI preferences (`paused`, `mutedDomains`, `indicatorStyle`) in `storage.local`. |
| `alarms` | Keeps the MV3 Service Worker reconnected to the local Native Messaging Host if the host restarts. |

**Data Disclosure Answers (CWS Privacy Practices & AMO):**
- Does this extension collect or transmit user data? **No** (all checkboxes unchecked; `data_collection_permissions.required = ["none"]` in Gecko manifest).
- Does it use remote code? **No** (all scripts are locally bundled TypeScript with zero remote script loading).

---

## 4. Upload Checklist & Post-Publish Native Host Sync

### Chrome Web Store
1. Register/open the [Chrome Web Store Developer Dashboard](https://chrome.google.com/webstore/devconsole).
2. Upload `dist/store/tabwire-chromium-cws-v<ver>.zip`.
3. Upload store graphics (128×128 icon from `assets/icons/icon128.png` + screenshots of the Live Arena & Hard Lock confirmation dialog).
4. Paste the Single Purpose, Permission Justifications, and Privacy Policy URL above.
5. **Important after first upload:** Copy the permanent 32-character **Store Extension ID** assigned by Google and add `"chrome-extension://<STORE_EXT_ID>/"` alongside the local dev ID in `tools/install.sh` (`allowed_origins`) so both Store installs and local unpacked installs connect to `com.tabwire.bridge`!

### Firefox Add-ons (AMO)
1. Open the [Firefox Add-on Developer Hub](https://addons.mozilla.org/developers/).
2. Choose **On this site** (listed) and upload `dist/store/tabwire-gecko-amo-v<ver>.zip`.
3. When prompted *"Does your add-on require source code?"*, choose **Yes** and upload `dist/store/tabwire-amo-source-v<ver>.zip`.
4. Note for reviewers: zero `node_modules`, zero remote calls, reproducible via `bun run build` (`minify: false`).
5. Because `browser_specific_settings.gecko.id` is already pinned to `tabwire@orellius.ai`, `tools/install.sh` already authorizes AMO installs out of the box!
