# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability or Hard Lock bypass in Tabwire, please report it privately via **GitHub Security Advisories** (`Security` -> `Advisories` -> `Report a vulnerability`) rather than opening a public issue.

Please include:
- Target browser & OS version
- Exact reproduction steps (CLI command, MCP call, or minimal HTML fixture)
- Expected vs. actual Hard Lock / Policy behavior

---

## Security Architecture & Invariants

Tabwire is designed under a **zero-trust model for both web page content and LLM tool calls**:

1. **Unbypassable Hard Lock (Enabled by Default):**
   - High-risk actions (`publish`, `delete`, `pay`, `checkout`, `transfer`, `submit`, `approve`, `grant access`, etc.), external form submissions, external file uploads, WebMCP invocations, opaque `<iframe>` clicks, `Enter`/`Space` form submissions, `type`/`fill` click-smuggling onto buttons/checkboxes, and arbitrary `eval` on external origins are blocked at the engine chokepoint (Rust host + MV3 extension).
   - No MCP parameter, CLI flag, or environment variable can disable Hard Lock or supply a pre-approved token (only the user editing `~/.config/tabwire/policy.toml` can adjust policy; `TABWIRE_HARD_LOCK_STRICT=1` is tighten-only).
   - Human confirmation occurs exclusively in an isolated extension window (`chrome-extension://` or `moz-extension://` `approve.html`, or out-of-band OS dialog in Direct CDP mode), enforcing:
     - `event.isTrusted === true` on approval clicks (**Deny** is focused by default)
     - Strict `sender.id === runtime.id` and exact `sender.url` verification
     - SHA-256 `actionDigest` binding `(category, tabId, origin, tag, role, label, inputType, formAction, href, payload)`
     - Background-only 256-bit CSPRNG single-use `approvalNonce` (never returned to callers or pages, atomically burned on execution)
     - Anti-TOCTOU target & full-origin (`scheme://host[:port]`) re-verification immediately before execution
     - Fail-closed behavior on window close, timeout, inspection error, or malformed URL
2. **ISOLATED-World DOM State Shielding:**
   - Extension snapshots (`window.__tabwire_state` `@vN:eK` refs), target inspection, DOM actions, and upload preparation run in the browser's `ISOLATED` world so hostile `MAIN`-world page scripts cannot tamper with refs or spoof DOM properties.
3. **Protected Origin & Navigation Allowlist:**
   - Navigation (`goto`, `tabs create`) allows only `http://`, `https://`, and exact `about:blank`, rejecting ASCII control characters (`java\tscript:`), backslash authority obfuscation, and internal/extension schemes (`chrome-extension://`, `moz-extension://`, `chrome://`, `brave://`, `chrome-untrusted://`, `javascript:`, `data:`, `file:`).
4. **Local IPC & File Guards:**
   - Per-browser Unix domain sockets (`~/.tabwire/browsers/*.sock`) are created with mode `0600` inside a `0700` directory and authenticated with a constant-time per-user token (`~/.config/tabwire/config.json`, mode `0600`).
   - Uploads unconditionally refuse sensitive credential files (`.env`, `.pem`, `.key`, `.p12`, `.pfx`, `.ssh/*`, `.gnupg/*`, `.aws/credentials`, `credentials.json`, `token.json`, Tabwire's own `config.json`) regardless of `policy.toml`.
   - Non-sensitive Hard Lock decision metadata is appended to `~/.tabwire/audit.log` (`0600`).
5. **Prompt-Injection Framing:**
   - Page snapshots, extracted text, and debug output returned over MCP are wrapped in `<tabwire_page_content untrusted="true">` boundaries.
