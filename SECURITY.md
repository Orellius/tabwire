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
5. **Hardware-Backed Scoped Capability Grants (`tabwire grant`, v0.7.0):**
   - `tabwire grant create|list|revoke|verify` is strictly CLI-only (`src/cli.rs`) and is never exposed as an MCP tool in `src/protocol.rs`.
   - Grants are ECDSA P-256 (SHA-256, ASN.1 DER, canonical low-S) signatures over domain-separated (`tabwire-grant-v1\0`) sorted-key UTF-8 JSON payloads including `version`, verified against the pinned uncompressed SEC1 public key in `~/.config/tabwire/grant_key.pub` (`0600`).
   - On macOS, private keys are created and queried strictly inside the Secure Enclave (`kSecAttrTokenIDSecureEnclave`) with `kSecAccessControlPrivateKeyUsage | kSecAccessControlUserPresence` (Touch ID / device passcode). Unsigned/ad-hoc builds that receive `OSStatus -34018` (`errSecMissingEntitlement`) fail closed instead of falling back to software keys.
   - Exact `scheme://host[:port]` origin matching only (no wildcards, no subdomain matching, no `http://` downgrade, no non-loopback `http://` grants, strict canonical IPv6 and port validation) and a strict grantable subset only (`publish`, `post`, `submit`, `reply`, `send`, `upload`, `release`, `launch`, `פרסם`, `שלח`).
   - An unbypassable Hard Floor runs before grant matching: `paymentHosts`, `sensitiveUrlTokens` (with bounded percent-decoding, compound token/case/digit splitting such as `Enable2FA`/`EnableOAuth2`/`userLogin`, and decoded keyword checks), credential/OTP/card/`autocomplete`/cross-origin `iframe`/declarative WebMCP `<form toolname>` controls, `formaction` overrides, truncated inspections, implicit `key` / `NumpadEnter` form submissions, destructive/billing/security keywords (English + Hebrew, stripping niqqud/bidi/zero-width chars, folding fullwidth/confusables, splitting camelCase, stripping Hebrew proclitics), `type`/`fill`, `tabwire_blind_store`, `tabwire_eval`, and `webmcp` can never be bypassed by any signed grant.
   - All grant files (`grant_key.pub`, `grants.json`, `grants.ledger.json`, `grants.ledger.lock`, `grants.audit.jsonl`) live strictly under `~/.config/tabwire/` (failing closed if `HOME` is unset or relative), operated via `dir_fd` (`openat`/`renameat`/`fstatat`, `O_NOFOLLOW`, `O_NONBLOCK`, `O_EXCL`, EUID, `nlink == 1`, mode `0600`). Consumption acquires `flock(LOCK_EX)` with `(st_dev, st_ino)` re-verification on the never-unlinked `grants.ledger.lock`, requires an initialized ledger entry (deleting `grants.ledger.json` fails closed against replay/un-revocation), and atomically burns `use_count` + appends the audit entry **before** dispatching the browser action (at-most-once spending).
   - Missing, malformed, expired, not-yet-valid, revoked, exhausted, symlinked, or loose-permission grant files fail closed to the normal Hard Lock prompt. In WebExtension Hub mode (Chromium & Gecko), the Rust host never forwards caller-supplied `hostGrant` values; when an active grant exists, it inspects the target via `page.inspect` (`ISOLATED` world), verifies the Hard Floor + exact origin + burn-before-dispatch ledger, and attaches a single-action `hostGrant` proof bound by canonical cross-language SHA-256 digest (`tabwire-host-grant-v1\0`). The extension independently enforces its own Hard Floor (`isExtensionHostGrantEligible`), recomputes the digest against a fresh `ISOLATED`-world inspection (hashing upload basenames identically across Chromium and Gecko), and re-checks post-motion `elementFromPoint(x, y)` coordinates and tab URL/origin before dispatch; any mismatch falls back to the `approve.html` Hard Lock prompt.
   - `tabwire_status` exposes only read-only summary metadata (`active` count and nearest TTL), never grant IDs, signatures, or origins.
6. **Prompt-Injection Framing:**
   - Page snapshots, extracted text, and debug output returned over MCP are wrapped in `<tabwire_page_content untrusted="true">` boundaries.
