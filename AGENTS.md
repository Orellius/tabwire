# Tabwire — Agent Instructions

- **Repo:** Clean-room Apache-2.0 dual-interface (MCP + CLI) cross-browser automation engine written in Rust (`src/`) + TypeScript WebExtension bundled via `bun` (`ext-src/`).
- **Zero third-party legacy code:** Never copy or vendor third-party non-Apache/non-MIT extensions.
- **Tooling:** Rust (`cargo`) + `bun` only (never `npm`/`pnpm`/`yarn`).
- **Build & Test:**
  - Rust: `cargo fmt --all -- --check && cargo clippy --all-targets -- -D warnings && cargo test`
  - Extension: `bun test && bun run build`
  - Store packages (CWS + AMO + AMO source): `bun run package:store`
  - Full install (Chromium + Gecko Native Messaging + `tabwire` CLI): `./tools/install.sh`
- **Git & Versioning (SemVer) Workflow:**
  - **GitHub Flow:** Never commit directly to `main`. Use short-lived branches (`feat/`, `fix/`, `chore/`, `docs/`, `ci/`), Conventional Commits (zero AI attribution), green CI, and Squash & Merge via PR.
  - **Version Bumping:** Follow SemVer (`PATCH` for fixes, `MINOR` for new features, `MAJOR` for breaking changes). Whenever shipping a new release or store submission, bump the version **in lockstep** across `Cargo.toml`, `package.json`, `server.json`, `ext-src/chromium/manifest.json`, `ext-src/gecko/manifest.json`, and `CHANGELOG.md`, then tag `vX.Y.Z` on `main` only after merge and explicit user approval.
  - **Identifiers:** Keep Gecko add-on ID pinned to `tabwire@orellius.ai` (`orellius.ai` domain).
- **Security Rules:**
  - Never print, log, or commit `~/.config/tabwire/config.json` auth tokens.
  - Keep `~/.tabwire/browsers/*.sock` `0600` inside `0700` dir.
  - Preserve `Policy` guards (`.env`, `.pem`, `.key`, `.ssh/*`, `blocked_domains`, `readonly_domains`).
  - Keep approval gates strict for public mutations, uploads, or destructive clicks (`[RISK]`-tagged controls).
