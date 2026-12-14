# Tabwire Privacy Policy

**Last updated:** 2026-12-04

Tabwire is a 100% local, open-source (Apache-2.0) browser bridge. **We do not collect, store, sell, or transmit any user data.**

## What Data Tabwire Collects

**None.** Tabwire has:
- **Zero telemetry or analytics**
- **Zero remote servers, cloud relays, or external API calls**
- **Zero tracking, cookies, or third-party scripts**

## How Tabwire Works Locally

- **Local-Only IPC:** The Tabwire WebExtension communicates exclusively with the local `tabwire` Native Messaging Host installed on your own computer (`com.tabwire.bridge`) over browser Native Messaging stdio and private per-user Unix sockets (`0600` permissions in `~/.tabwire/browsers/`).
- **On-Demand Page Access:** Tabwire accesses page DOM or captures a visible tab screenshot only when explicitly invoked by a local MCP client or CLI command initiated on your machine. You can pause all agent access globally or mute specific domains at any time from the toolbar popup or in-page `[Pause]` button.
- **Local Extension Storage:** `chrome.storage.local` / `browser.storage.local` stores only your local UI settings (`paused`, `mutedDomains`, and `indicatorStyle`) on your device. This data never leaves your browser.
- **Local Audit Log:** When Hard Lock gates a high-risk action in Direct CDP mode, Tabwire appends a local JSONL entry (timestamp, category, origin, action summary, and digest prefix — never passwords or auth tokens) to `~/.tabwire/audit.log` (`0600`) on your machine.

## Data Sharing

Tabwire does not share, sell, or transfer any data to third parties. Whatever AI assistant or local script you choose to connect to Tabwire's MCP/CLI interface runs under your own control and configuration.

## Contact

Questions or privacy inquiries can be opened via GitHub Issues on [Orellius/tabwire](https://github.com/Orellius/tabwire).
