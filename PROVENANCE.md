# Asset Provenance

| Path | Origin | Tool / Source & License | Sign-off |
| :--- | :--- | :--- | :--- |
| `assets/logo.svg` | Hand-authored vector SVG — **Rail-Switch** monochrome geometric SaaS mark (two opposing tab rails connected by one continuous diagonal bridge) | Original SVG authored in-repo (Apache-2.0) | Orellius (2026-12-04) |
| `assets/icons/icon{16,48,128}.png` | Rasterized from `assets/logo.svg` | `rsvg-convert` (Apache-2.0) | Orellius (2026-12-04) |
| `ext-src/core/indicator.ts` | Clean-room Shadow DOM viewport glow, subtle-corner chip (`Tabwire • Active [Pause]`), and live tab-strip favicon/title badge | Original TypeScript/CSS (Apache-2.0) | Verified live on signed-in Brave |
| `ext-src/popup/*` | Clean-room dark-mode toolbar popup UI | Original HTML/CSS/TS (Apache-2.0) | Draft |
| `assets/demo.gif` | Unedited 1:1 real-time 12 FPS capture of `tools/fixtures/demo.html` driven by `tabwire` CLI on Brave (`53ms` 12-action Fast Path vs Natural Motion) | Captured via CDP `Page.startScreencast` + `ffmpeg` 2-pass palette (Apache-2.0) | Visual keyframes inspected (2026-12-04) |
