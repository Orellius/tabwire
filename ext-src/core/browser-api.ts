// Cross-browser WebExtension API shim (Chromium family + Gecko/Firefox/Zen family).
import type { WebExtApi } from "../webext";
import type { BrowserEngineKind } from "./protocol";

export function getApi(): WebExtApi {
  const g = globalThis as unknown as { browser?: WebExtApi; chrome?: WebExtApi };
  const api = g.browser ?? g.chrome;
  if (!api) {
    throw new Error("Tabwire requires a WebExtension runtime (browser or chrome)");
  }
  return api;
}

export function detectEngine(api: WebExtApi): BrowserEngineKind {
  // Gecko exposes `browser` natively and lacks `chrome.debugger`.
  const ua = typeof navigator !== "undefined" ? navigator.userAgent : "";
  if (/Firefox|Gecko\/|Zen|Floorp|LibreWolf/i.test(ua) && !/Chrome|Chromium/i.test(ua)) {
    return "gecko";
  }
  if (!api.debugger) {
    return "gecko";
  }
  return "chromium";
}

export function detectBrowserName(engine: BrowserEngineKind): string {
  const nav = typeof navigator !== "undefined" ? (navigator as unknown as Record<string, unknown>) : {};
  const ua = typeof nav.userAgent === "string" ? nav.userAgent : "";

  if (engine === "gecko") {
    if (/Zen/i.test(ua)) return "zen";
    if (/Floorp/i.test(ua)) return "floorp";
    if (/LibreWolf/i.test(ua)) return "librewolf";
    if (/Waterfox/i.test(ua)) return "waterfox";
    return "firefox";
  }

  // Brave exposes navigator.brave on Chromium builds; uaData brands detect Edge/Opera/Vivaldi/etc.
  if (nav.brave) return "brave";
  const uaData = nav.userAgentData as { brands?: Array<{ brand: string }> } | undefined;
  const brands = (uaData?.brands ?? []).map((b) => b.brand.toLowerCase()).join(" ");
  if (brands.includes("brave")) return "brave";
  if (brands.includes("edge") || /Edg\//i.test(ua)) return "edge";
  if (brands.includes("opera") || /OPR\//i.test(ua)) return "opera";
  if (brands.includes("vivaldi") || /Vivaldi/i.test(ua)) return "vivaldi";
  if (/Arc\//i.test(ua)) return "arc";
  if (/Comet\//i.test(ua)) return "comet";
  if (/Dia\//i.test(ua)) return "dia";
  if (/Chrome\//i.test(ua)) return "chrome";
  return "chromium";
}

export function extractHostname(url?: string): string {
  if (!url) return "";
  try {
    return new URL(url).hostname.toLowerCase().replace(/\.+$/, "");
  } catch {
    return "";
  }
}

export function isDomainMuted(url: string | undefined, mutedDomains: string[]): boolean {
  const host = extractHostname(url);
  if (!host || mutedDomains.length === 0) return false;
  return mutedDomains.some((raw) => {
    const d = raw.trim().toLowerCase().replace(/^\*\./, "").replace(/\.+$/, "");
    if (!d) return false;
    return host === d || host.endsWith("." + d);
  });
}
