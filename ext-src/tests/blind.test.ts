import { describe, expect, test } from "bun:test";
import { injectedExtractSecret, injectedSnap } from "../core/dom-engine";

function makeSyntheticToken(prefix: string, body: string): string {
  return prefix + body;
}

describe("blind secret redaction & TOCTOU extraction", () => {
  test("injectedSnap redacts code/pre and readonly input while preserving @vN:eK refs", () => {
    const fakeKey = makeSyntheticToken("sk_live_", "51Nx92Kj82LmPqRsTuVwXyZ0123456789");
    const fakeGh = makeSyntheticToken("ghp_", "1234567890abcdefghijklmnopqrstuvwxyzABCD");

    const codeEl: Record<string, unknown> = {
      tagName: "CODE",
      isConnected: true,
      textContent: fakeKey,
      innerText: fakeKey,
      getAttribute: () => null,
      hasAttribute: () => false,
      matches: () => false,
      querySelector: () => null,
      getBoundingClientRect: () => ({ left: 10, top: 20, width: 220, height: 24, right: 230, bottom: 44 }),
    };
    const inputEl: Record<string, unknown> = {
      tagName: "INPUT",
      isConnected: true,
      value: fakeGh,
      textContent: "",
      innerText: "",
      getAttribute: (k: string) => (k === "type" ? "text" : k === "aria-label" ? "Personal Access Token" : null),
      hasAttribute: (k: string) => k === "readonly",
      matches: (sel: string) => sel.includes("input"),
      querySelector: () => null,
      getBoundingClientRect: () => ({ left: 10, top: 60, width: 280, height: 32, right: 290, bottom: 92 }),
    };
    const repoLinkEl: Record<string, unknown> = {
      tagName: "A",
      isConnected: true,
      textContent: "GitHub - Tripo-Developer/ComfyUI-Tripo (github.com/Tripo-Developer/ComfyUI-Tripo)",
      innerText: "GitHub - Tripo-Developer/ComfyUI-Tripo (github.com/Tripo-Developer/ComfyUI-Tripo)",
      getAttribute: (k: string) => (k === "href" ? "https://github.com/Tripo-Developer/ComfyUI-Tripo" : null),
      hasAttribute: () => false,
      matches: (sel: string) => sel.includes("a[href]"),
      querySelector: () => null,
      getBoundingClientRect: () => ({ left: 10, top: 100, width: 320, height: 24, right: 330, bottom: 124 }),
    };

    const splitHalfSecret = makeSyntheticToken("aB3k9-Qp2mX7vL4n/", "R8tY5wZ1cF6hJ0dE9u");
    const splitSecretLinkEl: Record<string, unknown> = {
      tagName: "A",
      isConnected: true,
      textContent: `Secret token ${splitHalfSecret}`,
      innerText: `Secret token ${splitHalfSecret}`,
      getAttribute: (k: string) => (k === "href" ? "https://dashboard.example.com/tokens" : null),
      hasAttribute: () => false,
      matches: (sel: string) => sel.includes("a[href]"),
      querySelector: () => null,
      getBoundingClientRect: () => ({ left: 10, top: 132, width: 320, height: 24, right: 330, bottom: 156 }),
    };

    const nodes = [codeEl, inputEl, repoLinkEl, splitSecretLinkEl];
    let cursor = -1;

    const prevWin = (globalThis as Record<string, unknown>).window;
    const prevDoc = (globalThis as Record<string, unknown>).document;
    const prevLoc = (globalThis as Record<string, unknown>).location;
    const prevNodeFilter = (globalThis as Record<string, unknown>).NodeFilter;

    const fakeWin: Record<string, unknown> = {
      innerWidth: 1280,
      innerHeight: 720,
      getComputedStyle: () => ({ visibility: "visible", display: "block", opacity: "1" }),
    };
    (globalThis as Record<string, unknown>).window = fakeWin;
    (globalThis as Record<string, unknown>).location = {
      href: "https://dashboard.example.com/apikeys",
      origin: "https://dashboard.example.com",
    };
    (globalThis as Record<string, unknown>).NodeFilter = { SHOW_ELEMENT: 1 };
    (globalThis as Record<string, unknown>).document = {
      title: "API Keys",
      createTreeWalker: () => ({
        nextNode: () => {
          cursor++;
          return cursor < nodes.length ? nodes[cursor] : null;
        },
      }),
      querySelectorAll: () => [],
    };

    try {
      const snap = injectedSnap({
        gen: 4,
        viewportOnly: true,
        maxItems: 50,
        includeFiles: true,
        redactSecrets: true,
      });

      expect(snap.items.length).toBe(4);
      expect(snap.items[0].ref).toBe("@v4:e1");
      expect(snap.items[0].tag).toBe("code");
      expect(snap.items[0].label).toContain("[TABWIRE:REDACTED_SECRET#");
      expect(snap.items[0].label).not.toContain(fakeKey);

      expect(snap.items[1].ref).toBe("@v4:e2");
      expect(snap.items[1].value).toContain("[TABWIRE:REDACTED_SECRET#");
      expect(snap.items[1].value).not.toContain(fakeGh);

      expect(snap.items[2].ref).toBe("@v4:e3");
      expect(snap.items[2].label).toContain("Tripo-Developer/ComfyUI-Tripo");
      expect(snap.items[2].label).toContain("github.com/Tripo-Developer/ComfyUI-Tripo");
      expect(snap.items[2].label).not.toContain("[TABWIRE:REDACTED_SECRET#");

      expect(snap.items[3].ref).toBe("@v4:e4");
      expect(snap.items[3].label).toContain("[TABWIRE:REDACTED_SECRET#");
      expect(snap.items[3].label).not.toContain(splitHalfSecret);

      // Extract untouched element succeeds with exact full secret
      const extracted = injectedExtractSecret({ target: "@v4:e1", expectedGen: 4 });
      expect(extracted.ok).toBe(true);
      expect(extracted.value).toBe(fakeKey);

      // Stale generation is rejected
      const stale = injectedExtractSecret({ target: "@v3:e1", expectedGen: 4 });
      expect(stale.ok).toBe(false);
      expect(stale.code).toBe("STALE_REF");

      // TOCTOU content swap is detected and rejected without leaking text
      codeEl.textContent = makeSyntheticToken("sk_live_", "attacker_swapped_value_000000000000");
      const tampered = injectedExtractSecret({ target: "@v4:e1", expectedGen: 4 });
      expect(tampered.ok).toBe(false);
      expect(tampered.code).toBe("BLIND_TOCTOU_MISMATCH");
      expect(tampered.error).not.toContain("attacker_swapped");
    } finally {
      (globalThis as Record<string, unknown>).window = prevWin;
      (globalThis as Record<string, unknown>).document = prevDoc;
      (globalThis as Record<string, unknown>).location = prevLoc;
      (globalThis as Record<string, unknown>).NodeFilter = prevNodeFilter;
    }
  });
});
