// Clean-room, zero-dependency framework adapters for Playwright, Puppeteer, and Selenium WebDriver
// plus Tabwire HTTP JSON-RPC bridge client (Apache-2.0).
// Duck-typed interfaces avoid forcing users to install heavy framework dependencies they don't use.

import {
  bezierMousePath,
  naturalKeystrokePlan,
  realisticScrollPlan,
  sleep,
  type RngFn,
} from "../../ext-src/core/motion";

export interface NaturalMotionOptions {
  rng?: RngFn;
  /** Skip sleeps (set true in unit tests for instant deterministic verification). */
  noSleep?: boolean;
}

export interface NaturalMotionController {
  smoothMove(x: number, y: number): Promise<void>;
  smoothClick(x: number, y: number, opts?: { clickCount?: number }): Promise<void>;
  naturalType(text: string): Promise<void>;
  smoothScroll(dx: number, dy: number): Promise<void>;
  cursor(): [number, number];
}

// ---------------------------------------------------------------------------
// 1. Playwright Adapter (duck-typed against playwright / playwright-core Page)
// ---------------------------------------------------------------------------
export interface PlaywrightLikePage {
  mouse: {
    move(x: number, y: number): Promise<void>;
    down(opts?: { button?: "left" | "right" | "middle"; clickCount?: number }): Promise<void>;
    up(opts?: { button?: "left" | "right" | "middle"; clickCount?: number }): Promise<void>;
    wheel(deltaX: number, deltaY: number): Promise<void>;
  };
  keyboard: {
    insertText?(text: string): Promise<void>;
    type(text: string, opts?: { delay?: number }): Promise<void>;
  };
}

export function wrapPlaywrightPage(
  page: PlaywrightLikePage,
  opts: NaturalMotionOptions = {}
): NaturalMotionController {
  const rng = opts.rng ?? Math.random;
  const wait = opts.noSleep ? async () => {} : sleep;
  let cx = 120;
  let cy = 120;

  return {
    cursor: () => [cx, cy],
    async smoothMove(x: number, y: number) {
      const path = bezierMousePath(cx, cy, x, y, rng);
      for (const pt of path) {
        await page.mouse.move(pt.x, pt.y);
        await wait(pt.delayMs);
      }
      cx = x;
      cy = y;
    },
    async smoothClick(x: number, y: number, clickOpts) {
      await this.smoothMove(x, y);
      await wait(45);
      const clickCount = clickOpts?.clickCount ?? 1;
      await page.mouse.down({ button: "left", clickCount });
      await wait(55);
      await page.mouse.up({ button: "left", clickCount });
    },
    async naturalType(text: string) {
      const plan = naturalKeystrokePlan(text, rng);
      for (const step of plan) {
        if (page.keyboard.insertText) {
          await page.keyboard.insertText(step.ch);
        } else {
          await page.keyboard.type(step.ch);
        }
        await wait(step.delayMs);
      }
    },
    async smoothScroll(dx: number, dy: number) {
      const plan = realisticScrollPlan(dx, dy, rng);
      for (const st of plan) {
        await page.mouse.wheel(st.dx, st.dy);
        await wait(st.delayMs);
      }
    },
  };
}

// ---------------------------------------------------------------------------
// 2. Puppeteer Adapter (duck-typed against puppeteer / puppeteer-core Page)
// ---------------------------------------------------------------------------
export interface PuppeteerLikePage {
  mouse: {
    move(x: number, y: number): Promise<void>;
    down(opts?: { button?: "left" | "right" | "middle"; clickCount?: number }): Promise<void>;
    up(opts?: { button?: "left" | "right" | "middle"; clickCount?: number }): Promise<void>;
    wheel(opts: { deltaX?: number; deltaY?: number }): Promise<void>;
  };
  keyboard: {
    sendCharacter?(char: string): Promise<void>;
    type(text: string, opts?: { delay?: number }): Promise<void>;
  };
}

export function wrapPuppeteerPage(
  page: PuppeteerLikePage,
  opts: NaturalMotionOptions = {}
): NaturalMotionController {
  const rng = opts.rng ?? Math.random;
  const wait = opts.noSleep ? async () => {} : sleep;
  let cx = 120;
  let cy = 120;

  return {
    cursor: () => [cx, cy],
    async smoothMove(x: number, y: number) {
      const path = bezierMousePath(cx, cy, x, y, rng);
      for (const pt of path) {
        await page.mouse.move(pt.x, pt.y);
        await wait(pt.delayMs);
      }
      cx = x;
      cy = y;
    },
    async smoothClick(x: number, y: number, clickOpts) {
      await this.smoothMove(x, y);
      await wait(45);
      const clickCount = clickOpts?.clickCount ?? 1;
      await page.mouse.down({ button: "left", clickCount });
      await wait(55);
      await page.mouse.up({ button: "left", clickCount });
    },
    async naturalType(text: string) {
      const plan = naturalKeystrokePlan(text, rng);
      for (const step of plan) {
        if (page.keyboard.sendCharacter) {
          await page.keyboard.sendCharacter(step.ch);
        } else {
          await page.keyboard.type(step.ch);
        }
        await wait(step.delayMs);
      }
    },
    async smoothScroll(dx: number, dy: number) {
      const plan = realisticScrollPlan(dx, dy, rng);
      for (const st of plan) {
        await page.mouse.wheel({ deltaX: st.dx, deltaY: st.dy });
        await wait(st.delayMs);
      }
    },
  };
}

// ---------------------------------------------------------------------------
// 3. Selenium WebDriver Adapter (duck-typed against selenium-webdriver)
// ---------------------------------------------------------------------------
export interface SeleniumLikeActions {
  move(opts: { x: number; y: number; origin?: string }): SeleniumLikeActions;
  press(): SeleniumLikeActions;
  release(): SeleniumLikeActions;
  pause(ms: number): SeleniumLikeActions;
  sendKeys(...keys: string[]): SeleniumLikeActions;
  perform(): Promise<void>;
}

export interface SeleniumLikeDriver {
  actions(opts?: { async?: boolean }): SeleniumLikeActions;
  executeScript<T = unknown>(script: string, ...args: unknown[]): Promise<T>;
}

export function wrapSeleniumDriver(
  driver: SeleniumLikeDriver,
  opts: NaturalMotionOptions = {}
): NaturalMotionController {
  const rng = opts.rng ?? Math.random;
  const wait = opts.noSleep ? async () => {} : sleep;
  let cx = 120;
  let cy = 120;

  return {
    cursor: () => [cx, cy],
    async smoothMove(x: number, y: number) {
      const path = bezierMousePath(cx, cy, x, y, rng);
      let chain = driver.actions({ async: true });
      for (const pt of path) {
        chain = chain.move({ x: Math.round(pt.x), y: Math.round(pt.y), origin: "viewport" });
        if (!opts.noSleep) chain = chain.pause(pt.delayMs);
      }
      await chain.perform();
      cx = x;
      cy = y;
    },
    async smoothClick(x: number, y: number) {
      await this.smoothMove(x, y);
      let chain = driver.actions({ async: true }).press();
      if (!opts.noSleep) chain = chain.pause(55);
      await chain.release().perform();
    },
    async naturalType(text: string) {
      const plan = naturalKeystrokePlan(text, rng);
      let chain = driver.actions({ async: true });
      for (const step of plan) {
        chain = chain.sendKeys(step.ch);
        if (!opts.noSleep) chain = chain.pause(step.delayMs);
      }
      await chain.perform();
    },
    async smoothScroll(dx: number, dy: number) {
      const plan = realisticScrollPlan(dx, dy, rng);
      for (const st of plan) {
        await driver.executeScript("window.scrollBy(arguments[0], arguments[1]);", st.dx, st.dy);
        await wait(st.delayMs);
      }
    },
  };
}

// ---------------------------------------------------------------------------
// 4. Tabwire Local HTTP JSON-RPC Bridge Client (`tabwire serve`)
// ---------------------------------------------------------------------------
export class TabwireHttpClient {
  private readonly baseUrl: string;
  private readonly token: string;

  constructor(token: string, baseUrl = "http://127.0.0.1:18768") {
    this.token = token;
    this.baseUrl = baseUrl.replace(/\/$/, "");
  }

  async endpoint(): Promise<Record<string, unknown>> {
    const resp = await fetch(`${this.baseUrl}/endpoint`, {
      headers: { Authorization: `Bearer ${this.token}` },
    });
    if (!resp.ok) throw new Error(`Tabwire /endpoint HTTP ${resp.status}`);
    return (await resp.json()) as Record<string, unknown>;
  }

  async call(tool: string, args: Record<string, unknown> = {}): Promise<{ ok: boolean; text: string; mcp: unknown }> {
    const resp = await fetch(`${this.baseUrl}/rpc`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${this.token}`,
      },
      body: JSON.stringify({ tool, args }),
    });
    const data = (await resp.json()) as { ok: boolean; text?: string; error?: string; mcp?: unknown };
    if (!resp.ok || !data.ok) {
      throw new Error(data.error || `Tabwire RPC HTTP ${resp.status}`);
    }
    return { ok: true, text: data.text ?? "", mcp: data.mcp };
  }
}
