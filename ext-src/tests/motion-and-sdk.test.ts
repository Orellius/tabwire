import { describe, expect, test } from "bun:test";
import {
  bezierMousePath,
  createSeededRng,
  naturalKeystrokePlan,
  realisticScrollPlan,
  wrapPlaywrightPage,
  wrapPuppeteerPage,
  wrapSeleniumDriver,
  type PlaywrightLikePage,
  type PuppeteerLikePage,
  type SeleniumLikeActions,
  type SeleniumLikeDriver,
} from "../../sdk/ts/index";

describe("natural motion physics", () => {
  test("bezierMousePath curves smoothly and lands on exact destination", () => {
    const rng = createSeededRng(42);
    const path = bezierMousePath(20, 30, 520, 430, rng);
    expect(path.length).toBeGreaterThanOrEqual(10);
    expect(path.length).toBeLessThanOrEqual(28);
    expect(path[path.length - 1].x).toBe(520);
    expect(path[path.length - 1].y).toBe(430);
    const mid = path[Math.floor(path.length / 2)];
    const straightY = 30 + (430 - 30) * ((mid.x - 20) / (520 - 20));
    expect(Math.abs(mid.y - straightY)).toBeGreaterThan(2);
  });

  test("naturalKeystrokePlan adds thinking pauses after punctuation", () => {
    const rng = createSeededRng(7);
    const plan = naturalKeystrokePlan("Hello, world! Ready.", rng);
    expect(plan.length).toBe(20);
    expect(plan[6].delayMs).toBeGreaterThan(130);
    expect(plan[13].delayMs).toBeGreaterThan(130);
  });

  test("realisticScrollPlan sums accurately to requested delta with inertia tail", () => {
    const rng = createSeededRng(99);
    const plan = realisticScrollPlan(0, 720, rng);
    const totalY = plan.reduce((acc, s) => acc + s.dy, 0);
    expect(Math.abs(totalY - 720)).toBeLessThan(0.01);
    expect(plan[plan.length - 1].delayMs).toBeGreaterThan(plan[0].delayMs);
  });
});

describe("framework adapters (Playwright, Puppeteer, Selenium)", () => {
  test("Playwright adapter executes Bézier click, natural typing, and momentum scroll", async () => {
    const events: string[] = [];
    const mockPage: PlaywrightLikePage = {
      mouse: {
        move: async (x, y) => { events.push(`move:${Math.round(x)},${Math.round(y)}`); },
        down: async () => { events.push("down"); },
        up: async () => { events.push("up"); },
        wheel: async (dx, dy) => { events.push(`wheel:${dx},${dy}`); },
      },
      keyboard: {
        insertText: async (t) => { events.push(`text:${t}`); },
        type: async (t) => { events.push(`type:${t}`); },
      },
    };
    const ctrl = wrapPlaywrightPage(mockPage, { rng: createSeededRng(1), noSleep: true });
    await ctrl.smoothClick(400, 300);
    await ctrl.naturalType("Hi!");
    await ctrl.smoothScroll(0, 480);

    expect(ctrl.cursor()).toEqual([400, 300]);
    expect(events.filter((e) => e.startsWith("move:")).length).toBeGreaterThanOrEqual(10);
    expect(events).toContain("down");
    expect(events).toContain("up");
    expect(events).toContain("text:H");
    expect(events).toContain("text:!");
    expect(events.filter((e) => e.startsWith("wheel:")).length).toBeGreaterThanOrEqual(5);
  });

  test("Puppeteer adapter executes Bézier click, natural typing, and wheel scroll", async () => {
    let moves = 0;
    let typed = "";
    let scrolledY = 0;
    const mockPage: PuppeteerLikePage = {
      mouse: {
        move: async () => { moves++; },
        down: async () => {},
        up: async () => {},
        wheel: async ({ deltaY = 0 }) => { scrolledY += deltaY; },
      },
      keyboard: {
        sendCharacter: async (c) => { typed += c; },
        type: async (t) => { typed += t; },
      },
    };
    const ctrl = wrapPuppeteerPage(mockPage, { rng: createSeededRng(2), noSleep: true });
    await ctrl.smoothClick(350, 260);
    await ctrl.naturalType("Tabwire");
    await ctrl.smoothScroll(0, 500);

    expect(moves).toBeGreaterThanOrEqual(10);
    expect(typed).toBe("Tabwire");
    expect(scrolledY).toBe(500);
  });

  test("Selenium WebDriver adapter executes Actions Bézier chain, typing, and scroll script", async () => {
    const ops: string[] = [];
    const makeActions = (): SeleniumLikeActions => ({
      move(o) { ops.push(`mv:${o.x},${o.y}`); return this; },
      press() { ops.push("press"); return this; },
      release() { ops.push("release"); return this; },
      pause(ms) { ops.push(`pause:${ms}`); return this; },
      sendKeys(...k) { ops.push(`key:${k.join("")}`); return this; },
      async perform() { ops.push("perform"); },
    });
    const mockDriver: SeleniumLikeDriver = {
      actions: () => makeActions(),
      executeScript: async (_s, dx, dy) => { ops.push(`scroll:${dx},${dy}`); return undefined as never; },
    };
    const ctrl = wrapSeleniumDriver(mockDriver, { rng: createSeededRng(3), noSleep: true });
    await ctrl.smoothClick(480, 320);
    await ctrl.naturalType("Zen");
    await ctrl.smoothScroll(0, 360);

    expect(ops.filter((o) => o.startsWith("mv:")).length).toBeGreaterThanOrEqual(10);
    expect(ops).toContain("press");
    expect(ops).toContain("release");
    expect(ops).toContain("key:Z");
    expect(ops).toContain("key:n");
    expect(ops.filter((o) => o.startsWith("scroll:")).length).toBeGreaterThanOrEqual(5);
  });
});
