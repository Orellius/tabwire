// Minimal zero-dependency ambient declarations for Bun build & test scripts
// so `tsc --noEmit` passes cleanly offline without node_modules.

declare module "bun:test" {
  export function describe(label: string, fn: () => void): void;
  export function test(label: string, fn: () => void | Promise<void>): void;
  export interface Expectation<T = unknown> {
    readonly not: Expectation<T>;
    toBe(expected: T): void;
    toEqual(expected: unknown): void;
    toContain(expected: unknown): void;
    toBeGreaterThan(n: number): void;
    toBeGreaterThanOrEqual(n: number): void;
    toBeLessThan(n: number): void;
    toBeLessThanOrEqual(n: number): void;
  }
  export function expect<T>(actual: T): Expectation<T>;
}

declare module "node:fs" {
  export function cpSync(src: string, dest: string, opts?: { recursive?: boolean }): void;
  export function mkdirSync(path: string, opts?: { recursive?: boolean }): void;
  export function rmSync(path: string, opts?: { recursive?: boolean; force?: boolean }): void;
  export function existsSync(path: string): boolean;
  export function readdirSync(path: string): string[];
  export function readFileSync(path: string, encoding: "utf8"): string;
  export function writeFileSync(path: string, data: string): void;
}

declare module "node:path" {
  export function resolve(...paths: string[]): string;
}

interface ImportMeta {
  readonly dir: string;
}

declare const Bun: {
  build(options: {
    entrypoints: string[];
    outdir: string;
    target?: string;
    format?: string;
    minify?: boolean;
    naming?: string;
  }): Promise<{ success: boolean; logs: unknown[] }>;
  spawn(
    cmd: string[],
    options?: {
      stdin?: "pipe" | "ignore" | "inherit";
      stdout?: "pipe" | "ignore" | "inherit";
      stderr?: "pipe" | "ignore" | "inherit";
      env?: Record<string, string | undefined>;
    }
  ): {
    stdin: unknown;
    stdout: ReadableStream<Uint8Array>;
    stderr: ReadableStream<Uint8Array>;
    exited: Promise<number>;
    kill(signal?: string | number): void;
  };
  spawnSync(
    cmd: string[],
    options?: {
      cwd?: string;
      stdout?: "pipe" | "ignore" | "inherit";
      stderr?: "pipe" | "ignore" | "inherit";
    }
  ): {
    exitCode: number;
    stdout: Uint8Array;
    stderr: Uint8Array;
  };
  serve(options: {
    hostname?: string;
    port?: number;
    fetch(req: Request): Response | Promise<Response>;
  }): {
    port: number;
    stop(closeActiveConnections?: boolean): void;
  };
};

declare const process: {
  readonly pid: number;
  readonly env: Record<string, string | undefined>;
  exit(code?: number): never;
};
