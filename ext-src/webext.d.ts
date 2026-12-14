// Zero-dependency minimal WebExtension ambient types for Chromium & Gecko MV3.

export interface WebExtPort {
  name: string;
  postMessage(msg: unknown): void;
  disconnect(): void;
  onMessage: { addListener(fn: (msg: unknown) => void): void };
  onDisconnect: { addListener(fn: () => void): void };
}

export interface WebExtTab {
  id?: number;
  windowId?: number;
  groupId?: number;
  active?: boolean;
  highlighted?: boolean;
  title?: string;
  url?: string;
  status?: string;
  incognito?: boolean;
}

export type TabGroupColor =
  | "grey"
  | "blue"
  | "red"
  | "yellow"
  | "green"
  | "pink"
  | "purple"
  | "cyan"
  | "orange";

export interface WebExtInjectionResult {
  frameId?: number;
  result?: unknown;
}

export interface WebExtDebugger {
  attach(target: { tabId: number }, version: string): Promise<void>;
  detach(target: { tabId: number }): Promise<void>;
  sendCommand(
    target: { tabId: number },
    method: string,
    params?: Record<string, unknown>
  ): Promise<unknown>;
  onEvent: {
    addListener(
      fn: (
        source: { tabId?: number },
        method: string,
        params?: Record<string, unknown>
      ) => void
    ): void;
  };
  onDetach: {
    addListener(fn: (source: { tabId?: number }, reason: string) => void): void;
  };
}

export interface WebExtMessageSender {
  id?: string;
  url?: string;
  origin?: string;
  tab?: WebExtTab;
}

export interface WebExtApi {
  runtime: {
    id?: string;
    lastError?: { message?: string };
    getManifest(): { version?: string; name?: string };
    getURL(path: string): string;
    connectNative(application: string): WebExtPort;
    sendMessage(message: unknown): Promise<unknown>;
    onMessage: {
      addListener(
        fn: (
          msg: unknown,
          sender: WebExtMessageSender,
          sendResponse: (resp: unknown) => void
        ) => boolean | void
      ): void;
    };
    onInstalled?: { addListener(fn: () => void): void };
    onStartup?: { addListener(fn: () => void): void };
  };
  tabs: {
    query(queryInfo: Record<string, unknown>): Promise<WebExtTab[]>;
    get(tabId: number): Promise<WebExtTab>;
    create(props: { url?: string; active?: boolean; windowId?: number }): Promise<WebExtTab>;
    update(
      tabId: number,
      props: { url?: string; active?: boolean }
    ): Promise<WebExtTab>;
    remove(tabId: number | number[]): Promise<void>;
    group?(options: { tabIds: number | number[]; groupId?: number }): Promise<number>;
    ungroup?(tabIds: number | number[]): Promise<void>;
    captureVisibleTab(
      windowId: number | undefined,
      options: { format: "jpeg" | "png"; quality?: number }
    ): Promise<string>;
    onUpdated: {
      addListener(
        fn: (tabId: number, changeInfo: { status?: string; url?: string; title?: string }) => void
      ): void;
      removeListener(
        fn: (tabId: number, changeInfo: { status?: string; url?: string; title?: string }) => void
      ): void;
    };
    onRemoved: {
      addListener(fn: (tabId: number) => void): void;
    };
  };
  tabGroups?: {
    update(
      groupId: number,
      props: { title?: string; color?: TabGroupColor; collapsed?: boolean }
    ): Promise<unknown>;
    get?(groupId: number): Promise<{
      id: number;
      title?: string;
      color?: TabGroupColor;
      collapsed?: boolean;
      windowId?: number;
    }>;
    onRemoved?: { addListener(fn: (group: { id: number }) => void): void };
  };
  windows?: {
    create?(info?: {
      url?: string;
      focused?: boolean;
      type?: "normal" | "popup" | "panel";
      width?: number;
      height?: number;
      left?: number;
      top?: number;
    }): Promise<{ id?: number; tabs?: WebExtTab[] }>;
    get?(windowId: number): Promise<{
      id?: number;
      left?: number;
      top?: number;
      width?: number;
      height?: number;
      state?: string;
    }>;
    getCurrent?(): Promise<{
      id?: number;
      left?: number;
      top?: number;
      width?: number;
      height?: number;
    }>;
    getLastFocused?(): Promise<{
      id?: number;
      left?: number;
      top?: number;
      width?: number;
      height?: number;
      state?: string;
    }>;
    update(
      windowId: number,
      info: { focused?: boolean; left?: number; top?: number; width?: number; height?: number }
    ): Promise<unknown>;
    remove?(windowId: number): Promise<void>;
    onRemoved?: { addListener(fn: (windowId: number) => void): void };
  };
  scripting: {
    executeScript(injection: {
      target: { tabId: number; allFrames?: boolean };
      func?: (...args: any[]) => unknown;
      args?: unknown[];
      world?: "ISOLATED" | "MAIN";
    }): Promise<WebExtInjectionResult[]>;
  };
  action?: {
    setBadgeText(details: { text: string; tabId?: number }): Promise<void>;
    setBadgeBackgroundColor(details: {
      color: string;
      tabId?: number;
    }): Promise<void>;
    setTitle?(details: { title: string; tabId?: number }): Promise<void>;
  };
  alarms?: {
    create(name: string, info: { periodInMinutes?: number }): void;
    onAlarm: { addListener(fn: (alarm: { name: string }) => void): void };
  };
  storage: {
    local: {
      get(keys?: string | string[] | Record<string, unknown>): Promise<Record<string, unknown>>;
      set(items: Record<string, unknown>): Promise<void>;
      remove?(keys: string | string[]): Promise<void>;
    };
  };
  debugger?: WebExtDebugger;
}

declare global {
  // eslint-disable-next-line no-var
  var chrome: WebExtApi | undefined;
  // eslint-disable-next-line no-var
  var browser: WebExtApi | undefined;
}
