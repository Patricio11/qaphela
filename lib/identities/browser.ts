import { type ChildProcess, spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import type { Readable, Writable } from "node:stream";
import type { BrowserSession } from "@/scanner-images/egress-proxy/identity";

/**
 * A sign-in done by a person, in a window of the browser that is already installed.
 *
 * This is for what Qaphela must not or cannot do itself: a CAPTCHA, single sign-on, a passkey. It
 * solves nothing and hides nothing. The person does it, and what is kept is what the browser sends
 * to the target: its cookies, and the sign-in headers the page adds. What the window sends to anyone
 * else, such as the single sign-on provider, is never read.
 *
 * The profile is new and is deleted afterwards. The browser is driven over a pipe, so no port is
 * opened that another program could connect to.
 */

const PROFILE_PREFIX = "qaphela-sign-in-";

export class HandSignInError extends Error {}

/** Chrome or Edge, where an installer puts them. QAPHELA_BROWSER names another Chromium. */
export function findBrowser(env: NodeJS.ProcessEnv = process.env, exists: (file: string) => boolean = existsSync): string | null {
  if (env.QAPHELA_BROWSER) return exists(env.QAPHELA_BROWSER) ? env.QAPHELA_BROWSER : null;
  const windows = [env.PROGRAMFILES, env["PROGRAMFILES(X86)"], env.LOCALAPPDATA].flatMap((root) => (root ? [`${root}\\Google\\Chrome\\Application\\chrome.exe`, `${root}\\Microsoft\\Edge\\Application\\msedge.exe`] : []));
  const others = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/microsoft-edge",
  ];
  return [...windows, ...others].find(exists) ?? null;
}

const SIGN_IN_HEADER = /^(authorization|x-[a-z0-9-]*(auth|token|session|csrf|xsrf|api-?key)[a-z0-9-]*)$/i;

/** The headers that carry a sign-in, from one request to the target. Nothing from a request to anyone else. */
export function signInHeaders(url: string, headers: Record<string, string>, origin: string): Record<string, string> {
  if (!URL.canParse(url) || new URL(url).origin !== origin) return {};
  return Object.fromEntries(Object.entries(headers).flatMap(([name, value]) => (SIGN_IN_HEADER.test(name) && value && !/[^\x20-\x7e]/.test(value) ? [[name.toLowerCase(), value]] : [])));
}

interface Message {
  id?: number;
  method?: string;
  params?: Record<string, unknown>;
  result?: Record<string, unknown>;
  error?: { message: string };
  sessionId?: string;
}

/** The DevTools protocol over a pair of pipes: JSON messages, each ended by a zero byte. */
class Pipe {
  private next = 1;
  private readonly waiting = new Map<number, { resolve: (result: Record<string, unknown>) => void; reject: (error: Error) => void }>();
  private readonly to: Writable;

  constructor(to: Writable, from: Readable, onEvent: (message: Message) => void) {
    this.to = to;
    // A window that is closed takes its pipes with it. `closed` reports that, so a write error here adds nothing.
    to.on("error", () => {});
    from.on("error", () => {});
    let rest = "";
    from.setEncoding("utf8");
    from.on("data", (chunk: string) => {
      const parts = (rest + chunk).split("\0");
      rest = parts.pop() ?? "";
      for (const part of parts) {
        const message = JSON.parse(part) as Message;
        if (message.id === undefined) onEvent(message);
        else {
          const waiting = this.waiting.get(message.id);
          this.waiting.delete(message.id);
          if (message.error) waiting?.reject(new Error(message.error.message));
          else waiting?.resolve(message.result ?? {});
        }
      }
    });
    from.on("close", () => {
      for (const { reject } of this.waiting.values()) reject(new HandSignInError(CLOSED));
      this.waiting.clear();
    });
  }

  send(method: string, params: Record<string, unknown> = {}, sessionId?: string): Promise<Record<string, unknown>> {
    const id = this.next++;
    return new Promise((resolve, reject) => {
      this.waiting.set(id, { resolve, reject });
      this.to.write(`${JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) })}\0`);
    });
  }
}

const CLOSED = "The window was closed before the session was kept. Open it again, sign in, and press I am signed in while it is still open.";

export interface HandSignInOptions {
  browser: string;
  origin: string;
  startUrl: string;
  /** The address the cookies are read for: the one the sign-in is checked with. */
  checkUrl: string;
  /** Resolves when the person is done. Rejecting closes the window and keeps nothing. */
  done: (window: { closed: AbortSignal }) => Promise<void>;
  /** For tests on a machine without a screen. */
  headless?: boolean;
}

const exited = (child: ChildProcess) => new Promise<void>((resolve) => (child.exitCode !== null || child.signalCode !== null ? resolve() : child.once("exit", () => resolve())));

/** Open the window, wait for the person, and return what the browser sends to the target. */
export async function signInByHand(options: HandSignInOptions): Promise<BrowserSession> {
  const profile = await mkdtemp(path.join(tmpdir(), PROFILE_PREFIX));
  const child = spawn(
    options.browser,
    [`--user-data-dir=${profile}`, "--remote-debugging-pipe", "--no-first-run", "--no-default-browser-check", "--disable-sync", ...(options.headless ? ["--headless=new"] : []), "--new-window", "about:blank"],
    { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] },
  );
  const closed = new AbortController();
  child.once("error", () => closed.abort(new HandSignInError("The browser could not be started.")));
  child.once("exit", () => closed.abort(new HandSignInError(CLOSED)));
  const gone = new Promise<never>((_, reject) => closed.signal.addEventListener("abort", () => reject(closed.signal.reason as Error), { once: true }));
  gone.catch(() => {});

  const headers: Record<string, string> = {};
  let userAgent = "";
  const pages = new Set<string>();
  let pipe: Pipe | null = null;
  try {
    const watch = { autoAttach: true, waitForDebuggerOnStart: true, flatten: true };
    let firstPage: (session: string) => void = () => {};
    const first = new Promise<string>((resolve) => (firstPage = resolve));
    pipe = new Pipe(child.stdio[3] as Writable, child.stdio[4] as Readable, ({ method, params = {}, sessionId }) => {
      if (method === "Target.attachedToTarget") {
        // Every window and frame starts paused, so its first request is seen too.
        const session = params.sessionId as string;
        const isPage = (params.targetInfo as { type: string }).type === "page";
        if (isPage) pages.add(session);
        const quiet = (name: string, values?: Record<string, unknown>) => pipe?.send(name, values, session).catch(() => {});
        void quiet("Network.enable");
        void quiet("Target.setAutoAttach", watch);
        void quiet("Runtime.runIfWaitingForDebugger");
        if (isPage) firstPage(session);
      } else if (method === "Target.detachedFromTarget") {
        pages.delete(params.sessionId as string);
        // The last tab is closed, but on macOS, and with some settings elsewhere, the browser stays running.
        if (pages.size === 0) closed.abort(new HandSignInError(CLOSED));
      } else if (method === "Network.requestWillBeSent" && sessionId) {
        const { url, headers: sent } = params.request as { url: string; headers: Record<string, string> };
        Object.assign(headers, signInHeaders(url, sent, options.origin));
        // What the browser calls itself to the target: a target can tie the session to it.
        const agent = Object.entries(sent).find(([name]) => name.toLowerCase() === "user-agent")?.[1];
        if (agent && url.startsWith(`${options.origin}/`) && /^[\x20-\x7e]{1,400}$/.test(agent)) userAgent = agent;
      }
    });
    const channel = pipe;
    await Promise.race([channel.send("Target.setAutoAttach", watch), gone]);
    const page = await Promise.race([first, gone]);
    await Promise.race([channel.send("Page.navigate", { url: options.startUrl }, page), gone]);
    await Promise.race([options.done({ closed: closed.signal }), gone]);

    const [open] = pages;
    if (!open) throw new HandSignInError(CLOSED);
    const { cookies } = (await Promise.race([channel.send("Network.getCookies", { urls: [options.checkUrl] }, open), gone])) as { cookies: { name: string; value: string }[] };
    const session: BrowserSession = { cookies: cookies.map((cookie) => `${cookie.name}=${cookie.value}`).join("; "), headers, ...(userAgent ? { userAgent } : {}) };
    if (!session.cookies && Object.keys(headers).length === 0) throw new HandSignInError("The browser holds no cookie and no token for this target, so there was nothing to keep. Finish signing in first.");
    return session;
  } finally {
    if (child.exitCode === null && pipe) void pipe.send("Browser.close").catch(() => {});
    const timer = setTimeout(() => child.kill(), 5_000);
    if (child.pid !== undefined) await exited(child);
    clearTimeout(timer);
    await removeProfile(profile);
  }
}

/** The profile holds a signed-in session. The browser's helpers keep files open for a moment after it has closed. */
async function removeProfile(profile: string): Promise<void> {
  await rm(profile, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 }).catch(() => console.error(`[sign-in] The browser profile could not be deleted. Delete it by hand: ${profile}`));
}

/** Profiles of windows that were open when a worker died. */
export async function removeLeftoverProfiles(): Promise<void> {
  const names = await readdir(tmpdir()).catch(() => []);
  for (const name of names) if (name.startsWith(PROFILE_PREFIX)) await removeProfile(path.join(tmpdir(), name));
}
