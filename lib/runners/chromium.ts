/**
 * One page, loaded in the Chromium of the pinned crawler image, and printed as the browser had it
 * after its scripts ran. No window, no profile that outlives it, no way out but the scan's proxy.
 *
 * The container is the sandbox: nobody, no capabilities, a read-only disk, no route out. Chrome's own
 * sandbox needs privileges that the container does not have.
 */
export const CHROMIUM = "chromium-browser";

/** How long the page's scripts get, in the page's own time. */
const BUDGET_MS = 4000;

export function dumpDomCommand(options: { url: string; proxyUrl: string }): string[] {
  return [
    "--headless",
    "--no-sandbox",
    "--disable-gpu",
    "--disable-dev-shm-usage",
    "--user-data-dir=/tmp/profile",
    "--no-first-run",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-sync",
    "--disable-default-apps",
    "--disable-domain-reliability",
    // A browser's own protection against a script in the address was taken out of Chromium years ago. Nothing here turns a protection off.
    `--proxy-server=${options.proxyUrl}`,
    // Without this a browser asks a local address directly, past the proxy.
    "--proxy-bypass-list=<-loopback>",
    `--virtual-time-budget=${BUDGET_MS}`,
    "--dump-dom",
    options.url,
  ];
}

/** `Chromium 158.0.8127.36 Alpine Linux` becomes `Chromium 158`. */
export function browserName(versionLine: string): string {
  return /^(Chromium|Google Chrome) (\d+)/.exec(versionLine.trim())?.slice(1, 3).join(" ") ?? "Chromium";
}
