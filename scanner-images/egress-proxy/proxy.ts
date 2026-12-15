/**
 * The Qaphela egress proxy. This is where Rule 1 (scope is explicit) is enforced.
 *
 * Every scan runs on an internal Docker network with no route out. This proxy is the only exit.
 * It forwards a request only when the host and port are on the allowlist it was started with,
 * and it writes one JSON line to stdout for every request it allowed or refused.
 *
 * It is a single file with no dependencies, so the container can run it directly with Node
 * (type stripping) and the unit tests can import the same file. Keep it free of imports from the
 * rest of the codebase and of any TypeScript syntax that needs compiling (enums, namespaces).
 *
 * It never follows a redirect itself: the scanner receives the 3xx and must ask again through
 * the proxy, where the new host is checked like any other.
 */
import http from "node:http";
import net from "node:net";
import type { Duplex } from "node:stream";

export interface AllowedOrigin {
  host: string;
  port: number;
}

export interface ProxyConfig {
  /** Exact host and port pairs that may be reached. Nothing else is forwarded. */
  allow: AllowedOrigin[];
  /** For plain HTTP the path is visible, so path prefixes are enforced too. Default: everything. */
  pathPrefixes?: string[];
  /**
   * Where an allowed host really lives, as seen from this container. Used to send `localhost` to
   * the Docker host. The scanner still asks for, and the Host header still says, `localhost`.
   */
  hostMap?: Record<string, string>;
  /**
   * A ceiling on forwarded requests (and tunnels opened) per second, whatever the tool asked for.
   * A request over the ceiling waits its turn; it is never dropped. Default: no ceiling.
   */
  maxRps?: number;
  /**
   * A tunnel or relay that carries nothing for this long is closed (default 10 s), and a forwarded
   * request the target does not answer in three times this long gets a 504 from the proxy. Without
   * it, a tool that sends a request the target never answers holds its connection, and stalls the
   * scan, until the target's own timeout.
   */
  idleMs?: number;
  /**
   * The request methods that may be forwarded, upper case. Anything else is refused. This is how a
   * profile that promises to only read is held to it, whatever a tool, or the target's own
   * JavaScript running in the crawler's browser, tries to send. Default: every method.
   *
   * The method is visible in a plain proxy request, and in a tunnel that carries plain HTTP. It is
   * not visible inside TLS: for an https target the tools' own settings are the only control.
   */
  methods?: string[];
}

export interface ProxyLogEntry {
  event: "request";
  at: string;
  kind: "http" | "connect" | "relay";
  method: string;
  host: string;
  port: number;
  path?: string;
  decision: "allow" | "deny";
  reason?: string;
  status?: number;
}

export type Decision = { allow: true; upstreamHost: string } | { allow: false; reason: string };

/**
 * On every response the proxy writes itself, so a runner can tell the proxy's answer from the
 * target's: "denied" on a refusal, "unreachable" when the target did not answer.
 */
export const DENIED_HEADER = "x-qaphela-egress";

/** Spaces requests out to at most `maxRps` a second. Returns how long the caller must wait, in ms. */
export function createPacer(maxRps: number | undefined, nowMs: () => number = () => performance.now()): () => number {
  if (!maxRps || maxRps <= 0) return () => 0;
  const gap = 1000 / maxRps;
  let next = 0;
  return () => {
    const now = nowMs();
    const slot = Math.max(now, next);
    next = slot + gap;
    return slot - now;
  };
}

function normaliseHost(host: string): string {
  return host.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
}

function pathUnder(prefix: string, path: string): boolean {
  if (prefix === "/" || prefix === "") return true;
  const p = prefix.endsWith("/") ? prefix.slice(0, -1) : prefix;
  return path === p || path.startsWith(p + "/");
}

export function decide(config: ProxyConfig, rawHost: string, port: number, path?: string): Decision {
  const host = normaliseHost(rawHost);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return { allow: false, reason: "invalid port" };
  const allowed = config.allow.some((o) => normaliseHost(o.host) === host && o.port === port);
  if (!allowed) return { allow: false, reason: "host and port not in scope" };
  // When the whole origin is in scope there is no path to check, and a scanner's odd-looking paths
  // (encoded separators, dot segments) are legitimate probes of the target itself.
  const wholeOrigin = !config.pathPrefixes || config.pathPrefixes.length === 0 || config.pathPrefixes.some((p) => p === "/" || p === "");
  if (path !== undefined && !wholeOrigin && config.pathPrefixes) {
    if (/%2f|%5c/i.test(path)) return { allow: false, reason: "encoded path separator" };
    let decoded: string;
    try {
      decoded = decodeURIComponent(path);
    } catch {
      return { allow: false, reason: "malformed path encoding" };
    }
    if (decoded.split("/").includes("..")) return { allow: false, reason: "path traversal" };
    if (!config.pathPrefixes.some((prefix) => pathUnder(prefix, decoded))) {
      return { allow: false, reason: "path not in scope" };
    }
  }
  return { allow: true, upstreamHost: config.hostMap?.[host] ?? host };
}

/** How a refusal for the method starts in the log. The summary counts these apart from scope refusals. */
export const METHOD_REFUSED = "method not allowed on this profile:";

export function methodAllowed(config: ProxyConfig, method: string): boolean {
  return !config.methods || config.methods.includes(method.toUpperCase());
}

/** The method, when the bytes start with an HTTP/1 request line; null for anything else (TLS, a body, a fragment). */
export function requestLineMethod(chunk: Buffer): string | null {
  const head = chunk.subarray(0, 2048).toString("latin1");
  const end = head.indexOf("\n");
  const match = /^([A-Za-z]+) \S.* HTTP\/1\.[01]\r?$/.exec(end < 0 ? head : head.slice(0, end));
  return match?.[1] ? match[1].toUpperCase() : null;
}

/** Close both ends of a piped pair once neither has carried a byte for `idleMs`. */
function closeWhenIdle(a: Duplex & { setTimeout?: (ms: number, cb: () => void) => unknown }, b: net.Socket, idleMs: number): void {
  let timer: NodeJS.Timeout;
  const close = () => {
    a.destroy();
    b.destroy();
  };
  const touch = () => {
    clearTimeout(timer);
    timer = setTimeout(close, idleMs);
  };
  a.on("data", touch);
  b.on("data", touch);
  a.on("close", () => clearTimeout(timer));
  b.on("close", () => clearTimeout(timer));
  touch();
}

/** Headers that belong to one hop and must not be forwarded. */
const HOP_HEADERS = new Set([
  "proxy-connection",
  "proxy-authorization",
  "proxy-authenticate",
  "connection",
  "keep-alive",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);

function forwardHeaders(headers: http.IncomingHttpHeaders): http.OutgoingHttpHeaders {
  const out: http.OutgoingHttpHeaders = {};
  for (const [name, value] of Object.entries(headers)) {
    if (value !== undefined && !HOP_HEADERS.has(name.toLowerCase())) out[name] = value;
  }
  return out;
}

export function createEgressProxy(
  config: ProxyConfig,
  log: (entry: ProxyLogEntry) => void,
  now: () => Date = () => new Date(),
): http.Server {
  const idleMs = config.idleMs ?? 10_000;
  const pace = createPacer(config.maxRps);
  const paced = (run: () => void) => {
    const wait = pace();
    if (wait <= 0) run();
    else setTimeout(run, wait);
  };

  const server = http.createServer((req, res) => {
    const method = req.method ?? "GET";
    let url: URL;
    try {
      url = new URL(req.url ?? "");
    } catch {
      // Not a proxy request (no absolute URL). Only the readiness probe is answered.
      if (req.url === "/__qaphela/ready") {
        res.writeHead(200, { "content-type": "text/plain" }).end("ready");
      } else {
        res.writeHead(400, { "content-type": "text/plain" }).end("Qaphela egress proxy: absolute URL required");
      }
      return;
    }

    const port = url.port ? Number(url.port) : 80;
    const path = url.pathname + url.search;
    const base = { event: "request" as const, at: now().toISOString(), kind: "http" as const, method, host: url.hostname, port, path };
    const decision: Decision =
      url.protocol !== "http:"
        ? { allow: false, reason: "only http is proxied in plain form" }
        : url.username !== "" || url.password !== ""
          ? { allow: false, reason: "URL carries credentials" }
          : !methodAllowed(config, method)
            ? { allow: false, reason: `${METHOD_REFUSED} ${method.toUpperCase()}` }
            : decide(config, url.hostname, port, url.pathname);

    if (!decision.allow) {
      log({ ...base, decision: "deny", reason: decision.reason });
      req.resume();
      res
        .writeHead(403, { "content-type": "text/plain", [DENIED_HEADER]: "denied" })
        .end(`Qaphela egress proxy: refused (${decision.reason})`);
      return;
    }

    const upstreamHost = decision.upstreamHost;
    paced(() => {
      const upstream = http.request({ host: upstreamHost, port, method, path, headers: forwardHeaders(req.headers) }, (upstreamRes) => {
        log({ ...base, decision: "allow", status: upstreamRes.statusCode ?? 0 });
        res.writeHead(upstreamRes.statusCode ?? 502, forwardHeaders(upstreamRes.headers));
        upstreamRes.pipe(res);
      });
      let timedOut = false;
      upstream.setTimeout(idleMs * 3, () => {
        timedOut = true;
        upstream.destroy(new Error("no answer in time"));
      });
      upstream.on("error", (error) => {
        // "timeout" is its own word in the log: a slow answer is not the same as a target that is down.
        log({ ...base, decision: "allow", status: timedOut ? 504 : 502, reason: `${timedOut ? "upstream timeout" : "upstream error"}: ${error.message}` });
        if (!res.headersSent) res.writeHead(timedOut ? 504 : 502, { "content-type": "text/plain", [DENIED_HEADER]: timedOut ? "timeout" : "unreachable" });
        res.end(timedOut ? "Qaphela egress proxy: upstream did not answer in time" : "Qaphela egress proxy: upstream unreachable");
      });
      req.pipe(upstream);
    });
  });

  // HTTPS and any other tunnelled traffic: only the host and port are visible, so only they are checked.
  server.on("connect", (req: http.IncomingMessage, client: Duplex, head: Buffer) => {
    const target = req.url ?? "";
    const split = target.lastIndexOf(":");
    const host = split > 0 ? target.slice(0, split) : target;
    const port = split > 0 ? Number(target.slice(split + 1)) : NaN;
    const base = { event: "request" as const, at: now().toISOString(), kind: "connect" as const, method: "CONNECT", host, port };
    const decision = decide(config, host, port);
    client.on("error", () => {});

    if (!decision.allow) {
      log({ ...base, decision: "deny", reason: decision.reason });
      client.end(`HTTP/1.1 403 Forbidden\r\n${DENIED_HEADER}: denied\r\ncontent-length: 0\r\n\r\n`);
      return;
    }

    const upstreamHost = decision.upstreamHost;
    paced(() => {
      if (client.destroyed) return;
      const upstream = net.connect(port, upstreamHost, () => {
        log({ ...base, decision: "allow", status: 200 });
        client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        upstream.pipe(client);
        // Plain HTTP inside a tunnel shows its request lines. A chunk that starts with one for a
        // method the profile does not allow closes the tunnel before the chunk is sent on.
        const pass = (chunk: Buffer): boolean => {
          const method = config.methods ? requestLineMethod(chunk) : null;
          if (method === null || methodAllowed(config, method)) return true;
          log({ ...base, at: now().toISOString(), method, decision: "deny", reason: `${METHOD_REFUSED} ${method}` });
          client.destroy();
          upstream.destroy();
          return false;
        };
        if (head.length > 0 && pass(head)) upstream.write(head);
        client.on("data", (chunk: Buffer) => {
          if (pass(chunk) && !upstream.write(chunk)) {
            client.pause();
            upstream.once("drain", () => client.resume());
          }
        });
        client.on("end", () => upstream.end());
        closeWhenIdle(client, upstream, idleMs);
      });
      upstream.on("error", (error) => {
        log({ ...base, decision: "allow", status: 502, reason: `upstream error: ${error.message}` });
        client.end(`HTTP/1.1 502 Bad Gateway\r\n${DENIED_HEADER}: unreachable\r\ncontent-length: 0\r\n\r\n`);
      });
      client.on("close", () => upstream.destroy());
    });
  });

  return server;
}

/**
 * The scoped TCP relay, for tools that speak raw TCP and cannot use an HTTP proxy (testssl.sh).
 * One listener per allowed origin, on that origin's own port: a connection to this container on
 * port 443 is piped to the one registered host that has port 443, and to nothing else. The
 * destination is fixed when the proxy starts; nothing the client sends can change it.
 *
 * A port is skipped when it is the proxy's own port, or when two allowed origins share it (the
 * relay could not tell which one was meant).
 */
export function relayPlan(config: ProxyConfig, proxyPort: number): AllowedOrigin[] {
  const byPort = new Map<number, AllowedOrigin[]>();
  for (const origin of config.allow) byPort.set(origin.port, [...(byPort.get(origin.port) ?? []), origin]);
  const plan: AllowedOrigin[] = [];
  for (const [port, origins] of byPort) {
    const only = origins[0];
    if (port !== proxyPort && origins.length === 1 && only) plan.push(only);
  }
  return plan;
}

export function createTcpRelay(
  config: ProxyConfig,
  origin: AllowedOrigin,
  log: (entry: ProxyLogEntry) => void,
  now: () => Date = () => new Date(),
): net.Server {
  const pace = createPacer(config.maxRps);
  return net.createServer((client) => {
    const base = { event: "request" as const, at: now().toISOString(), kind: "relay" as const, method: "TCP", host: origin.host, port: origin.port };
    const decision = decide(config, origin.host, origin.port);
    client.on("error", () => {});
    if (!decision.allow) {
      log({ ...base, decision: "deny", reason: decision.reason });
      client.destroy();
      return;
    }
    const upstreamHost = decision.upstreamHost;
    const open = () => {
      if (client.destroyed) return;
      const upstream = net.connect(origin.port, upstreamHost, () => {
        log({ ...base, decision: "allow", status: 200 });
        upstream.pipe(client);
        client.pipe(upstream);
        closeWhenIdle(client, upstream, config.idleMs ?? 10_000);
      });
      upstream.on("error", (error) => {
        log({ ...base, decision: "allow", status: 502, reason: `upstream error: ${error.message}` });
        client.destroy();
      });
      client.on("close", () => upstream.destroy());
    };
    const wait = pace();
    if (wait <= 0) open();
    else setTimeout(open, wait);
  });
}

// Container entry point. The unit tests import this file without the variable set, so nothing starts.
const rawConfig = process.env.QAPHELA_PROXY_CONFIG;
if (rawConfig) {
  const config = JSON.parse(rawConfig) as ProxyConfig;
  const port = Number(process.env.QAPHELA_PROXY_PORT ?? 8080);
  const server = createEgressProxy(config, (entry) => process.stdout.write(JSON.stringify(entry) + "\n"));
  const write = (entry: ProxyLogEntry) => process.stdout.write(JSON.stringify(entry) + "\n");
  const relays = relayPlan(config, port);
  for (const origin of relays) {
    const relay = createTcpRelay(config, origin, write);
    // A port that cannot be bound only costs the raw-TCP tools; the HTTP proxy still starts.
    relay.on("error", (error) => process.stderr.write(`relay ${origin.port}: ${error.message}\n`));
    relay.listen(origin.port, "0.0.0.0");
  }
  server.listen(port, "0.0.0.0", () => {
    process.stdout.write(JSON.stringify({ event: "listening", port, allow: config.allow, relays: relays.map((o) => o.port) }) + "\n");
  });
  const stop = () => server.close(() => process.exit(0));
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);
}
