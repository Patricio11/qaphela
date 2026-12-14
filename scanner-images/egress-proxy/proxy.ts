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
}

export interface ProxyLogEntry {
  event: "request";
  at: string;
  kind: "http" | "connect";
  method: string;
  host: string;
  port: number;
  path?: string;
  decision: "allow" | "deny";
  reason?: string;
  status?: number;
}

export type Decision = { allow: true; upstreamHost: string } | { allow: false; reason: string };

export const DENIED_HEADER = "x-qaphela-egress";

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
  if (path !== undefined && config.pathPrefixes && config.pathPrefixes.length > 0) {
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
          : decide(config, url.hostname, port, url.pathname);

    if (!decision.allow) {
      log({ ...base, decision: "deny", reason: decision.reason });
      req.resume();
      res
        .writeHead(403, { "content-type": "text/plain", [DENIED_HEADER]: "denied" })
        .end(`Qaphela egress proxy: refused (${decision.reason})`);
      return;
    }

    const upstream = http.request(
      { host: decision.upstreamHost, port, method, path, headers: forwardHeaders(req.headers) },
      (upstreamRes) => {
        log({ ...base, decision: "allow", status: upstreamRes.statusCode ?? 0 });
        res.writeHead(upstreamRes.statusCode ?? 502, forwardHeaders(upstreamRes.headers));
        upstreamRes.pipe(res);
      },
    );
    upstream.on("error", (error) => {
      log({ ...base, decision: "allow", status: 502, reason: `upstream error: ${error.message}` });
      if (!res.headersSent) res.writeHead(502, { "content-type": "text/plain" });
      res.end("Qaphela egress proxy: upstream unreachable");
    });
    req.pipe(upstream);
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

    const upstream = net.connect(port, decision.upstreamHost, () => {
      log({ ...base, decision: "allow", status: 200 });
      client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head.length > 0) upstream.write(head);
      upstream.pipe(client);
      client.pipe(upstream);
    });
    upstream.on("error", (error) => {
      log({ ...base, decision: "allow", status: 502, reason: `upstream error: ${error.message}` });
      client.end("HTTP/1.1 502 Bad Gateway\r\ncontent-length: 0\r\n\r\n");
    });
    client.on("close", () => upstream.destroy());
  });

  return server;
}

// Container entry point. The unit tests import this file without the variable set, so nothing starts.
const rawConfig = process.env.QAPHELA_PROXY_CONFIG;
if (rawConfig) {
  const config = JSON.parse(rawConfig) as ProxyConfig;
  const port = Number(process.env.QAPHELA_PROXY_PORT ?? 8080);
  const server = createEgressProxy(config, (entry) => process.stdout.write(JSON.stringify(entry) + "\n"));
  server.listen(port, "0.0.0.0", () => {
    process.stdout.write(JSON.stringify({ event: "listening", port, allow: config.allow }) + "\n");
  });
  const stop = () => server.close(() => process.exit(0));
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);
}
