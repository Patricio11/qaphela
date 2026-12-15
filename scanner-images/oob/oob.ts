/**
 * The Qaphela out-of-band (OOB) listener and its probe, in one file with no dependencies.
 *
 * Some flaws cannot be seen in the response: a server that fetches a URL it was given (SSRF) shows
 * nothing to the caller. The proof is the fetch itself arriving somewhere we can see. Public
 * scanners use a hosted service for that, which means telling a third party about the target.
 * This listener is local instead: it runs on this machine for the length of one scan.
 *
 *   listener  accepts any HTTP request, answers 200 with an empty body, and writes one JSON line
 *             per request. It never makes a request of its own and holds no data.
 *   probe     sends the GET requests it was given, through the egress proxy, one at a time, and
 *             writes one JSON line per request. It reads no response body.
 *
 * Keep this file free of imports from the rest of the codebase and of TypeScript syntax that
 * needs compiling: the container runs it directly, and the unit tests import the same file.
 */
import http from "node:http";
import net from "node:net";
import tls from "node:tls";

export interface CallbackEntry {
  event: "callback";
  at: string;
  method: string;
  path: string;
  remote: string;
  userAgent: string;
}

export function createListener(log: (entry: CallbackEntry) => void, now: () => Date = () => new Date()): http.Server {
  return http.createServer((req, res) => {
    req.resume();
    log({
      event: "callback",
      at: now().toISOString(),
      method: req.method ?? "GET",
      // Cut hard: whatever calls back controls this text.
      path: (req.url ?? "").slice(0, 300),
      remote: req.socket.remoteAddress ?? "",
      userAgent: String(req.headers["user-agent"] ?? "").slice(0, 200),
    });
    res.writeHead(200, { "content-type": "text/plain", "content-length": "0" }).end();
  });
}

export interface ProbeRequest {
  id: string;
  url: string;
}

export interface ProbeConfig {
  /** `http://egress:8080` */
  proxy: string;
  requests: ProbeRequest[];
  gapMs?: number;
  timeoutMs?: number;
}

export interface ProbeEntry {
  event: "probe";
  id: string;
  status: number | null;
  error?: string;
}

/** One GET through an HTTP proxy: plain for http, a CONNECT tunnel and TLS for https. Resolves with the status code. */
export function getThroughProxy(proxy: URL, target: URL, timeoutMs: number): Promise<number> {
  return new Promise((resolve, reject) => {
    const proxyPort = Number(proxy.port || 80);
    const done = (req: http.ClientRequest) => {
      req.setTimeout(timeoutMs, () => req.destroy(new Error("timed out")));
      req.on("response", (res) => {
        res.resume();
        resolve(res.statusCode ?? 0);
      });
      req.on("error", reject);
      req.end();
    };
    const headers = { host: target.host, "user-agent": "Qaphela-OOB-Probe", accept: "*/*", connection: "close" };
    if (target.protocol === "http:") {
      done(http.request({ host: proxy.hostname, port: proxyPort, method: "GET", path: target.toString(), headers }));
      return;
    }
    const port = Number(target.port || 443);
    const socket = net.connect(proxyPort, proxy.hostname, () => {
      socket.write(`CONNECT ${target.hostname}:${port} HTTP/1.1\r\nHost: ${target.hostname}:${port}\r\n\r\n`);
    });
    socket.setTimeout(timeoutMs, () => socket.destroy(new Error("timed out")));
    socket.once("error", reject);
    socket.once("data", (chunk) => {
      const status = Number(/^HTTP\/1\.\d (\d{3})/.exec(chunk.toString("latin1"))?.[1] ?? 0);
      if (status !== 200) {
        socket.destroy();
        resolve(status);
        return;
      }
      // The certificate is not verified: this request tests the target, it does not trust it.
      const secure = tls.connect({ socket, servername: target.hostname, rejectUnauthorized: false });
      secure.once("error", reject);
      done(http.request({ createConnection: () => secure, method: "GET", path: target.pathname + target.search, headers }));
    });
  });
}

export async function runProbe(config: ProbeConfig, log: (entry: ProbeEntry) => void): Promise<void> {
  const proxy = new URL(config.proxy);
  for (const request of config.requests) {
    try {
      const status = await getThroughProxy(proxy, new URL(request.url), config.timeoutMs ?? 8000);
      log({ event: "probe", id: request.id, status });
    } catch (error) {
      log({ event: "probe", id: request.id, status: null, error: error instanceof Error ? error.message : String(error) });
    }
    await new Promise((resolve) => setTimeout(resolve, config.gapMs ?? 100));
  }
}

// Container entry point. The unit tests import this file without the variable set, so nothing starts.
const mode = process.env.QAPHELA_OOB_MODE;
const write = (entry: object) => process.stdout.write(JSON.stringify(entry) + "\n");
if (mode === "listener") {
  const port = Number(process.env.QAPHELA_OOB_PORT ?? 8080);
  const server = createListener(write);
  server.listen(port, "0.0.0.0", () => write({ event: "listening", port }));
  const stop = () => server.close(() => process.exit(0));
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);
} else if (mode === "probe") {
  const config = JSON.parse(process.env.QAPHELA_OOB_PROBE ?? "{}") as ProbeConfig;
  runProbe(config, write).then(
    () => process.exit(0),
    (error) => {
      process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
      process.exit(1);
    },
  );
}
