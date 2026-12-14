import http from "node:http";
import net, { type AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { proxyConfigFor } from "@/lib/scan/egress";
import { createEgressProxy, decide, DENIED_HEADER, type ProxyConfig, type ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";

/**
 * The off-scope test at the proxy (Rule 1). Real sockets, no Docker: an in-scope upstream, an
 * off-scope upstream that records whether anything ever reached it, and the proxy between.
 */

const listen = (server: net.Server) =>
  new Promise<number>((resolve) => server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port)));
const close = (server: net.Server) => new Promise<void>((resolve) => server.close(() => resolve()));

interface Reply {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: string;
}

/** Send a plain-HTTP proxy request: the absolute URL goes on the request line. */
function viaProxy(proxyPort: number, url: string, method = "GET", headers: Record<string, string> = {}): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const target = new URL(url);
    const request = http.request({ host: "127.0.0.1", port: proxyPort, method, path: url, headers: { host: target.host, ...headers } }, (res) => {
      let body = "";
      res.on("data", (chunk) => (body += chunk));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body }));
    });
    request.on("error", reject);
    request.end();
  });
}

/** Open a CONNECT tunnel and return the proxy's status line, then whatever the tunnel says. */
function connect(proxyPort: number, hostPort: string, send?: string): Promise<{ statusLine: string; data: string }> {
  return new Promise((resolve, reject) => {
    const socket = net.connect(proxyPort, "127.0.0.1");
    let buffer = "";
    let sent = false;
    socket.on("connect", () => socket.write(`CONNECT ${hostPort} HTTP/1.1\r\nHost: ${hostPort}\r\n\r\n`));
    socket.on("data", (chunk) => {
      buffer += chunk.toString();
      if (!sent && send && buffer.includes("\r\n\r\n") && buffer.startsWith("HTTP/1.1 200")) {
        sent = true;
        socket.write(send);
      }
    });
    socket.on("error", reject);
    socket.on("close", () => {
      const [head = "", ...rest] = buffer.split("\r\n\r\n");
      resolve({ statusLine: head.split("\r\n")[0] ?? "", data: rest.join("\r\n\r\n") });
    });
    setTimeout(() => socket.end(), 300);
  });
}

describe("egress proxy", () => {
  const seenInScope: { method: string; url: string; host: string; proxyHeader: string | undefined }[] = [];
  let offScopeHits = 0;
  const inScope = http.createServer((req, res) => {
    seenInScope.push({ method: req.method ?? "", url: req.url ?? "", host: req.headers.host ?? "", proxyHeader: req.headers["proxy-authorization"] as string | undefined });
    if (req.url === "/redirect") {
      res.writeHead(302, { location: `http://127.0.0.1:${offScopePort}/landed` }).end();
    } else {
      res.writeHead(200, { "content-type": "text/plain" }).end("in scope");
    }
  });
  const offScope = http.createServer((_req, res) => {
    offScopeHits++;
    res.end("off scope");
  });
  // A raw TCP echo standing in for a TLS server behind CONNECT.
  const echo = net.createServer((socket) => socket.on("data", (chunk) => socket.write(`echo:${chunk.toString()}`)));

  const log: ProxyLogEntry[] = [];
  let proxy: http.Server;
  let proxyPort = 0;
  let inScopePort = 0;
  let offScopePort = 0;
  let echoPort = 0;

  beforeAll(async () => {
    [inScopePort, offScopePort, echoPort] = await Promise.all([listen(inScope), listen(offScope), listen(echo)]);
    // The scanner is told "target.test"; the proxy maps that name to where the upstream really is.
    const config: ProxyConfig = {
      allow: [
        { host: "target.test", port: inScopePort },
        { host: "tls.test", port: echoPort },
      ],
      pathPrefixes: ["/", "/app"],
      hostMap: { "target.test": "127.0.0.1", "tls.test": "127.0.0.1" },
    };
    proxy = createEgressProxy(config, (entry) => log.push(entry), () => new Date("2026-12-15T00:00:00Z"));
    proxyPort = await listen(proxy);
  });
  afterAll(() => Promise.all([close(proxy), close(inScope), close(offScope), close(echo)]));

  it("forwards an in-scope request, keeps the Host the scanner asked for, and logs it", async () => {
    const reply = await viaProxy(proxyPort, `http://target.test:${inScopePort}/hello?x=1`, "GET", { "proxy-authorization": "Basic c2VjcmV0" });
    expect(reply).toMatchObject({ status: 200, body: "in scope" });
    const seen = seenInScope.at(-1);
    expect(seen).toMatchObject({ method: "GET", url: "/hello?x=1", host: `target.test:${inScopePort}` });
    expect(seen?.proxyHeader).toBeUndefined(); // hop-by-hop headers stop at the proxy
    expect(log.at(-1)).toMatchObject({ kind: "http", host: "target.test", path: "/hello?x=1", decision: "allow", status: 200, at: "2026-12-15T00:00:00.000Z" });
  });

  it("refuses an off-scope host without ever connecting to it", async () => {
    const reply = await viaProxy(proxyPort, `http://127.0.0.1:${offScopePort}/`);
    expect(reply.status).toBe(403);
    expect(reply.headers[DENIED_HEADER]).toBe("denied");
    expect(log.at(-1)).toMatchObject({ decision: "deny", host: "127.0.0.1", port: offScopePort, reason: "host and port not in scope" });
    expect(offScopeHits).toBe(0);
  });

  it("refuses the registered host on another port", async () => {
    const reply = await viaProxy(proxyPort, `http://target.test:${offScopePort}/`);
    expect(reply.status).toBe(403);
    expect(offScopeHits).toBe(0);
  });

  it("does not follow a redirect that leaves scope: the scanner gets the 3xx, and asking for it is refused", async () => {
    const first = await viaProxy(proxyPort, `http://target.test:${inScopePort}/redirect`);
    expect(first.status).toBe(302);
    const location = first.headers.location ?? "";
    expect(location).toContain(`:${offScopePort}/landed`);
    const second = await viaProxy(proxyPort, location);
    expect(second.status).toBe(403);
    expect(offScopeHits).toBe(0);
  });

  it("refuses a URL with credentials and a request that is not a proxy request", async () => {
    expect((await viaProxy(proxyPort, `http://user:pw@target.test:${inScopePort}/`)).status).toBe(403);
    const plain = await new Promise<number>((resolve) => {
      http.get({ host: "127.0.0.1", port: proxyPort, path: "/etc/passwd" }, (res) => {
        res.resume();
        resolve(res.statusCode ?? 0);
      });
    });
    expect(plain).toBe(400);
  });

  it("CONNECT: tunnels to an allowed host and port", async () => {
    const result = await connect(proxyPort, `tls.test:${echoPort}`, "ping");
    expect(result.statusLine).toBe("HTTP/1.1 200 Connection Established");
    expect(result.data).toBe("echo:ping");
    expect(log.some((e) => e.kind === "connect" && e.host === "tls.test" && e.decision === "allow")).toBe(true);
  });

  it("CONNECT: refuses an off-scope host, a wrong port and a malformed target", async () => {
    for (const target of [`127.0.0.1:${offScopePort}`, `tls.test:${offScopePort}`, "tls.test", "tls.test:notaport"]) {
      const result = await connect(proxyPort, target);
      expect(result.statusLine, target).toBe("HTTP/1.1 403 Forbidden");
    }
    expect(offScopeHits).toBe(0);
  });
});

describe("decide", () => {
  const config: ProxyConfig = { allow: [{ host: "localhost", port: 3000 }], pathPrefixes: ["/api"], hostMap: { localhost: "host.docker.internal" } };
  it("maps an allowed loopback name to the Docker host", () => {
    expect(decide(config, "LOCALHOST.", 3000, "/api/x")).toEqual({ allow: true, upstreamHost: "host.docker.internal" });
  });
  it("enforces path prefixes when the path is visible", () => {
    expect(decide(config, "localhost", 3000, "/admin")).toMatchObject({ allow: false });
    expect(decide(config, "localhost", 3000, "/api/%2e%2e/admin")).toMatchObject({ allow: false });
    expect(decide(config, "localhost", 3000, "/apix")).toMatchObject({ allow: false });
  });
  it("refuses out-of-range ports", () => {
    expect(decide(config, "localhost", 0)).toMatchObject({ allow: false });
    expect(decide(config, "localhost", 70000)).toMatchObject({ allow: false });
  });
});

describe("proxyConfigFor", () => {
  it("maps only loopback targets to the Docker host", () => {
    expect(proxyConfigFor({ origins: [{ host: "localhost", port: 3000 }], pathPrefixes: ["/"] })).toEqual({
      allow: [{ host: "localhost", port: 3000 }],
      pathPrefixes: ["/"],
      hostMap: { localhost: "host.docker.internal" },
    });
    expect(proxyConfigFor({ origins: [{ host: "staging.example.test", port: 443 }], pathPrefixes: ["/"] }).hostMap).toEqual({});
  });
});
