import http from "node:http";
import net, { type AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { proxyConfigFor } from "@/lib/scan/egress";
import { createEgressProxy, createPacer, createTcpRelay, decide, DENIED_HEADER, type ProxyConfig, type ProxyLogEntry, relayPlan, requestLineMethod } from "@/scanner-images/egress-proxy/proxy";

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
      maxRps: 150,
      methods: ["GET", "HEAD", "OPTIONS"],
    });
    expect(proxyConfigFor({ origins: [{ host: "localhost", port: 3000 }], pathPrefixes: ["/"] }, true).methods).toEqual(["GET", "HEAD", "OPTIONS", "POST"]);
    expect(proxyConfigFor({ origins: [{ host: "staging.example.test", port: 443 }], pathPrefixes: ["/"] }).hostMap).toEqual({});
  });
});

describe("pacer", () => {
  it("spaces requests out and never drops one", () => {
    let now = 1000;
    const pace = createPacer(10, () => now);
    expect(pace()).toBe(0);
    expect(pace()).toBe(100);
    expect(pace()).toBe(200);
    now += 1000;
    expect(pace()).toBe(0);
    expect(createPacer(undefined)()).toBe(0);
    expect(createPacer(0)()).toBe(0);
  });
});

describe("scoped TCP relay", () => {
  it("plans one relay per allowed port, never the proxy's own, never an ambiguous one", () => {
    const allow = [
      { host: "a.test", port: 443 },
      { host: "b.test", port: 8443 },
      { host: "c.test", port: 8443 },
      { host: "d.test", port: 8080 },
    ];
    expect(relayPlan({ allow }, 8080)).toEqual([{ host: "a.test", port: 443 }]);
  });

  it("pipes bytes to the one registered origin, whatever the client sends, and logs it", async () => {
    const upstream = net.createServer((socket) => socket.on("data", (chunk) => socket.write(`echo:${chunk.toString()}`)));
    const upstreamPort = await listen(upstream);
    const log: ProxyLogEntry[] = [];
    const config: ProxyConfig = { allow: [{ host: "localhost", port: upstreamPort }], hostMap: { localhost: "127.0.0.1" }, idleMs: 200 };
    const relay = createTcpRelay(config, { host: "localhost", port: upstreamPort }, (entry) => log.push(entry));
    const relayPort = await listen(relay);

    const reply = await new Promise<string>((resolve, reject) => {
      const socket = net.connect(relayPort, "127.0.0.1", () => socket.write("CONNECT evil.test:443 HTTP/1.1\n\n"));
      socket.on("data", (chunk) => {
        resolve(chunk.toString());
        socket.end();
      });
      socket.on("error", reject);
    });
    // The bytes are carried as they are: the destination was fixed when the relay was made.
    expect(reply).toBe("echo:CONNECT evil.test:443 HTTP/1.1\n\n");
    expect(log).toEqual([expect.objectContaining({ kind: "relay", method: "TCP", host: "localhost", port: upstreamPort, decision: "allow", status: 200 })]);
    await close(relay);
    await close(upstream);
  });

  it("closes a relayed connection that carries nothing", async () => {
    const upstream = net.createServer(() => {});
    const upstreamPort = await listen(upstream);
    const config: ProxyConfig = { allow: [{ host: "localhost", port: upstreamPort }], hostMap: { localhost: "127.0.0.1" }, idleMs: 100 };
    const relay = createTcpRelay(config, { host: "localhost", port: upstreamPort }, () => {});
    const relayPort = await listen(relay);
    const closed = await new Promise<boolean>((resolve) => {
      const socket = net.connect(relayPort, "127.0.0.1");
      socket.on("close", () => resolve(true));
      socket.on("error", () => resolve(true));
      setTimeout(() => resolve(false), 2000);
    });
    expect(closed).toBe(true);
    await close(relay);
    await close(upstream);
  });
});

describe("a target that does not answer", () => {
  it("gets a 504 from the proxy, marked as the proxy's own answer", async () => {
    const silent = http.createServer(() => {});
    const silentPort = await listen(silent);
    const log: ProxyLogEntry[] = [];
    const proxy = createEgressProxy({ allow: [{ host: "localhost", port: silentPort }], hostMap: { localhost: "127.0.0.1" }, idleMs: 100 }, (entry) => log.push(entry));
    const proxyPort = await listen(proxy);
    const reply = await viaProxy(proxyPort, `http://localhost:${silentPort}/slow`);
    expect(reply.status).toBe(504);
    expect(reply.headers[DENIED_HEADER]).toBe("timeout");
    expect(log.at(-1)?.reason).toMatch(/^upstream timeout/);
    proxy.closeAllConnections();
    silent.closeAllConnections();
    await close(proxy);
    await close(silent);
  });

  it("gets a 502 when nothing is listening", async () => {
    const dead = net.createServer();
    const deadPort = await listen(dead);
    await close(dead);
    const log: ProxyLogEntry[] = [];
    const proxy = createEgressProxy({ allow: [{ host: "localhost", port: deadPort }], hostMap: { localhost: "127.0.0.1" } }, (entry) => log.push(entry));
    const proxyPort = await listen(proxy);
    const reply = await viaProxy(proxyPort, `http://localhost:${deadPort}/`);
    expect(reply.status).toBe(502);
    expect(reply.headers[DENIED_HEADER]).toBe("unreachable");
    expect(log.at(-1)?.reason).toMatch(/^upstream error/);
    await close(proxy);
  });
});

describe("whole-origin scope", () => {
  it("lets any path through when the prefix is /, and still checks a narrower prefix strictly", () => {
    const whole: ProxyConfig = { allow: [{ host: "localhost", port: 3000 }], pathPrefixes: ["/"] };
    expect(decide(whole, "localhost", 3000, "/a%2f..%2fb")).toMatchObject({ allow: true });
    expect(decide(whole, "localhost", 3000, "//lib../.git/config")).toMatchObject({ allow: true });
    expect(decide(whole, "evil.test", 3000, "/")).toMatchObject({ allow: false });
    const narrow: ProxyConfig = { allow: [{ host: "localhost", port: 3000 }], pathPrefixes: ["/api"] };
    expect(decide(narrow, "localhost", 3000, "/api/%2e%2e/admin")).toMatchObject({ allow: false });
    expect(decide(narrow, "localhost", 3000, "/api/items")).toMatchObject({ allow: true });
  });
});

describe("methods", () => {
  it("refuses a method the profile does not send, in a plain request and in a plain tunnel, and never forwards it", async () => {
    const seen: string[] = [];
    const upstream = http.createServer((req, res) => {
      seen.push(req.method ?? "");
      res.end("ok");
    });
    const upstreamPort = await listen(upstream);
    const log: ProxyLogEntry[] = [];
    const config: ProxyConfig = { allow: [{ host: "localhost", port: upstreamPort }], hostMap: { localhost: "127.0.0.1" }, methods: ["GET", "HEAD", "OPTIONS"] };
    const proxy = createEgressProxy(config, (entry) => log.push(entry));
    const proxyPort = await listen(proxy);
    const url = `http://localhost:${upstreamPort}/item/1`;

    expect((await viaProxy(proxyPort, url)).status).toBe(200);
    for (const method of ["POST", "PUT", "DELETE", "PATCH"]) {
      const reply = await viaProxy(proxyPort, url, method);
      expect(reply.status).toBe(403);
      expect(reply.headers[DENIED_HEADER]).toBe("denied");
    }
    // The same through a tunnel, the way a tool sends a raw request: the read goes through, the write closes the tunnel.
    const host = `localhost:${upstreamPort}`;
    const read = await connect(proxyPort, host, `GET /a HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`);
    expect(read.data).toContain("200 OK");
    const write = await connect(proxyPort, host, `DELETE /item/1 HTTP/1.1\r\nHost: ${host}\r\n\r\n`);
    expect(write.data).toBe("");

    expect(seen).toEqual(["GET", "GET"]);
    const refused = log.filter((entry) => entry.decision === "deny");
    expect(refused.map((entry) => entry.method)).toEqual(["POST", "PUT", "DELETE", "PATCH", "DELETE"]);
    expect(refused.every((entry) => entry.reason?.startsWith("method not allowed on this profile:"))).toBe(true);
    await close(proxy);
    await close(upstream);
  });

  it("reads a method only from a real request line", () => {
    expect(requestLineMethod(Buffer.from("DELETE /item/1 HTTP/1.1\r\nHost: a\r\n\r\n"))).toBe("DELETE");
    expect(requestLineMethod(Buffer.from("get / HTTP/1.0\n\n"))).toBe("GET");
    expect(requestLineMethod(Buffer.from([0x16, 0x03, 0x01, 0x02, 0x00]))).toBeNull();
    expect(requestLineMethod(Buffer.from("name=DELETE /x HTTP/1.1"))).toBeNull();
    expect(requestLineMethod(Buffer.from("just some body text"))).toBeNull();
  });
});
