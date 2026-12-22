import { spawn } from "node:child_process";
import dns from "node:dns";
import http from "node:http";
import net, { type AddressInfo } from "node:net";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { proxyConfigFor } from "@/lib/scan/egress";
import { createEgressProxy, createPacer, createSender, signInWay, createTcpRelay, decide, DENIED_HEADER, type ProxyConfig, type ProxyLogEntry, hostHeaderAllowed, narrowed, relayPlan } from "@/scanner-images/egress-proxy/proxy";
import { testLedger } from "./write-setup";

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
  // A second in-scope server, reached through CONNECT. It records every raw byte that arrives.
  let rawBytes = "";
  const echo = http.createServer((_req, res) => res.end("from the tunnel"));
  echo.on("connection", (socket) => socket.on("data", (chunk) => (rawBytes += chunk.toString("latin1"))));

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
    const result = await connect(proxyPort, `tls.test:${echoPort}`, `GET /in HTTP/1.1\r\nHost: tls.test:${echoPort}\r\nConnection: close\r\n\r\n`);
    expect(result.statusLine).toBe("HTTP/1.1 200 Connection Established");
    expect(result.data).toContain("from the tunnel");
    expect(log.at(-1)).toMatchObject({ kind: "http", host: "tls.test", path: "/in", decision: "allow", status: 200 });
  });

  it("CONNECT: lets nothing through that it cannot read as TLS or HTTP", async () => {
    rawBytes = "";
    const result = await connect(proxyPort, `tls.test:${echoPort}`, "\u0000\u0001binary");
    expect(result.data).toBe("");
    const absolute = await connect(proxyPort, `tls.test:${echoPort}`, "GET http://evil.test/ HTTP/1.1\r\nHost: evil.test\r\nConnection: close\r\n\r\n");
    expect(absolute.data).toContain("403 Forbidden");
    expect(rawBytes).toBe("");
    expect(log.slice(-2).map((e) => e.reason)).toEqual(["the tunnel carries neither TLS nor HTTP", "absolute URL inside a tunnel"]);
  });

  it("answers CONNECT with a length, or the raw sender of nuclei waits for a body and sends nothing", async () => {
    const socket = net.connect(proxyPort, "127.0.0.1", () => socket.write(`CONNECT target.test:${inScopePort} HTTP/1.1\r\n\r\n`));
    const head = await new Promise<string>((resolve) => socket.once("data", (chunk) => resolve(chunk.toString())));
    socket.destroy();
    expect(head).toBe("HTTP/1.1 200 Connection Established\r\ncontent-length: 0\r\n\r\n");
  });

  it("leaves the usual port out of the Host header, as a browser does, and no other port", async () => {
    for (const [sent, seen] of [["target.test:80", "target.test"], ["target.test:443", "target.test:443"], ["target.test:8080", "target.test:8080"]] as const) {
      expect((await viaProxy(proxyPort, `http://target.test:${inScopePort}/host`, "GET", { host: sent })).status).toBe(200);
      expect(seenInScope.at(-1)).toMatchObject({ url: "/host", host: seen });
    }
  });

  it("refuses a Host header for a site that is not registered, plain and in a tunnel, and lets a reserved name through", async () => {
    const before = seenInScope.length;
    const reply = await viaProxy(proxyPort, `http://target.test:${inScopePort}/`, "GET", { host: "neighbour.example" });
    expect(reply.status).toBe(403);
    expect(log.at(-1)).toMatchObject({ decision: "deny", reason: "host header not in scope: neighbour.example" });
    rawBytes = "";
    const tunnelled = await connect(proxyPort, `tls.test:${echoPort}`, "GET / HTTP/1.1\r\nHost: neighbour.example\r\nConnection: close\r\n\r\n");
    expect(tunnelled.data).toContain("403 Forbidden");
    expect(rawBytes).toBe("");
    expect(seenInScope.length).toBe(before);

    expect((await viaProxy(proxyPort, `http://target.test:${inScopePort}/`, "GET", { host: "probe.invalid" })).status).toBe(200);
    expect(seenInScope.at(-1)?.host).toBe("probe.invalid");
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
    const upstream = net.createServer((socket) => socket.on("data", (chunk) => socket.write(`echo:${chunk.toString("latin1")}`)));
    const upstreamPort = await listen(upstream);
    const log: ProxyLogEntry[] = [];
    const config: ProxyConfig = { allow: [{ host: "localhost", port: upstreamPort }], hostMap: { localhost: "127.0.0.1" }, idleMs: 200 };
    const relay = createTcpRelay(config, { host: "localhost", port: upstreamPort }, (entry) => log.push(entry));
    const relayPort = await listen(relay);

    const reply = await new Promise<string>((resolve, reject) => {
      const socket = net.connect(relayPort, "127.0.0.1", () => socket.write("\x16\x03\x01 evil.test:443"));
      socket.on("data", (chunk) => {
        resolve(chunk.toString());
        socket.end();
      });
      socket.on("error", reject);
    });
    // The bytes are carried as they are: the destination was fixed when the relay was made.
    expect(reply).toBe("echo:\x16\x03\x01 evil.test:443");
    expect(log).toEqual([expect.objectContaining({ kind: "relay", method: "TCP", host: "localhost", port: upstreamPort, decision: "allow", status: 200 })]);
    await close(relay);
    await close(upstream);
  });

  it("carries TLS only, up to a size, for the first container that connects, and nothing once it is shut", async () => {
    let reached = Buffer.alloc(0);
    // What a connection still delivers after the next one began is not counted for that one.
    let round = 0;
    const upstream = net.createServer((socket) => {
      const mine = round;
      socket.on("error", () => {}).on("data", (chunk) => void (mine === round && (reached = Buffer.concat([reached, Buffer.from(chunk)]))));
    });
    const upstreamPort = await listen(upstream);
    const log: ProxyLogEntry[] = [];
    const config: ProxyConfig = { allow: [{ host: "localhost", port: upstreamPort }], hostMap: { localhost: "127.0.0.1" }, idleMs: 300 };
    const relay = createTcpRelay(config, { host: "localhost", port: upstreamPort }, (entry) => log.push(entry));
    const relayPort = await new Promise<number>((resolve) => relay.listen(0, "0.0.0.0", () => resolve((relay.address() as AddressInfo).port)));
    /** Send, wait for the connection to end, and return what reached the target. */
    const send = (parts: (string | Buffer)[], from = "127.0.0.1") => {
      reached = Buffer.alloc(0);
      round++;
      return new Promise<Buffer>((resolve) => {
        const socket = net.connect({ port: relayPort, host: "127.0.0.1", localAddress: from }, async () => {
          for (const part of parts) {
            socket.write(Buffer.isBuffer(part) ? part : Buffer.from(String(part), "latin1"));
            await new Promise((next) => setTimeout(next, 30));
          }
        });
        socket.on("error", () => {});
        socket.on("close", () => resolve(reached));
      });
    };
    expect((await send(["\x16\x03\x01hello"])).toString("latin1")).toBe("\x16\x03\x01hello");
    expect((await send(["\x80\x2e", "\x01\x00\x02"])).toString("latin1")).toBe("\x80\x2e\x01\x00\x02");
    for (const plain of ["DELETE /x HTTP/1.1\r\n\r\n", "\x80\x2e\x02", "\x17\x03\x03"]) expect((await send([plain])).length, plain).toBe(0);
    expect(log.at(-1)).toMatchObject({ decision: "deny", reason: "the relay carries TLS only" });
    expect((await send(["\x16", Buffer.alloc(300 * 1024)])).length).toBeLessThanOrEqual(256 * 1024);
    expect(log.at(-1)).toMatchObject({ decision: "deny", reason: "the relay carried more than a TLS test sends" });
    expect((await send(["\x16\x03\x01hello"], "127.0.0.2")).length).toBe(0);
    expect(log.at(-1)).toMatchObject({ decision: "deny", reason: "the relay is in use by another container" });
    await relay.shut();
    expect((await send(["\x16\x03\x01hello"])).length).toBe(0);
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
    // The same through a tunnel, the way a tool sends a raw request: the read goes through, the write is answered by the proxy.
    const host = `localhost:${upstreamPort}`;
    const read = await connect(proxyPort, host, `GET /a HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`);
    expect(read.data).toContain("200 OK");
    const write = await connect(proxyPort, host, `DELETE /item/1 HTTP/1.1\r\nHost: ${host}\r\n\r\n`);
    expect(write.data).toContain("403 Forbidden");
    // Two requests sent as one piece: the second is checked as strictly as the first.
    const pair = await connect(proxyPort, host, `GET /a HTTP/1.1\r\nHost: ${host}\r\n\r\nDELETE /item/1 HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`);
    expect(pair.data).toContain("200 OK");
    expect(pair.data).toContain("403 Forbidden");

    expect(seen).toEqual(["GET", "GET", "GET"]);
    const refused = log.filter((entry) => entry.decision === "deny");
    expect(refused.map((entry) => entry.method)).toEqual(["POST", "PUT", "DELETE", "PATCH", "DELETE", "DELETE"]);
    expect(refused.every((entry) => entry.reason?.startsWith("method not allowed on this profile:"))).toBe(true);
    await close(proxy);
    await close(upstream);
  });

  it("reads a Host header strictly", () => {
    const config: ProxyConfig = { allow: [{ host: "app.test", port: 443 }, { host: "::1", port: 80 }] };
    for (const ok of [undefined, "app.test", "APP.test:8443", "app.test.", "[::1]:80", "x.invalid"]) expect(hostHeaderAllowed(config, ok), String(ok)).toBe(true);
    for (const bad of ["", "evil.test", "app.test.evil.test", "app.test@evil.test", "app.test/evil", "app.test, evil.test", "evil.test:443", "notinvalid"]) expect(hostHeaderAllowed(config, bad), bad).toBe(false);
  });
});

describe("a connection that never opens", () => {
  afterEach(() => vi.restoreAllMocks());

  /** A name whose first `times` lookups get no reply: the socket stays "connecting", as it does when a firewall drops the first packet. */
  const swallow = (times: number) => {
    let attempts = 0;
    vi.spyOn(dns, "lookup").mockImplementation(((_name: string, options: { all?: boolean }, done: (...args: unknown[]) => void) => {
      if (++attempts <= times) return;
      if (options.all) done(null, [{ address: "127.0.0.1", family: 4 }]);
      else done(null, "127.0.0.1", 4);
    }) as unknown as typeof dns.lookup);
    return () => attempts;
  };
  const setup = async (handler: http.RequestListener) => {
    const upstream = http.createServer(handler);
    const port = await listen(upstream);
    const log: ProxyLogEntry[] = [];
    const config: ProxyConfig = { allow: [{ host: "slow.test", port }], connectMs: 80 };
    return { upstream, port, log, config };
  };

  it("is dropped and tried once more, then answered 504", async () => {
    let reached = 0;
    const { upstream, port, log, config } = await setup((_req, res) => {
      reached++;
      res.writeHead(200, { connection: "close" }).end("ok");
    });
    const proxy = createEgressProxy(config, (entry) => log.push(entry));
    const proxyPort = await listen(proxy);
    const once = swallow(1);
    expect((await viaProxy(proxyPort, `http://slow.test:${port}/`)).status).toBe(200);
    expect(once()).toBe(2);
    expect(reached).toBe(1);
    vi.restoreAllMocks();

    const always = swallow(Infinity);
    const reply = await viaProxy(proxyPort, `http://slow.test:${port}/`);
    expect(reply).toMatchObject({ status: 504, headers: { [DENIED_HEADER]: "timeout" } });
    expect(always()).toBe(2);
    expect(log.map((entry) => entry.status)).toEqual([200, 504]);
    expect(log.at(-1)?.reason).toBe("upstream timeout: no connection in time");
    await close(proxy);
    await close(upstream);
  });

  it("does not lose or repeat a sign-in, and an answer cut off half way is an error, not a wait", async () => {
    const bodies: string[] = [];
    const { upstream, port, log, config } = await setup((req, res) => {
      let body = "";
      req.on("data", (chunk) => (body += chunk));
      req.on("end", () => {
        bodies.push(body);
        if (req.url === "/cut") {
          res.writeHead(200, { "content-length": "100" });
          res.write("half", () => res.destroy());
        } else res.end("welcome");
      });
    });
    const send = createSender(config, { id: "1", label: "user A", origin: `http://slow.test:${port}`, kind: "json", checkPath: "/me", secret: "s" }, (entry) => log.push(entry), undefined, signInWay({ label: "user A" }, testLedger().gate));
    const once = swallow(1);
    expect(await send({ method: "POST", path: "/login", headers: {}, body: "name=a" })).toMatchObject({ status: 200, body: "welcome" });
    expect(once()).toBe(2);
    expect(bodies).toEqual(["name=a"]);
    await expect(send({ method: "GET", path: "/cut", headers: {} })).rejects.toThrow("No answer from /cut");
    vi.restoreAllMocks();

    swallow(Infinity);
    await expect(send({ method: "GET", path: "/me", headers: {} })).rejects.toThrow("No answer from /me: no connection in time.");
    await close(upstream);
  });

  it("is tried once more by the TCP relay too", async () => {
    const { upstream, port, log, config } = await setup(() => {});
    upstream.on("connection", (socket) => socket.end("relayed"));
    const relay = createTcpRelay(config, { host: "slow.test", port }, (entry) => log.push(entry));
    const relayPort = await listen(relay);
    const attempts = swallow(1);
    const reply = await new Promise<string>((resolve, reject) => {
      const socket = net.connect(relayPort, "127.0.0.1", () => socket.write("\x16\x03\x01"));
      let text = "";
      socket.on("data", (chunk) => (text += chunk));
      socket.on("error", reject);
      socket.on("close", () => resolve(text));
    });
    expect(reply).toContain("relayed");
    expect(attempts()).toBe(2);
    expect(log.map((entry) => entry.status)).toEqual([200]);
    await close(relay);
    await close(upstream);
  });
});

describe("fewer methods for one step", () => {
  it("can take a method away and never add one", () => {
    expect(narrowed(["GET", "POST"], ["GET", "DELETE"])).toEqual(["GET"]);
    expect(narrowed(["GET"], ["GET", "POST"])).toEqual(["GET"]);
    expect(narrowed(["GET", "POST"], [])).toEqual([]);
    expect(narrowed(["GET", "POST"], null)).toEqual(["GET", "POST"]);
    expect(narrowed(undefined, ["GET"])).toEqual(["GET"]);
  });

  it("is held to by the running proxy, from the command on until the next", async () => {
    const reached: string[] = [];
    const upstream = http.createServer((req, res) => {
      reached.push(req.method ?? "");
      res.end("ok");
    });
    const port = await listen(upstream);
    const spare = net.createServer();
    const own = await listen(spare);
    await close(spare);
    const config = { allow: [{ host: "localhost", port }], hostMap: { localhost: "127.0.0.1" }, methods: ["GET", "POST"] };
    const child = spawn(process.execPath, ["scanner-images/egress-proxy/proxy.ts"], { env: { ...process.env, QAPHELA_PROXY_CONFIG: JSON.stringify(config), QAPHELA_PROXY_PORT: String(own) } });
    let out = "";
    const answered = new Set<string>();
    // As the worker does: each POST is held until its entry is saved.
    child.stdout.on("data", (chunk) => {
      out += chunk;
      for (const [, id = ""] of out.matchAll(/"event":"change","change":\{"id":"([^"]+)"/g)) if (!answered.has(id)) {
        answered.add(id);
        child.stdin.write(`${JSON.stringify({ cmd: "change", id, ok: true })}\n`);
      }
    });
    const says = (event: string, times: number) => vi.waitFor(() => expect(out.split(`"event":"${event}"`).length - 1).toBe(times), { timeout: 10_000 });
    const post = async () => (await viaProxy(own, `http://localhost:${port}/`, "POST", { "content-length": "0" })).status;
    try {
      await says("listening", 1);
      expect(await post()).toBe(200);
      child.stdin.write('{"cmd":"methods","only":["GET","DELETE"]}\n');
      await says("methods", 1);
      expect(await post()).toBe(403);
      expect((await viaProxy(own, `http://localhost:${port}/`)).status).toBe(200);
      expect((await viaProxy(own, `http://localhost:${port}/`, "DELETE")).status).toBe(403);
      child.stdin.write('{"cmd":"methods","only":null}\n');
      await says("methods", 2);
      expect(await post()).toBe(200);
      expect(reached).toEqual(["POST", "GET", "POST"]);
      expect(answered.size).toBe(2);
    } finally {
      child.kill();
      await close(upstream);
    }
  }, 20_000);

  it("opens nothing while the routes of the source that change something are still to come, and guards by them once they have", async () => {
    const reached: string[] = [];
    const upstream = http.createServer((req, res) => {
      reached.push(req.url ?? "");
      res.end("ok");
    });
    const port = await listen(upstream);
    const spare = net.createServer();
    const own = await listen(spare);
    await close(spare);
    // A list that is too long for one environment variable: every line of it must still count.
    const changes = Array.from({ length: 4000 }, (_unused, i) => ({ route: `/a-rather-long-address-of-the-application/number-${i}`, why: "$model->save in controllers/SomeController.php" }));
    expect(JSON.stringify(changes).length).toBeGreaterThan(131_072);
    const config = { allow: [{ host: "localhost", port }], hostMap: { localhost: "127.0.0.1" }, methods: ["GET"], sourceChangesLater: true };
    const child = spawn(process.execPath, ["scanner-images/egress-proxy/proxy.ts"], { env: { ...process.env, QAPHELA_PROXY_CONFIG: JSON.stringify(config), QAPHELA_PROXY_PORT: String(own) } });
    let out = "";
    child.stdout.on("data", (chunk) => (out += chunk));
    const says = (event: string, times: number) => vi.waitFor(() => expect(out.split(`"event":"${event}"`).length - 1).toBe(times), { timeout: 10_000 });
    const get = async (path: string) => (await viaProxy(own, `http://localhost:${port}${path}`)).status;
    try {
      await says("listening", 1);
      expect(await get("/harmless")).toBe(403);
      expect(reached).toEqual([]);
      child.stdin.write(`${JSON.stringify({ cmd: "source-changes", changes })}\n`);
      await vi.waitFor(() => expect(out).toContain('"event":"source-changes","id":"source-changes","count":4000'), { timeout: 10_000 });
      expect(await get("/harmless")).toBe(200);
      expect(await get("/a-rather-long-address-of-the-application/number-3999")).toBe(403);
      expect(await get("/a-rather-long-address-of-the-application/number-0")).toBe(403);
      expect(reached).toEqual(["/harmless"]);
      // The first refusal gave its reason in the log: the list had not come yet.
      expect(out).toContain("have not been told yet");
    } finally {
      child.kill();
      await close(upstream);
    }
  }, 30_000);
});
