import http from "node:http";
import type { AddressInfo, Server } from "node:net";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { INTRUSIVE_METHODS, proxyConfigFor, READ_METHODS } from "@/lib/scan/egress";
import { type IdentityConfig, IdentitySession } from "@/scanner-images/egress-proxy/identity";
import { BODY_LIMIT, bodyRefusal, type RouteRules } from "@/scanner-images/egress-proxy/routing";
import { createEgressProxy, createSender, signInWay, DENIED_HEADER, type EgressServer, type ProxyConfig, type ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";
import { testLedger } from "./write-setup";
import { createPlantedApp, PLANTED_USERS } from "../fixtures/planted-app.mjs";

/**
 * A request can name its method, its path and its site a second time, in a header, the query or the
 * body, and many frameworks believe the second one. Real sockets, no Docker: what matters in every
 * test here is what reached the target, not what the proxy answered.
 */

const listen = (server: Server) => new Promise<number>((resolve) => server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port)));

interface Got {
  method: string;
  url: string;
  headers: http.IncomingHttpHeaders;
  body: string;
}
const got: Got[] = [];
const target = http.createServer((req, res) => {
  let body = "";
  req.on("data", (chunk) => (body += chunk));
  req.on("end", () => {
    got.push({ method: req.method ?? "", url: req.url ?? "", headers: req.headers, body });
    const signedIn = /sid=GOODSESSION/.test(req.headers.cookie ?? "");
    res.writeHead(req.url === "/me" && !signedIn ? 401 : 200, { "content-type": "text/html" }).end('<a href="/o/7?x=1">Delete order</a>');
  });
});

const log: ProxyLogEntry[] = [];
const open: Server[] = [target];
let port = 0;
const ports: Record<"standard" | "deep" | "narrow" | "own" | "signedIn", number> = { standard: 0, deep: 0, narrow: 0, own: 0, signedIn: 0 };
let asker: EgressServer;

const identity = (over: Partial<IdentityConfig> = {}): IdentityConfig => ({ id: "a", label: "user A", origin: `http://localhost:${port}`, kind: "cookie", checkPath: "/me", secret: "sid=GOODSESSION", ...over });
const local = (config: ProxyConfig): ProxyConfig => ({ ...config, hostMap: { localhost: "127.0.0.1" } });

beforeAll(async () => {
  port = await listen(target);
  const origins = [{ host: "localhost", port }];
  const start = async (config: ProxyConfig, session?: IdentitySession) => {
    const proxy = createEgressProxy(config, (entry) => log.push(entry), undefined, { session, gate: testLedger().gate });
    open.push(proxy);
    return { proxy, port: await listen(proxy) };
  };
  // The configurations a scan really uses, not ones made up here.
  const standard = local(proxyConfigFor({ origins, pathPrefixes: ["/"] }));
  const deep = local(proxyConfigFor({ origins, pathPrefixes: ["/"] }, true));
  const narrow = local(proxyConfigFor({ origins, pathPrefixes: ["/app"] }, true));
  ports.standard = (await start(standard)).port;
  ports.deep = (await start(deep)).port;
  ports.narrow = (await start(narrow)).port;
  ports.own = (await start(local(proxyConfigFor({ origins, pathPrefixes: ["/app"], overrideNames: ["X-Acme-Do", "go"] }, true)))).port;
  const session = new IdentitySession(identity(), createSender(standard, identity(), (entry) => log.push(entry), undefined, signInWay(identity(), testLedger().gate)), () => 0);
  await session.start();
  const signedIn = await start({ ...deep, methods: READ_METHODS }, session);
  ports.signedIn = signedIn.port;
  asker = signedIn.proxy;
});
beforeEach(() => {
  got.length = 0;
  log.length = 0;
});
afterAll(() => {
  for (const server of open) {
    (server as http.Server).closeAllConnections();
    server.close();
  }
});

interface Sent {
  method?: string;
  headers?: http.OutgoingHttpHeaders;
  body?: string | Buffer;
  /** Through a CONNECT tunnel, as nuclei and browsers send it, and not as an absolute URL. */
  tunnel?: boolean;
}
function send(through: keyof typeof ports, path: string, { method = "GET", headers = {}, body, tunnel }: Sent = {}): Promise<{ status: number; denied: boolean; body: string }> {
  const at = { host: "127.0.0.1", port: ports[through], agent: false as const };
  const chunked = headers["transfer-encoding"] !== undefined;
  const all = { host: `localhost:${port}`, ...(body === undefined || chunked ? {} : { "content-length": Buffer.byteLength(body) }), ...headers };
  return new Promise((resolve, reject) => {
    const read = (res: http.IncomingMessage) => {
      let text = "";
      res.on("data", (chunk) => (text += chunk));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, denied: res.headers[DENIED_HEADER] === "denied", body: text }));
    };
    if (!tunnel) return void http.request({ ...at, method, path: `http://localhost:${port}${path}`, headers: all }, read).on("error", reject).end(body);
    http
      .request({ ...at, method: "CONNECT", path: `localhost:${port}` })
      .on("connect", (_res, socket) => void http.request({ createConnection: () => socket, method, path, headers: { ...all, connection: "close" } }, read).on("error", reject).end(body))
      .on("error", reject)
      .end();
  });
}

const FORM = { "content-type": "application/x-www-form-urlencoded" };
const JSON_TYPE = { "content-type": "application/json" };
const MULTIPART = { "content-type": "multipart/form-data; boundary=b" };
const part = (name: string, value: string) => `--b\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n--b--\r\n`;

type Case = [name: string, through: keyof typeof ports, path: string, sent: Sent];

async function refused([name, through, path, sent]: Case): Promise<void> {
  for (const tunnel of [false, true]) {
    got.length = 0;
    const reply = await send(through, path, { ...sent, tunnel });
    expect({ reached: got.length, status: reply.status, denied: reply.denied }, `${name}${tunnel ? ", in a tunnel" : ""}`).toEqual({ reached: 0, status: 403, denied: true });
    expect(log.at(-1)?.decision).toBe("deny");
  }
}
async function passes([name, through, path, sent]: Case): Promise<void> {
  for (const tunnel of [false, true]) {
    got.length = 0;
    const reply = await send(through, path, { ...sent, tunnel });
    expect({ reached: got.length, status: reply.status }, `${name}${tunnel ? ", in a tunnel" : ""}`).toEqual({ reached: 1, status: 200 });
    expect(got[0]).toMatchObject({ method: sent.method ?? "GET", url: path, body: String(sent.body ?? "") });
  }
}

describe("a method named a second time", () => {
  it.each<Case>([
    ["the case from the assessment: POST that asks for DELETE", "deep", "/app/x", { method: "POST", headers: { "X-HTTP-Method-Override": "DELETE" } }],
    ["PUT, as two nuclei templates send it", "deep", "/?rest_route=/wp/v2/posts/1", { method: "POST", headers: { ...JSON_TYPE, "X-HTTP-Method-Override": "PUT" }, body: "{}" }],
    ["X-HTTP-Method", "deep", "/x", { method: "POST", headers: { "X-HTTP-Method": "PATCH" } }],
    ["X-Method-Override, in lower case", "deep", "/x", { method: "POST", headers: { "x-method-override": "delete" } }],
    ["the name with underscores, which some servers read as the same", "deep", "/x", { method: "POST", headers: { X_HTTP_Method_Override: "DELETE" } }],
    ["the header twice", "deep", "/x", { method: "POST", headers: { "X-HTTP-Method-Override": ["GET", "DELETE"] } }],
    ["the query, as a nuclei template sends it", "deep", "/v3/settings/ui-pl?_method=PUT", { method: "POST" }],
    ["the query, with an encoded name", "deep", "/x?a=1&%5Fmethod=DELETE", { method: "POST" }],
    ["a form body, as a nuclei template sends it", "deep", "/api/user/2", { method: "POST", headers: FORM, body: "id=2&_method=PATCH&x=1" }],
    ["a JSON body", "deep", "/x", { method: "POST", headers: JSON_TYPE, body: '{"a":1,"_method":"DELETE"}' }],
    ["a JSON body with an escaped name", "deep", "/x", { method: "POST", headers: JSON_TYPE, body: '{"\\u005fmethod":"DELETE"}' }],
    ["a multipart body", "deep", "/x", { method: "POST", headers: MULTIPART, body: part("_method", "DELETE") }],
    ["a body whose type is not what it says", "deep", "/x", { method: "POST", headers: { "content-type": "text/plain" }, body: "_method=DELETE" }],
    ["a chunked body", "deep", "/x", { method: "POST", headers: { ...FORM, "transfer-encoding": "chunked" }, body: "_method=DELETE" }],
    ["a body that cannot be read", "deep", "/x", { method: "POST", headers: { ...FORM, "content-encoding": "gzip" }, body: "\u001f\u008b" }],
    ["a body too long to be read", "deep", "/x", { method: "POST", headers: FORM, body: `a=${"x".repeat(1024 * 1024)}&_method=DELETE` }],
    ["POST, on a profile that only reads", "standard", "/x", { headers: { "X-HTTP-Method-Override": "POST" } }],
    ["POST, signed in, though the scan is Deep", "signedIn", "/x", { headers: { "X-HTTP-Method-Override": "POST" } }],
  ])("%s", async (...one) => refused(one));
});

describe("a path named a second time", () => {
  it.each<Case>([
    ["the case from the assessment: outside the path scope", "narrow", "/app/x", { headers: { "X-Original-URL": "/admin" } }],
    ["X-Rewrite-URL", "narrow", "/app/x", { headers: { "X-Rewrite-URL": "/admin" } }],
    ["without the first slash", "narrow", "/app/x", { headers: { "X-Original-URL": "admin" } }],
    ["climbing out", "narrow", "/app/x", { headers: { "X-Original-URL": "/app/../admin" } }],
    ["climbing out with a backslash", "narrow", "/app/x", { headers: { "X-Original-URL": "/app\\..\\admin" } }],
    ["a full address on this site", "narrow", "/app/x", { headers: { "X-Original-URL": "http://localhost/admin" } }],
    ["a full address on another site", "standard", "/", { headers: { "X-Original-URL": "http://elsewhere.example/" } }],
    ["another site without a scheme", "standard", "/", { headers: { "X-Forwarded-Prefix": "//elsewhere.example" } }],
    ["the header twice", "narrow", "/app/x", { headers: { "X-Original-URL": ["/app/ok", "/admin"] } }],
    ["a method in the second path's query", "standard", "/", { headers: { "X-Original-URL": "/x?_method=DELETE" } }],
    ["the case from the assessment: signing out while signed in", "signedIn", "/", { headers: { "X-Original-URL": "/logout" } }],
    ["deleting while signed in", "signedIn", "/", { headers: { "X-Rewrite-URL": "/orders/1/delete" } }],
  ])("%s", async (...one) => refused(one));

  it("is held to what the link said, like the address itself", async () => {
    await send("signedIn", "/list");
    await refused(["a link that says Delete order", "signedIn", "/list", { headers: { "X-Original-URL": "/o/7?x=1" } }]);
  });
});

describe("a site named a second time", () => {
  it.each<Case>([
    ["as a nuclei template sends it on Standard", "standard", "/", { headers: { Forwarded: "for=127.0.0.1;host=oast.me", "X-Forwarded-Host": "oast.me" } }],
    ["X-Forwarded-Host", "standard", "/", { headers: { "X-Forwarded-Host": "elsewhere.example" } }],
    ["the same on Deep", "deep", "/", { headers: { "X-Forwarded-Host": "elsewhere.example" } }],
    ["the same signed in", "signedIn", "/", { headers: { "X-Forwarded-Host": "elsewhere.example" } }],
    ["Forwarded, quoted", "standard", "/", { headers: { Forwarded: 'for=1.2.3.4; Host="elsewhere.example:80"' } }],
    ["Forwarded, second entry", "standard", "/", { headers: { Forwarded: "host=localhost, host=elsewhere.example" } }],
    ["X-Host", "standard", "/", { headers: { "X-Host": "elsewhere.example" } }],
    ["X-Forwarded-Server", "standard", "/", { headers: { "X-Forwarded-Server": "elsewhere.example" } }],
    ["after the registered name", "standard", "/", { headers: { "X-Forwarded-Host": "localhost, elsewhere.example" } }],
    ["the registered name on a port that is not registered", "standard", "/", { headers: { "X-Forwarded-Host": "localhost:1" } }],
    ["a reserved test name, which a shared cache could still keep", "standard", "/", { headers: { "X-Forwarded-Host": "probe.invalid" } }],
  ])("%s", async (...one) => refused(one));
});

describe("a name that is not on the list", () => {
  it.each<Case>([
    ["a method header by its shape", "deep", "/x", { method: "POST", headers: { "X-Acme-Method": "DELETE" } }],
    ["any header that says DELETE and nothing else", "deep", "/x", { method: "POST", headers: { "X-Todo": "DELETE" } }],
    ["a path header by its shape", "narrow", "/app/x", { headers: { "X-Acme-Original-Path": "/admin" } }],
    ["a site header by its shape", "standard", "/", { headers: { "X-Upstream-Host": "elsewhere.example" } }],
    ["a method field by its shape", "deep", "/x", { method: "POST", headers: FORM, body: "httpMethod=DELETE" }],
    ["the same in JSON", "deep", "/x", { method: "POST", headers: JSON_TYPE, body: '{"method_override":"PUT"}' }],
    ["the same in the query", "deep", "/x?__verb=DELETE", { method: "POST" }],
    ["a name the person entered, as a header with a method", "own", "/app/x", { method: "POST", headers: { "X-Acme-Do": "delete" } }],
    ["a name the person entered, as a header with a path", "own", "/app/x", { headers: { "X-Acme-Do": "/admin" } }],
    ["a name the person entered, as a header with a site", "own", "/app/x", { headers: { "X-Acme-Do": "elsewhere.example" } }],
    ["a name the person entered, as a field in the query", "own", "/app/x?go=/admin", {}],
    ["a name the person entered, deep in JSON", "own", "/app/x", { method: "POST", headers: JSON_TYPE, body: '{"a":[{"b":{"go":"/admin"}}]}' }],
  ])("%s", async (...one) => refused(one));
  it.each<Case>([
    ["what a browser asks before a request to another site", "standard", "/", { method: "OPTIONS", headers: { "Access-Control-Request-Method": "DELETE", Origin: "http://localhost" } }],
    ["a name the person entered, with what the scan may do", "own", "/app/x?go=/app/y", { headers: { "X-Acme-Do": "GET" } }],
    ["the same names where nobody entered them", "narrow", "/app/x?go=/admin", {}],
    ["a header shaped like a method's that names a function, as two nuclei templates send it", "deep", "/x", { method: "POST", headers: { "X-AjaxPro-Method": "GetStoreWarehouseByStore" } }],
    ["headers of a Next.js page", "standard", "/", { headers: { "Next-Url": "/a", "Next-Router-State-Tree": "%5B%5D", RSC: "1" } }],
  ])("%s", async (...one) => passes(one));
});

describe("a call inside a call", () => {
  const graphql = (query: string) => ({ method: "POST", headers: JSON_TYPE, body: JSON.stringify({ query }) });
  const OPS = "--b\r\nContent-Disposition: form-data; name=\"operations\"\r\n\r\n";
  it.each<Case>([
    ["a GraphQL mutation", "deep", "/graphql", graphql("mutation { deleteUser(id: 1) { id } }")],
    ["one with a name and variables", "deep", "/graphql", graphql("mutation Drop($id: ID!) { deleteUser(id: $id) { id } }")],
    ["one behind a query, a comment and a string", "deep", "/graphql", graphql('query A { a(s: "}") } # mutation\n{ b }\nmutation # x\n B { c }')],
    ["one longer than any field name", "deep", "/graphql", graphql(`query A { ${"a ".repeat(500)} } mutation { b }`)],
    ["one of several in a list", "deep", "/graphql", { method: "POST", headers: JSON_TYPE, body: JSON.stringify([{ query: "{ a }" }, { query: "mutation { b }" }]) }],
    ["one named twice, so a parser that keeps the last would miss it", "deep", "/graphql", { method: "POST", headers: JSON_TYPE, body: '{"query":"mutation { b }","query":"{ a }"}' }],
    ["as plain GraphQL", "deep", "/graphql", { method: "POST", headers: { "content-type": "application/graphql" }, body: "mutation { b }" }],
    ["as a form", "deep", "/graphql", { method: "POST", headers: FORM, body: `query=${encodeURIComponent("mutation { b }")}` }],
    ["as a multipart form, with the JSON inside", "deep", "/graphql", { method: "POST", headers: MULTIPART, body: `${OPS}${JSON.stringify({ query: "mutation { b }" })}\r\n--b--` }],
    ["in the query, on a profile that only reads", "standard", `/graphql?query=${encodeURIComponent("mutation { b }")}`, {}],
    ["in the query, signed in", "signedIn", `/graphql?query=${encodeURIComponent("mutation { b }")}`, {}],
    ["a stored operation that cannot be read", "deep", "/graphql", { method: "POST", headers: JSON_TYPE, body: '{"extensions":{"persistedQuery":{"version":1,"sha256Hash":"ab"}}}' }],
    ["a batch with a DELETE, as WordPress takes it", "deep", "/wp-json/batch/v1", { method: "POST", headers: JSON_TYPE, body: '{"requests":[{"path":"/wp/v2/posts"},{"method":"DELETE","path":"/wp/v2/posts/1"}]}' }],
    ["a batch in a form field", "deep", "/", { method: "POST", headers: FORM, body: `batch=${encodeURIComponent('[{"method":"DELETE","relative_url":"me"}]')}` }],
    ["a batch in the query", "standard", `/?batch=${encodeURIComponent('[{"method":"POST","relative_url":"me"}]')}`, {}],
    ["a batch that reads outside the scope", "narrow", "/app/batch", { method: "POST", headers: JSON_TYPE, body: '{"requests":[{"method":"GET","url":"/admin"}]}' }],
    ["a batch that goes to another site", "deep", "/batch", { method: "POST", headers: JSON_TYPE, body: '{"requests":[{"url":"https://elsewhere.example/"}]}' }],
    ["a batch in JSON that is not whole", "deep", "/batch", { method: "POST", headers: JSON_TYPE, body: '{"requests":[{"method":"DELETE","url":"/x"}' }],
    ["whole requests in multipart/mixed", "deep", "/$batch", { method: "POST", headers: { "content-type": "multipart/mixed; boundary=b" }, body: "--b\r\nContent-Type: application/http\r\n\r\nDELETE /x HTTP/1.1\r\n\r\n--b--" }],
  ])("%s is refused", async (...one) => refused(one));
  it.each<Case>([
    ["a GraphQL query", "deep", "/graphql", graphql('query Mutation { mutation(a: "mutation { b }") { c } }')],
    ["a GraphQL query in the address", "standard", `/graphql?query=${encodeURIComponent("{ a }")}`, {}],
    ["a text about a mutation", "deep", "/search", { method: "POST", headers: FORM, body: "q=mutation of a gene (BRCA1) { x }".replace("(BRCA1) { x }", "found in mice") }],
    ["a batch that only reads, in scope", "narrow", "/app/batch", { method: "POST", headers: JSON_TYPE, body: '{"requests":[{"method":"GET","url":"/app/a"},{"url":"/app/b"}]}' }],
    ["a JSON-RPC call", "deep", "/rpc", { method: "POST", headers: JSON_TYPE, body: '{"jsonrpc":"2.0","method":"list","params":{"url":"https://elsewhere.example/"}}' }],
    ["an address in a form, as a request forgery test sends it", "deep", "/fetch", { method: "POST", headers: FORM, body: "url=http%3A%2F%2Felsewhere.example%2F&type=image" }],
  ])("%s passes", async (...one) => passes(one));
});

describe("what a request claims about its sender", () => {
  it.each<Case>([
    ["an address that is somebody's", "standard", "/", { headers: { "X-Forwarded-For": "8.8.8.8" } }],
    ["the same on Deep", "deep", "/", { headers: { "X-Forwarded-For": "8.8.8.8" } }],
    ["one behind an address that is nobody's", "standard", "/", { headers: { "X-Forwarded-For": "127.0.0.1, 8.8.8.8" } }],
    ["with a port, in another header", "standard", "/", { headers: { "True-Client-IP": "8.8.8.8:80" } }],
    ["IPv6, in Forwarded", "standard", "/", { headers: { Forwarded: 'for="[2606:4700::1111]:80"' } }],
    ["IPv4 written as IPv6", "standard", "/", { headers: { "X-Real-IP": "::ffff:8.8.8.8" } }],
    ["https on a site that is http, which could lock visitors out through a cache", "standard", "/", { headers: { "X-Forwarded-Proto": "https" } }],
    ["the same as a flag", "standard", "/", { headers: { "Front-End-Https": "on" } }],
    ["the same in Forwarded", "standard", "/", { headers: { Forwarded: "proto=https" } }],
    ["another port", "standard", "/", { headers: { "X-Forwarded-Port": "1" } }],
  ])("%s is refused", async (...one) => refused(one));
  it.each<Case>([
    ["this computer, which is how a bypass is tested", "standard", "/", { headers: { "X-Forwarded-For": "127.0.0.1", "X-Real-IP": "::1", "X-Client-IP": "10.0.0.1" } }],
    ["an address kept for examples", "standard", "/", { headers: { "X-Forwarded-For": "203.0.113.9" } }],
    ["a text that is no address", "standard", "/", { headers: { "X-Forwarded-For": "<img src=x>", "X-Real-IP": "a1b2" } }],
    ["the truth about the connection", "standard", "/", { headers: { "X-Forwarded-Proto": "http", "X-Forwarded-Ssl": "off" } }],
  ])("%s passes", async (...one) => passes(one));
});

describe("what still works", () => {
  it.each<Case>([
    ["a plain read", "standard", "/a?b=1", {}],
    ["a read under the path scope", "narrow", "/app/x", {}],
    ["ordinary application headers", "standard", "/", { headers: { "X-Requested-With": "XMLHttpRequest", "X-CSRF-Token": "t", "X-Account-Id": "AC-1", "X-Forwarded-For": "127.0.0.1", "X-Forwarded-Proto": "http", Origin: "https://elsewhere.example", Referer: "https://elsewhere.example/" } }],
    ["an override to a method the profile sends", "standard", "/", { method: "OPTIONS", headers: { "X-HTTP-Method-Override": "GET" } }],
    ["a rewrite to a path in scope", "narrow", "/app/x", { headers: { "X-Original-URL": "/app/y?z=1" } }],
    ["a forwarded host that is the target", "standard", "/", { headers: { "X-Forwarded-Host": "localhost", Forwarded: "for=192.0.2.4;host=localhost;proto=http" } }],
    ["words that only look like an override", "standard", "/?payment_method=put&method=put&q=_method", {}],
    ["a POST with a form on Deep", "deep", "/search", { method: "POST", headers: FORM, body: "q=delete&payment_method=put" }],
    ["a POST with JSON on Deep", "deep", "/search", { method: "POST", headers: JSON_TYPE, body: '{"method":"delete","note":"_method"}' }],
    ["a POST with a file on Deep", "deep", "/search", { method: "POST", headers: MULTIPART, body: part("q", "_method=") }],
    ["a POST with nothing in it on Deep", "deep", "/search", { method: "POST" }],
    ["a chunked POST on Deep", "deep", "/search", { method: "POST", headers: { "transfer-encoding": "chunked" }, body: "hello" }],
    ["a ThinkPHP check, whose _method is not an HTTP method", "deep", "/", { method: "POST", headers: FORM, body: "_method=__construct&filter[]=phpinfo&method=get" }],
    ["a signed-in read", "signedIn", "/me", {}],
    ["a signed-in rewrite to an ordinary page", "signedIn", "/", { headers: { "X-Original-URL": "/me" } }],
  ])("%s", async (...one) => passes(one));

  it("a binary body arrives byte for byte", async () => {
    const bytes = Buffer.from([0, 1, 2, 127, 10, 13, 0]);
    expect((await send("deep", "/up", { method: "POST", headers: { "content-type": "application/octet-stream" }, body: bytes })).status).toBe(200);
    expect(Buffer.from(got[0]?.body ?? "")).toEqual(bytes);
  });

  it("no profile was given a method it did not have", () => {
    expect(READ_METHODS).toEqual(["GET", "HEAD", "OPTIONS"]);
    expect(INTRUSIVE_METHODS).toEqual(["GET", "HEAD", "OPTIONS", "POST"]);
  });
});

describe("the other ways out", () => {
  it("the worker's own question is held to the same rules", async () => {
    const answer = await asker.ask(`http://localhost:${port}/a`, { "x-method-override": "DELETE" });
    expect(answer.status).toBe(403);
    expect(got).toEqual([]);
    expect((await asker.ask(`http://localhost:${port}/a`, { "x-account-id": "AC-1" })).status).toBe(200);
  });

  it("an identity cannot sign in with a header that decides where a request goes, and the reason does not show its value", async () => {
    for (const headerName of ["X-Original-URL", "X-Forwarded-Host", "x_http_method_override"]) {
      const config = identity({ kind: "header", headerName, secret: "a-secret-value" });
      const session = new IdentitySession(config, createSender({ allow: [{ host: "localhost", port }], hostMap: { localhost: "127.0.0.1" } }, config, (entry) => log.push(entry), undefined, signInWay(config, testLedger().gate)), () => 0);
      const error = await session.start().then(() => null, (e: Error) => e);
      expect(error?.message, headerName).toContain("decides where a request goes");
      expect(error?.message).not.toContain("a-secret-value");
    }
    expect(got.some((request) => JSON.stringify(request.headers).includes("a-secret-value"))).toBe(false);
  });

  it("a session kept from a browser is used without such headers", async () => {
    const config = identity({ kind: "browser", secret: JSON.stringify({ cookies: "sid=GOODSESSION", headers: { "X-Api-Key": "key-12345", "X-Original-URL": "/logout" } }) });
    await new IdentitySession(config, createSender({ allow: [{ host: "localhost", port }], hostMap: { localhost: "127.0.0.1" } }, config, (entry) => log.push(entry), undefined, signInWay(config, testLedger().gate)), () => 0).start();
    expect(got.at(-1)?.headers["x-api-key"]).toBe("key-12345");
    expect(got.at(-1)?.headers["x-original-url"]).toBeUndefined();
  });

  it("a sign-in form cannot make the proxy send a DELETE", async () => {
    const config = identity();
    const sender = createSender({ allow: [{ host: "localhost", port }], hostMap: { localhost: "127.0.0.1" } }, config, (entry) => log.push(entry), undefined, signInWay(config, testLedger().gate));
    await expect(sender({ method: "POST", path: "/login", headers: FORM, body: "user=a&_method=DELETE" })).rejects.toThrow(/_method/);
    expect(got).toEqual([]);
    expect((await sender({ method: "POST", path: "/login", headers: FORM, body: "user=a&_method=POST" })).status).toBe(200);
  });
});

describe("the refusal itself", () => {
  it("says which header it was in the log, and does not repeat its value to the tool, whose check could mistake it for the target's", async () => {
    const reply = await send("standard", "/", { headers: { "X-Forwarded-Host": "oast.me" } });
    expect(reply.body).toContain("x-forwarded-host");
    expect(reply.body).not.toContain("oast.me");
    expect(log.at(-1)).toMatchObject({ decision: "deny", reason: "overrides the request: x-forwarded-host names another site: oast.me" });
  });
});

describe("reading a body", () => {
  const rules: RouteRules = { method: (method) => ["GET", "POST"].includes(method.toUpperCase()), host: () => false, path: () => null };

  it("takes no longer than its length, whatever is in it: one page must not be able to hold up a scan", () => {
    for (const piece of ["name=", '"', '\\"', '"a":', `"a"${" ".repeat(300)}`, 'name="a"\r\na\r\n', 'name="a"\r\n\r\n', "&_method=", "&", "\r\n", "mutation ", "mutation#", "mutation,", '"mutation ', '["', "[[", "{", "GET / HTTP/", 'a={"', '"{\\"', "8.", '"""']) {
      const body = Buffer.from(piece.repeat(Math.ceil(BODY_LIMIT / piece.length)).slice(0, BODY_LIMIT));
      const start = process.threadCpuUsage();
      bodyRefusal(body, undefined, rules);
      // The work of this thread, and not the time that passes: the other test files run beside it.
      expect(process.threadCpuUsage(start).user / 1000, JSON.stringify(piece.slice(0, 20))).toBeLessThan(5_000);
    }
    // Each body has its own limit above. All of them together take longer on a busy computer.
  }, 120_000);

  it("finds the field in a form with several parts, folded headers and bare line ends", () => {
    const form = (name: string, value: string) => `--b\nContent-Disposition: form-data;\n name=${name}\nContent-Type: text/plain\n\n${value}\n--b\nContent-Disposition: form-data; name="z"\n\n1\n--b--`;
    expect(bodyRefusal(Buffer.from(form("_method", "DELETE")), undefined, rules)).toEqual({ reason: "_method in the body asks for another method", detail: "DELETE" });
    expect(bodyRefusal(Buffer.from(form("_method", "POST")), undefined, rules)).toBeNull();
    expect(bodyRefusal(Buffer.from(form("note", "DELETE")), undefined, rules)).toBeNull();
    expect(bodyRefusal(Buffer.from('{"_method":"DELETE"}', "utf16le"), undefined, rules)?.detail).toBe("DELETE");
  });
});

describe("the planted app, signed in", () => {
  it("is still read, and is neither signed out of nor deleted from by a rewrite header", async () => {
    const app = createPlantedApp(0);
    open.push(app);
    const appPort = await listen(app);
    const base = `http://localhost:${appPort}`;
    const config = local({ ...proxyConfigFor({ origins: [{ host: "localhost", port: appPort }], pathPrefixes: ["/"] }) });
    const alice: IdentityConfig = { id: "alice", label: "alice", origin: base, kind: "form", loginPath: "/login", usernameField: "email", passwordField: "pass", username: "alice", secret: PLANTED_USERS.alice, checkPath: "/account" };
    const session = new IdentitySession(alice, createSender(config, alice, () => {}, undefined, signInWay(alice, testLedger().gate)), () => 0);
    await session.start();
    const proxy = createEgressProxy(config, () => {}, undefined, { session });
    open.push(proxy);
    const through = await listen(proxy);
    const read = (path: string, headers: http.OutgoingHttpHeaders = {}) =>
      new Promise<{ status: number; body: string }>((resolve, reject) => {
        http
          .request({ host: "127.0.0.1", port: through, path: base + path, headers: { host: `localhost:${appPort}`, ...headers }, agent: false }, (res) => {
            let body = "";
            res.on("data", (chunk) => (body += chunk));
            res.on("end", () => resolve({ status: res.statusCode ?? 0, body }));
          })
          .on("error", reject)
          .end();
      });
    expect((await read("/account/settings")).body).toContain("10.20.30.40");
    for (const path of ["/logout", "/account/orders/1/delete"]) expect((await read("/account", { "X-Original-URL": path })).status).toBe(403);
    expect((await read("/account")).body).toContain("Signed in as alice");
    expect(app.planted).toMatchObject({ logins: 1, logouts: 0, deletes: 0 });
  });
});
