import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import http from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import type { Category, Profile } from "@/lib/engine/types";
import type { IdentityInput } from "@/lib/identities/validate";
import { ACCESS_SOURCE, ACCESS_USERS, createAccessApp } from "../fixtures/access-app.mjs";
import { createConfigApp } from "../fixtures/config-app.mjs";
import { createExposureApp } from "../fixtures/exposure-app.mjs";
import { createHeaderApp, HEADER_USERS } from "../fixtures/header-app.mjs";
import { PLANTED_GAPS, PLANTED_GENERAL, PLANTED_LARAVEL_GAPS, PLANTED_PACKS, writePackRepo } from "../fixtures/pack-repo.mjs";
import { createPaymentApp, PLANTED_PAYMENT } from "../fixtures/payment-app.mjs";
import { createPlantedApp } from "../fixtures/planted-app.mjs";
import { createSensitiveApp, SENSITIVE_USERS } from "../fixtures/sensitive-app.mjs";
import { createSqlApp } from "../fixtures/sql-app.mjs";
import { createVerifyApp } from "../fixtures/verify-app.mjs";
import { VULNERABLE_ADVISORIES, VULNERABLE_CHECKS, VULNERABLE_KEY_FILE, VULNERABLE_SAST, writeVulnerableRepo } from "../fixtures/vulnerable-repo.mjs";
import { PLANTED_YII_GAPS, writeYiiGapRepo } from "../fixtures/yii-gap-repo.mjs";
import { JUICE_COMMIT, juiceOutside, juiceWithSource } from "./juice-shop";
import type { Answer, Answers } from "./score";

/**
 * The known-answer targets of the accuracy scorecard, each with its right answers.
 *
 * The answers are taken from what each fixture says it plants, never from what a scan reported: an
 * answer that was copied from a scan could only ever agree with it. So a new entry in `background` or
 * `asked` needs the same care as a new check: look at the target, and be able to say why it is so.
 */

export interface KnownTarget extends Answers {
  id: string;
  /** One line for the report: what stands there. */
  about: string;
  baseUrl: string;
  profile: Profile;
  /** Made when the target starts, removed when it stops. */
  source?: (root: string) => void;
  identities?: Partial<IdentityInput>[];
  /** The scan may look into the network of this container. */
  container?: string;
  /** What its own container sends is read too. Only for a container that is thrown away. */
  readsTraffic?: boolean;
  /** Attack requests are sent as the signed-in accounts too. Only for an application that is thrown away. */
  attacksSignedIn?: boolean;
}

/** Targets that start and stop together. They are scanned one after another, and groups beside each other. */
export interface KnownGroup {
  id: string;
  targets: KnownTarget[];
  /** Scanned only when it is named, alone, and never part of the numbers of the planted targets. */
  apart?: true;
  start: () => Promise<() => Promise<void>>;
}

const local = (port: number) => `http://localhost:${port}/`;
const escape = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const place = (file: string, line?: number) => new RegExp(`^${escape(file)}${line === undefined ? "(:|$)" : `:${line}$`}`);
const exactly = (rule: string) => new RegExp(`^${escape(rule)}$`);
const planted = (category: Category, rule: string | RegExp, what: string, at?: RegExp, title?: RegExp): Answer => ({ what, category, rule: typeof rule === "string" ? exactly(rule) : rule, ...(at ? { at } : {}), ...(title ? { title } : {}) });

const servers = (all: [http.Server, number][]) => async () => {
  await Promise.all(all.map(([server, port]) => new Promise<void>((resolve, reject) => server.once("error", reject).listen(port, "127.0.0.1", resolve))));
  return async () => {
    for (const [server] of all) {
      server.closeAllConnections();
      server.close();
    }
  };
};
const compose = (file: string, ...build: string[]) => async () => {
  const run = (...args: string[]) => void execFileSync("docker", ["compose", "-f", `scanner-images/dev-targets/${file}`, ...args], { stdio: ["ignore", "ignore", "pipe"] });
  run("up", "-d", ...build, "--wait");
  return async () => run("down");
};

/** The small sites here send none of the headers that protect a page. Nobody planted that, and it is so. */
const NO_HEADERS: Answer[] = [
  planted("headers", /^(headers:(csp|nosniff|framing)|zap:(10038-1|10021|10020-1)|nuclei:http-missing-security-headers)$/, "The page sends no protecting headers"),
];
/** The forms of the till and of the shop with payment pages are sent without one. */
const NO_FORM_TOKEN = planted("auth", "zap:10202", "The forms carry no token against requests from other sites");
/** The containers answer with node's plainest answer, without a content type. */
const NO_TYPE = planted("headers", "zap:10019-1", "An answer names no content type");
const OPEN_PORT = planted("network", "network:open-port", "A port is open, said as a fact");
/** This one lists the routes for money that turn a visitor away: it says that nothing is wrong. */
const GATED = planted("access_control", "access:sensitive-route-gated", "Routes that turn a visitor away, said as a fact");
const fromSource = (list: { rule: string; file: string; line: number }[], category: Category = "injection") => list.map(({ rule, file, line }) => planted(category, `opengrep:${rule}`, `${rule} in ${file}`, place(file, line)));

const json = (label: string, role: string, password: string, more: Partial<IdentityInput> = {}): Partial<IdentityInput> => ({ label, role, kind: "json", username: label, secret: password, loginPath: "/api/login", checkPath: "/me", ...more });

const accessPeople = (fixed: boolean) =>
  (["alice", "bob", "carol"] as const).map((name) => json(name, fixed || name === "bob" ? "" : ACCESS_USERS[name].role, ACCESS_USERS[name].password, { markers: ACCESS_USERS[name].note }));
const accessSource = (root: string) => {
  for (const [file, text] of Object.entries(ACCESS_SOURCE)) {
    mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    writeFileSync(path.join(root, file), text);
  }
};
const tillPeople = (["alice", "bob", "root"] as const).map((name) => json(name, SENSITIVE_USERS[name].role, SENSITIVE_USERS[name].password));
const headerPeople = [
  { label: "carol", role: "user", kind: "form", username: "carol", secret: HEADER_USERS.carol, loginPath: "/login", checkPath: "/account", checkText: "Signed in as carol", logoutPath: "/leave", logoutMethod: "POST" },
  json("dave", "user", HEADER_USERS.dave, { checkPath: "/api/me" }),
];
/** Quayside with `pentest` looks at one address more. Its fixed copy sends a policy that leaves out some directives. */
const HEADER_BACKGROUND = planted("headers", /^(nuclei:http-missing-security-headers|zap:10055-13)$/, "Some of the recommended headers are not there");

const plainServer = (title: string) =>
  http.createServer((req, res) => {
    if ((req.url ?? "/").split("?")[0] === "/") return void res.writeHead(200, { "content-type": "text/html" }).end(`<title>${title}</title><h1>${title}</h1>`);
    res.writeHead(404, { "content-type": "text/plain" }).end("Not found");
  });

const noPassword = (kind: string, severityOf: string) => planted("network", `network:no-password:${kind}`, `${severityOf} answers without a password`);

export const KNOWN: KnownGroup[] = [
  {
    id: "access",
    start: servers([[createAccessApp(4601), 4601]]),
    targets: [
      {
        id: "access-weak",
        about: "An application whose pages forget to ask whose record it is, with three accounts and its source",
        baseUrl: local(4601),
        profile: "standard",
        identities: accessPeople(false),
        source: accessSource,
        planted: [
          planted("access_control", "access:object", "An order of somebody else", /^\/orders\/\d+$/),
          planted("access_control", "access:object", "A file of somebody else", /^\/files/),
          planted("access_control", "access:object", "A statement chosen by a request header", /^\/api\/statement/),
          planted("access_control", "access:object", "An invoice through a forgotten old version of the API", /^\/api\/v1\/invoices\//),
          planted("access_control", "access:object", "An export that only the source names", /^\/api\/reports\/\d+\/export/),
          planted("access_control", "access:function", "The administrator's list of users", /^\/admin\/users/),
          planted("access_control", "access:field", "A private address in a shared profile", /^\/people\//),
        ],
        background: [...NO_HEADERS, GATED],
      },
    ],
  },
  {
    // The two copies take the longest, so they are scanned beside each other.
    id: "access-twin",
    start: servers([[createAccessApp(4602, { fixed: true }), 4602]]),
    targets: [
      { id: "access-safe", about: "The same application with every check in place", baseUrl: local(4602), profile: "standard", identities: accessPeople(true), source: accessSource, planted: [], background: [...NO_HEADERS, GATED] },
    ],
  },
  {
    id: "headers",
    start: servers([[createHeaderApp(4603, { pentest: true }), 4603], [createHeaderApp(4604, { fixed: true, pentest: true }), 4604]]),
    targets: [
      {
        id: "sessions-weak",
        about: "An application that believes request headers and handles sessions badly, behind a cache",
        baseUrl: local(4603),
        profile: "standard",
        identities: headerPeople,
        planted: [
          planted("access_control", "headers:bypass", "A page opened by X-Original-URL", /^\/vault/),
          planted("access_control", "headers:bypass", "A page opened by a Referer or a forwarded address", /^\/staff/),
          planted("config", "headers:cache-poisoning", "A header that changes the cached page"),
          planted("config", "headers:host", "Links built from the Host header"),
          planted("headers", "headers:cors", "Any site may read answers with the session", /^\/api\/me/),
          planted("headers", /^(headers|session):cookie-httponly$/, "The session cookie can be read by a script"),
          planted("headers", /^(headers|session):cookie-samesite$/, "The session cookie goes along from other sites"),
          planted("auth", "session:fixation", "The session stays the same when signing in"),
          planted("auth", "session:logout", "Signing out ends nothing"),
          planted("auth", "session:forged", "A made-up token is accepted"),
          planted("auth", "session:lifetime", "A token never ends"),
          planted("auth", "session:basic", "The password is accepted with every request"),
          planted("auth", "headers:token-in-url", "A token in the address opens a page"),
          planted("info_leak", "headers:internal-name", "A header names the machine behind the site"),
        ],
        // ZAP says of the planted token what the check of ours says.
        background: [...NO_HEADERS, planted("auth", "zap:10024", "The token in the address, said by ZAP")],
      },
      { id: "sessions-safe", about: "The same application with headers and sessions handled well", baseUrl: local(4604), profile: "standard", identities: headerPeople, planted: [], background: [HEADER_BACKGROUND] },
    ],
  },
  {
    id: "till",
    start: servers([[createSensitiveApp(4605), 4605], [createSensitiveApp(4606, { fixed: true }), 4606]]),
    targets: [
      {
        id: "till-weak",
        about: "A till whose payment pages open for people who are not led there",
        baseUrl: local(4605),
        profile: "standard",
        identities: tillPeople,
        planted: [
          planted("access_control", "access:sensitive-route", "The payment history opens for a visitor", /^\/payments\/history/),
          planted("access_control", "access:sensitive-route", "The payouts open for an ordinary account", /^\/admin\/payouts/),
          planted("access_control", "access:tenant-list", "The sales of another organisation", /^\/api\/sales/),
        ],
        background: [...NO_HEADERS, GATED, NO_FORM_TOKEN],
      },
      { id: "till-safe", about: "The same till with its checks in place", baseUrl: local(4606), profile: "standard", identities: tillPeople, planted: [], background: [...NO_HEADERS, GATED, NO_FORM_TOKEN] },
    ],
  },
  {
    id: "setup",
    start: servers([[createConfigApp("careless", { log: true }).server, 4607], [createConfigApp("fixed").server, 4608], [createConfigApp("catchAll").server, 4609]]),
    targets: [
      {
        id: "setup-careless",
        about: "A site that hands out files of its server",
        baseUrl: local(4607),
        profile: "standard",
        planted: [
          planted("config", "config:git-folder", "The .git folder"),
          planted("config", "config:env-file", "A file of settings with passwords", /^\/\.env/),
          planted("config", "config:directory-listing", "A folder that lists its files", /^\/assets\//),
          planted("info_leak", "config:verbose-error", "An error page with a stack trace"),
          planted("info_leak", "config:source-map", "Public source maps", /\.map$/),
          planted("config", /^config:/, "A log that a test tool left behind", /geckodriver\.log/),
        ],
        background: [...NO_HEADERS, planted("info_leak", "zap:90022", "The stack trace, said by ZAP")],
      },
      { id: "setup-safe", about: "The same site with all of that closed", baseUrl: local(4608), profile: "standard", planted: [], background: NO_HEADERS },
      { id: "setup-answers-everything", about: "A site that answers every address with its front page", baseUrl: local(4609), profile: "standard", planted: [], background: NO_HEADERS },
    ],
  },
  {
    id: "exposure",
    start: servers([[createExposureApp("open").server, 4610], [createExposureApp("fixed").server, 4611]]),
    targets: [
      {
        id: "data-open",
        about: "A site that hands its customers to a visitor",
        baseUrl: local(4610),
        profile: "standard",
        planted: [
          planted("info_leak", "exposure:visitor-data", "The list of customers", /^\/api\/customers$/),
          planted("info_leak", "exposure:visitor-data", "The record of one customer", /^\/api\/customers\/\d+$/),
          planted("info_leak", "exposure:visitor-data", "An export of orders with card numbers", /^\/export\/orders/),
          planted("info_leak", "exposure:visitor-data", "A status page with a password hash and a key", /^\/debug\/status/),
        ],
        // The staff list is public on purpose in this fixture, which no scan can know: Qaphela asks.
        asked: [planted("info_leak", "exposure:visitor-data", "The staff list", /^\/api\/staff/)],
        background: [...NO_HEADERS, planted("info_leak", "zap:2", "The inner addresses on the status page, said by ZAP", /^\/debug\/status/)],
      },
      { id: "data-safe", about: "The same site that asks for a sign-in first", baseUrl: local(4611), profile: "standard", planted: [], asked: [planted("info_leak", "exposure:visitor-data", "The staff list", /^\/api\/staff/)], background: NO_HEADERS },
    ],
  },
  {
    id: "attacks",
    start: servers([[createPlantedApp(4612, 4699), 4612], [createVerifyApp().server, 4613]]),
    targets: [
      {
        id: "attacks-weak",
        about: "A small site with a script, a request and an error that a visitor can cause (Deep)",
        baseUrl: local(4612),
        profile: "deep",
        planted: [
          planted("xss", "zap:40012", "A search that runs a script from the address", /^\/search/),
          planted("ssrf", "oob:ssrf-callback", "A page that fetches any address it is given", /^\/fetch/),
          planted("other", "schemathesis:ST101", "An API that breaks on an unexpected number", /^\/api\/items\//),
          planted("config", "config:git-folder", "The configuration of the repository", /^\/\.git\//),
          planted("info_leak", "httpx:server-header", "The Server header names the version"),
          planted("headers", "headers:cookie-httponly", "The cookie can be read by a script"),
          planted("headers", "headers:cookie-samesite", "The cookie goes along from other sites"),
        ],
        background: [
          ...NO_HEADERS,
          planted("headers", "nuclei:missing-cookie-samesite-strict", "The cookie, said by nuclei"),
          planted("info_leak", /^(httpx:tech-detect|nuclei:nginx-(version|eol)|zap:10036-2)$/, "What the Server header says"),
          planted("deps", "zap:20020-5", "The version in the Server header is an old one"),
          planted("info_leak", /^(nuclei:git-config|zap:40035)$/, "The repository, said by the scanners", /^\/\.git\//),
          planted("info_leak", "nuclei:openapi", "The specification of the API is public"),
          planted("other", "schemathesis:ST103", "The API answers what its specification does not say", /^\/api\/items\//),
        ],
      },
      {
        id: "lookalikes",
        about: "One of each that is so, and one that only looks so (Deep)",
        baseUrl: local(4613),
        profile: "deep",
        planted: [planted("xss", "zap:40012", "A search that runs a script from the address", /^\/search/), planted("config", "config:git-folder", "The configuration of the repository", /^\/\.git\//)],
        background: [...NO_HEADERS, planted("info_leak", /^(nuclei:git-config|zap:40035)$/, "The repository, said by the scanners", /^\/\.git\//), planted("headers", "zap:10055-13", "The policy of the notes leaves out some directives", /^\/notes/)],
      },
    ],
  },
  {
    id: "shop",
    start: servers([[createSqlApp().server, 4614], [createSqlApp({ fixed: true }).server, 4615]]),
    targets: [
      {
        id: "shop-weak",
        about: "A shop over a real database, with its source, its packages and its history (Deep)",
        baseUrl: local(4614),
        profile: "deep",
        source: (root) => void writeVulnerableRepo(root),
        planted: [
          planted("injection", /^zap:400(18|19|2[0-47])/, "SQL injection in a text", /^\/products/),
          planted("injection", /^zap:400(18|19|2[0-47])/, "SQL injection in a number", /^\/item/),
          ...fromSource(VULNERABLE_SAST),
          ...Object.entries(VULNERABLE_ADVISORIES).flatMap(([name, ids]) => ids.map((id) => planted("deps", /^(osv|trivy|osv-scanner)[:-]/, `${name}: ${id}`, undefined, exactly(`${name}: ${id}`)))),
          ...VULNERABLE_CHECKS.map((check) => planted("config", `trivy:${check}`, `The Dockerfile fails ${check}`)),
          planted("secrets", /^gitleaks:/, "A key that only the history holds", place(VULNERABLE_KEY_FILE.file, VULNERABLE_KEY_FILE.line)),
        ],
        background: [
          ...NO_HEADERS,
          // Advisories about these old versions are published every month. Each is true of the version that is planted.
          planted("deps", /./, "Another advisory about a planted package", undefined, new RegExp(`^(${Object.keys(VULNERABLE_ADVISORIES).map(escape).join("|")}): `)),
          planted("config", /^trivy:DS-/, "Another check of the planted Dockerfile", /Dockerfile/),
          planted("info_leak", "zap:90022", "The words of the database in an error, said by ZAP"),
        ],
      },
      { id: "shop-safe", about: "The same shop that hands values over as values (Deep)", baseUrl: local(4615), profile: "deep", planted: [], background: NO_HEADERS },
    ],
  },
  {
    id: "source",
    start: servers([[plainServer("Wren"), 4616], [plainServer("Wren"), 4617], [plainServer("Slipway"), 4618], [createPaymentApp().server, 4619]]),
    targets: [
      {
        id: "source-nextjs",
        about: "The source of a Next.js application, every mistake with its safe way beside it",
        baseUrl: local(4616),
        profile: "standard",
        source: (root) => void writePackRepo(root, "nextjs"),
        planted: [...fromSource([...PLANTED_PACKS.nextjs, ...PLANTED_GENERAL.nextjs]), ...PLANTED_GAPS.map((gap) => planted("access_control", "routes:next-middleware-gap", `No check of the caller at ${gap.route}`, place(gap.file, gap.line)))],
        background: NO_HEADERS,
      },
      {
        id: "source-laravel",
        about: "The source of a Laravel application, every mistake with its safe way beside it",
        baseUrl: local(4617),
        profile: "standard",
        source: (root) => void writePackRepo(root, "laravel"),
        planted: [...fromSource([...PLANTED_PACKS.laravel, ...PLANTED_GENERAL.laravel]), ...PLANTED_LARAVEL_GAPS.map((gap) => planted("access_control", "routes:laravel-route-without-auth", `No check of the caller at ${gap.route}`, place(gap.file, gap.line))), planted("access_control", "routes:notification-without-proof", "A payment message that anybody can send", place("app/Http/Controllers/PaymentHookController.php", 9))],
        background: NO_HEADERS,
      },
      {
        id: "source-yii",
        about: "The source of a Yii application with actions that nobody guards",
        baseUrl: local(4618),
        profile: "standard",
        source: (root) => void writeYiiGapRepo(root),
        planted: PLANTED_YII_GAPS.map((gap) => planted("access_control", "routes:yii-action-without-access-check", `No check of the caller at ${gap.route}`, place(gap.file, gap.line))),
        background: NO_HEADERS,
      },
      {
        id: "payment-pages",
        about: "A shop with payment pages that load scripts of others",
        baseUrl: local(4619),
        profile: "standard",
        planted: PLANTED_PAYMENT.map((one) => planted(one.rule === "payment-pages:plain-http" ? "tls" : "config", one.rule, `${one.rule.replace("payment-pages:", "")} at ${one.path}`, new RegExp(`^${escape(one.path)}$`))),
        background: [...NO_HEADERS, planted("config", /^zap:(90003|10017)$/, "The scripts of others without a hash, said by ZAP"), NO_FORM_TOKEN],
      },
    ],
  },
  {
    id: "services",
    start: compose("services.compose.yml", "--build"),
    targets: [
      {
        id: "services-open",
        about: "A server with thirteen services open beside the application",
        baseUrl: "http://open-host/",
        profile: "standard",
        container: "open-host",
        planted: [
          planted("network", "network:mail-without-tls", "A mail server without encryption"),
          ...Object.entries({ rsync: "Rsync", mqtt: "An MQTT broker", zookeeper: "ZooKeeper", clamav: "ClamAV", epmd: "The Erlang port mapper", jdwp: "The Java debugger", postgres: "PostgreSQL", checkmk: "The Checkmk agent", kafka: "Kafka", beanstalkd: "Beanstalk", dubbo: "The console of Dubbo", mongodb: "MongoDB" }).map(([kind, name]) => noPassword(kind, name)),
        ],
        background: [...NO_HEADERS, NO_TYPE, OPEN_PORT],
      },
      { id: "services-safe", about: "The same services closed, and servers that only look like them", baseUrl: "http://safe-host/", profile: "standard", container: "safe-host", planted: [], background: [...NO_HEADERS, NO_TYPE, OPEN_PORT] },
    ],
  },
  {
    id: "traffic",
    start: compose("traffic.compose.yml"),
    targets: [
      {
        id: "traffic-leaky",
        about: "An application that signs in to its own services in the clear",
        baseUrl: "http://leaky-app/",
        profile: "standard",
        container: "leaky-app",
        readsTraffic: true,
        planted: [
          planted("tls", "traffic:plain-database", "A sign-in to Redis in the clear", undefined, /Redis/),
          planted("tls", "traffic:plain-database", "A sign-in to PostgreSQL in the clear", undefined, /PostgreSQL/),
          planted("tls", "traffic:plain-credentials", "A password over plain HTTP"),
          planted("other", "traffic:outside-name", "A lookup of a name outside"),
        ],
        background: [...NO_HEADERS, NO_TYPE, OPEN_PORT],
      },
      { id: "traffic-quiet", about: "The same application over TLS", baseUrl: "http://quiet-app/", profile: "standard", container: "quiet-app", readsTraffic: true, planted: [], background: [...NO_HEADERS, NO_TYPE, OPEN_PORT] },
    ],
  },
];

/** Two customers of Juice Shop, all made up. The container forgets them when it stops. */
const JUICE_PEOPLE = [
  { label: "gannet", email: "gannet@juice.test", password: "Gannet-Pw-5518", text: "Gannet Pier 7315", product: 1 },
  { label: "curlew", email: "curlew@juice.test", password: "Curlew-Pw-9027", text: "Curlew Sands 2640", product: 6 },
];
const JUICE_AT = "http://localhost:4380";
const juiceShop = async () => {
  const run = (...args: string[]) => void execFileSync("docker", ["compose", "-f", "scanner-images/dev-targets/docker-compose.yml", ...args], { stdio: ["ignore", "ignore", "pipe"] });
  run("up", "-d", "--wait", "--force-recreate");
  const call = async (where: string, body: unknown, token?: string) => {
    const response = await fetch(JUICE_AT + where, { method: "POST", headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) }, body: JSON.stringify(body) });
    if (!response.ok) throw new Error(`Juice Shop answered ${response.status} at ${where}`);
    return (await response.json()) as { authentication: { token: string; bid: number } };
  };
  for (const { email, password, text, product } of JUICE_PEOPLE) {
    await call("/api/Users", { email, password, passwordRepeat: password, securityQuestion: { id: 1 }, securityAnswer: "none" });
    const { token, bid } = (await call("/rest/user/login", { email, password })).authentication;
    await call("/api/Addresss", { country: "Testland", fullName: text, mobileNum: 5550100, zipCode: "0001", streetAddress: "1 Test Street", city: "Testville", state: "None" }, token);
    await call("/api/BasketItems", { ProductId: product, BasketId: bid, quantity: 1 }, token);
  }
  return async () => run("down");
};
/** The source of the same version, fetched once and kept in the folder for temporary files: our own type check would read it inside this project. */
const juiceSource = (root: string) => {
  const kept = path.join(tmpdir(), "qaphela-juice-shop-source");
  const git = (...args: string[]) => execFileSync("git", ["-c", "core.autocrlf=false", "-c", "core.longpaths=true", "-c", "advice.detachedHead=false", ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
  if (!existsSync(kept)) git("clone", "--quiet", "--depth", "1", "--branch", "v20.5.0", "https://github.com/juice-shop/juice-shop.git", kept);
  if (git("-C", kept, "rev-parse", "HEAD") !== JUICE_COMMIT) throw new Error(`The source in ${kept} is not the version the answers are for.`);
  git("clone", "--quiet", "--no-hardlinks", kept, root);
};
const juicePeople = JUICE_PEOPLE.map(({ label, email, password, text }) => json(label, "customer", password, { username: email, loginPath: "/rest/user/login", checkPath: "/api/Addresss", markers: text }));

/** Real applications of others. Their numbers stand apart: these mistakes were not planted by us. */
KNOWN.push(
  { id: "juice", apart: true, start: juiceShop, targets: [{ id: "juice-outside", about: "OWASP Juice Shop as somebody outside sees it, with two customers (Deep)", baseUrl: `${JUICE_AT}/`, profile: "deep", identities: juicePeople, attacksSignedIn: true, planted: juiceOutside() }] },
  { id: "juice-code", apart: true, start: juiceShop, targets: [{ id: "juice-source", about: "OWASP Juice Shop with its source, with two customers (Deep)", baseUrl: `${JUICE_AT}/`, profile: "deep", identities: juicePeople, attacksSignedIn: true, source: juiceSource, planted: juiceWithSource() }] },
);

/** What the numbers do not speak for. Printed with every report. */
export const NOT_MEASURED = [
  "The two pages of the access application on which only a person can decide (/admin/stats and /baskets/{id}). Qaphela asks about them in the access table and reports no finding.",
  "The tests that change something: write tests, password recovery, payment flows and attack requests as a signed-in user.",
  "What testssl.sh says of a certificate and of the ciphers.",
  "Container images, whose list of known weaknesses changes every day.",
  "Attack paths, the AI layer, and whether a severity is the right one.",
  "Ports of this computer that a scan of an application on localhost sees: they depend on what else runs here.",
  "crAPI and real applications of customers: nobody has a complete list of what is wrong with them, so a number would be a guess.",
  "What is wrong with OWASP Juice Shop beside its published challenges, and whether it is open to each advisory about its packages.",
];

/** A folder for the source of a target, and how to remove it. */
export function writeSource(target: KnownTarget): { root: string; remove: () => void } | null {
  if (!target.source) return null;
  const root = mkdtempSync(path.join(tmpdir(), `qaphela-accuracy-${target.id}-`));
  target.source(root);
  return { root, remove: () => rmSync(root, { recursive: true, force: true }) };
}
