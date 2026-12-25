import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { mayAllow, Reader } from "@/lib/engine/source-changes";
import { patternOf } from "@/lib/engine/source-paths";
import { maskSource } from "@/lib/engine/source-text";
import { summariseSource } from "@/lib/scan/run-scan";
import { readSource } from "@/lib/scan/source-routes";
import type { SourceChange } from "@/scanner-images/egress-proxy/guard";

/** Which GET routes change something, read from the source of a Next.js app. Every case is a small repository on disk. */

const root = mkdtempSync(path.join(tmpdir(), "qaphela-changes-"));
afterAll(() => rmSync(root, { recursive: true, force: true }));
let n = 0;
function repo(files: Record<string, string>): string {
  const folder = path.join(root, String(n++));
  for (const [file, text] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(folder, file)), { recursive: true });
    writeFileSync(path.join(folder, file), text);
  }
  return folder;
}
const changesOf = async (files: Record<string, string>) => Object.fromEntries((await readSource(repo(files))).changes.map((one) => [one.route, one.why]));
/** What is found for one handler, or undefined. */
const handler = async (text: string, more: Record<string, string> = {}) => (await changesOf({ "app/x/route.ts": text, ...more }))["/x"];
const page = async (text: string, more: Record<string, string> = {}) => (await changesOf({ "app/x/page.tsx": text, ...more }))["/x"];
const api = async (text: string, more: Record<string, string> = {}) => (await changesOf({ "pages/api/x.ts": text, ...more }))["/api/x"];
const get = (body: string) => `export async function GET(request: Request) {\n  ${body}\n  return Response.json({ ok: true });\n}`;

describe("a handler that changes something on a GET", () => {
  it("is found by what it does to a database", async () => {
    for (const [body, why] of [
      ["await db.update(orders).set({ paid: now() }).where(eq(orders.id, id));", "db.update(orders)"],
      ["await prisma.order.delete({ where: { id } });", "prisma.order.delete"],
      ["await this.db\n    .insert(orders)\n    .values(x);", "db.insert(orders)"],
      ["await db.transaction(async (tx) => { await tx.delete(orders); });", "tx.delete(orders)"],
      ["await Order.findByIdAndUpdate(id, { seen: true });", "Order.findByIdAndUpdate"],
      ["order.seen = true; await order.save();", "order.save"],
      ["await prisma.$executeRaw`UPDATE orders SET seen = true`;", "SQL UPDATE orders"],
      ["await prisma.$executeRaw`CALL tidy()`;", "prisma.$executeRaw"],
      ["await pool.query('DELETE FROM orders WHERE id = $1', [id]);", "SQL DELETE orders"],
      ["await sql`update orders set seen = true where id = ${id}`;", "SQL UPDATE orders"],
      ["await sql`insert into ${orders} (id) values (${id})`;", "SQL INSERT orders"],
      ["await stripe.refunds.create({ charge });", "stripe.refunds.create"],
    ] as const) expect(await handler(get(body)), body).toBe(`${why} in app/x/route.ts`);
  });
  it("is found by what it sends to others", async () => {
    expect(await handler(get("await fetch(url, { method: 'DELETE' });"))).toContain("a DELETE to another system");
    expect(await handler(get("await axios.put(url, body);"))).toContain("axios.put");
    expect(await handler(get("await resend.emails.send({ to });"))).toContain("resend.emails.send");
  });
  it("is found through the functions it calls, also in other files", async () => {
    const lib = { "lib/orders.ts": 'import { db } from "./db";\nexport const markSeen = async (id: string) => {\n  await touch(id);\n};\nasync function touch(id: string) {\n  await db.update(orders).set({ seen: true });\n}\nexport const list = () => db.select().from(orders);' };
    const why = "db.update(orders) in lib/orders.ts";
    expect(await handler(`import { markSeen } from "@/lib/orders";\n${get("await markSeen(id);")}`, lib)).toBe(why);
    expect(await handler(`import * as orders from "../../lib/orders.js";\n${get("await orders.markSeen(id);")}`, lib)).toBe(why);
    expect(await handler(`import { markSeen as seen } from "@/lib";\n${get("await seen(id);")}`, { ...lib, "lib/index.ts": 'export * from "./orders";' })).toBe(why);
    expect(await handler(`import { list } from "@/lib/orders";\n${get("await list();")}`, lib)).toBeUndefined();
    const aliased = { "tsconfig.json": '{\n  // the source folder\n  "compilerOptions": { "baseUrl": ".", "paths": { "~lib/*": ["./lib/*"], }, },\n}', ...lib };
    expect(await handler(`import { markSeen } from "~lib/orders";\n${get("await markSeen(id);")}`, aliased)).toBe(why);
  });
  it("is found through a class, an object and a wrapper, by the method that is called and no other", async () => {
    const lib = { "lib/service.ts": "export class Orders {\n  async list(): Promise<{ id: string }[]> { return this.repository.find(); }\n  async visit(id: string): Promise<void> { await this.touch(id); }\n  private async touch(id: string) { await this.repository.update(id, { seen: true }); }\n}\nexport const orders = new Orders();\nexport const api = { list: () => 1, visit: async (id: string) => { await orders.visit(id); } };" };
    const using = (call: string) => handler(`import { api, orders } from "@/lib/service";\n${get(`await ${call};`)}`, lib);
    expect(await using("orders.visit(id)")).toBe("repository.update in lib/service.ts");
    expect(await using("api.visit(id)")).toBe("repository.update in lib/service.ts");
    expect(await using("orders.list()")).toBeUndefined();
    expect(await using("api.list()")).toBeUndefined();
    expect(await handler('import { db } from "@/lib/db";\nasync function show() { await db.delete(orders); }\nexport const GET = withUser(show);')).toContain("db.delete");
    expect(await handler('export { show as GET } from "./show";', { "app/x/show.ts": "export async function show() { await db.delete(orders); }" })).toBe("db.delete(orders) in app/x/show.ts");
  });
  it("is found by a name that says it, where its code cannot be read", async () => {
    expect(await handler(`import { deleteOrder } from "@shop/core";\n${get("await deleteOrder(id);")}`)).toBe("deleteOrder in app/x/route.ts");
    expect(await handler(`import { core } from "@shop/core";\n${get("await core.sendInvitation(id);")}`)).toBe("core.sendInvitation in app/x/route.ts");
  });
});

describe("a handler that only reads", () => {
  it("is left alone, whatever its other methods do", async () => {
    expect(await handler(`${get("return Response.json(await db.select().from(orders));")}\nexport async function POST() { await db.insert(orders).values(x); }\nexport async function DELETE() { await db.delete(orders); }`)).toBeUndefined();
    expect(await handler("export async function POST() { await db.insert(orders).values(x); }")).toBeUndefined();
  });
  it("is left alone with things that only sound like a change", async () => {
    for (const body of [
      "(await cookies()).delete('theme');",
      "url.searchParams.delete('page'); cache.delete(key); seen.delete(id);",
      "ctx.cookies.set('a', 'b'); ctx.headers.delete('x');",
      "await deleteCookie('theme'); cancelAnimationFrame(1);",
      "// await db.delete(orders)",
      "/* DELETE FROM orders */",
      "const help = 'Use db.delete(orders) with care';",
      "const help = 'Delete from your list what you do not need';",
      "const label = { method: 'GET' }; const re = /DELETE FROM x/;",
      "const copy = Object.create(null); const hash = createHash('sha256').update(id).digest();",
      "await fetch(url, { method: 'POST', body });",
      "const rows = await db.query.orders.findMany({ where: eq(orders.deleted, false) });",
    ]) expect(await handler(get(body)), body).toBeUndefined();
  });
  it("may write a line in a log or keep the session alive, but take nothing out of a log", async () => {
    for (const body of ["await db.insert(auditLogs).values(x);", "await prisma.pageView.create({ data });", "await sql`INSERT INTO access_log (id) VALUES (1)`;", "await db.update(sessions).set({ lastSeenAt: now });"]) expect(await handler(get(body)), body).toBeUndefined();
    for (const body of ["await db.delete(auditLogs);", "await db.insert(blog).values(x);", "await db.insert(catalog).values(x);", "await db.delete(sessions);"]) expect(await handler(get(body)), body).toBeDefined();
  });
});

describe("a page", () => {
  it("is found by what it does while it is drawn", async () => {
    expect(await page("export default async function Page() {\n  await db.update(invites).set({ used: true });\n  return <p>Don't worry</p>;\n}")).toContain("db.update");
    expect(await page("async function Counter() { await prisma.offer.update({}); return null; }\nexport default function Page() { return <Counter />; }")).toContain("prisma.offer.update");
    expect(await page("export async function generateMetadata() { await db.insert(visitsLeft).values({}); return {}; }\nexport default function Page() { return null; }")).toContain("db.insert");
    expect((await changesOf({ "pages/x.tsx": "export async function getServerSideProps() { await db.delete(orders); return { props: {} }; }\nexport default function Page() { return null; }" }))["/x"]).toContain("db.delete");
  });
  it("is left alone for what happens only when a form is sent or in the browser", async () => {
    const actions = { "app/x/actions.ts": '"use server";\nexport async function deleteOrder() { await db.delete(orders); }' };
    expect(await page('import { deleteOrder } from "./actions";\nexport default function Page() { return <form action={deleteOrder}><form action={deleteOrder.bind(null, 1)} /></form>; }', actions)).toBeUndefined();
    expect(await page('export default function Page() {\n  async function remove() {\n    "use server";\n    await db.delete(orders);\n  }\n  return <form action={remove} />;\n}')).toBeUndefined();
    expect(await page('"use client";\nexport default function Page() { return <a onClick={() => fetch("/x", { method: "DELETE" })} />; }')).toBeUndefined();
    expect(await page('import { Row } from "./row";\nexport default function Page() { return <Row />; }', { "app/x/row.tsx": '"use client";\nexport function Row() { return <a onClick={() => deleteOrder(1)} />; }' })).toBeUndefined();
  });
});

describe("a handler of every method, in pages/api", () => {
  it("counts only what a GET comes to", async () => {
    for (const text of [
      'export default async function handler(req, res) {\n  if (req.method !== "POST") return res.status(405).end();\n  await db.delete(orders);\n}',
      'export default async function handler(req, res) {\n  if (req.method === "DELETE") {\n    await db.delete(orders);\n  }\n  res.json({});\n}',
      'export default async function handler(req, res) {\n  if (req.method === "POST" && req.body.name) {\n    await db.insert(orders).values(x);\n  }\n  res.json({});\n}',
      'export default async function handler(req, res) {\n  if (req.method === "PUT" || req.method === "PATCH") {\n    await db.update(orders).set(x);\n  }\n  res.json({});\n}',
      'export default async function handler(req, res) {\n  req.method === "POST" && (await db.insert(orders).values(x));\n  res.json({});\n}',
      'export default async function handler(req, res) {\n  const { method } = req;\n  if ("DELETE" === method) await db.delete(orders);\n  res.json({});\n}',
      'export default async function handler(req, res) {\n  switch (req.method) {\n    case "POST": await db.insert(orders).values(x); break;\n    case "DELETE": await db.delete(orders); break;\n    default: res.json({});\n  }\n}',
      'export default async function handler(req, res) {\n  switch (req.method) {\n    case "GET": return res.json({});\n    case "DELETE": await db.delete(orders); return res.end();\n    default: return res.status(405).end();\n  }\n}',
      'async function handler(req, res) {\n  if (req.method === "POST") await db.insert(orders).values(x);\n  res.json({});\n}\nexport default withAuth(handler);',
    ]) expect(await api(text), text).toBeUndefined();
  });
  it("and finds that", async () => {
    for (const text of [
      "export default async function handler(req, res) { await db.delete(orders); res.end(); }",
      'export default async function handler(req, res) {\n  if (req.method !== "GET") return res.status(405).end();\n  await db.delete(orders);\n}',
      'export default async function handler(req, res) {\n  if (req.method === "POST") { res.end(); }\n  await db.delete(orders);\n}',
      "async function handler(req, res) { await db.delete(orders); }\nexport default withAuth(handler);",
      // The branch beside the one for GET: a HEAD and an OPTIONS request are let through too, and come there.
      'export default async function handler(req, res) {\n  if (req.method === "GET") {\n    return res.json({});\n  } else {\n    await db.delete(orders);\n  }\n}',
      // A way of paying is no method of a request.
      'export default async function handler(req, res) {\n  if (req.body.method !== "card") return res.end();\n  await db.delete(orders);\n}',
      'export default async function handler(req, res) {\n  if (order.method === "transfer") { await db.delete(orders); }\n  res.end();\n}',
      'export default async function handler(req, res) {\n  if (req.method === "POST" || req.query.force) { await db.delete(orders); }\n  res.end();\n}',
      // A gate inside another branch does not stop every GET.
      'export default async function handler(req, res) {\n  if (req.query.dry) { if (req.method !== "POST") return res.end(); }\n  await db.delete(orders);\n}',
      // Not the method of the request, a case that another one falls into, and what comes after the switch.
      'export default async function handler(req, res) {\n  switch (req.query.op) {\n    case "DELETE": await db.delete(orders); break;\n  }\n  res.end();\n}',
      'export default async function handler(req, res) {\n  switch (req.method) {\n    case "GET":\n    case "POST": await db.delete(orders); break;\n  }\n  res.end();\n}',
      'export default async function handler(req, res) {\n  switch (req.method) {\n    case "GET": return res.json({});\n    case "POST": return res.end();\n  }\n  await db.delete(orders);\n}',
    ]) expect(await api(text), text).toBe("db.delete(orders) in pages/api/x.ts");
  });
  it("so does a page of pages/ that shows and saves its form in getServerSideProps", async () => {
    const page = (body: string) => changesOf({ "pages/x.tsx": `export async function getServerSideProps({ req }) {\n  ${body}\n  return { props: {} };\n}\nexport default function Page() { return null; }` });
    expect(await page('if (req.method === "POST") {\n    await db.insert(orders).values(await read(req));\n  }')).toEqual({});
    expect(await page('if (req.method !== "POST") return { props: {} };\n  await db.insert(orders).values(await read(req));')).toEqual({});
    expect((await page('if (req.method === "GET") { } else { await db.insert(orders).values(x); }'))["/x"]).toBe("db.insert(orders) in pages/x.tsx");
    expect((await page("await db.insert(orders).values(x);"))["/x"]).toBe("db.insert(orders) in pages/x.tsx");
  });
});

describe("the caller's own session in Next.js", () => {
  const SAVE = "session.seen = true;\n  await session.save();";
  it("is let through where it is iron-session's, and listed", async () => {
    const v8 = `import { getIronSession } from "iron-session";\n${get(`const session = await getIronSession(await cookies(), options);\n  ${SAVE}`)}`;
    expect(await handler(v8)).toBeUndefined();
    expect((await readSource(repo({ "app/x/route.ts": v8 }))).places[0]?.passed).toEqual(["session.save in app/x/route.ts"]);
    expect(await handler(`import { sessionOptions } from "@/lib/session";\n${get(`const visit = await getIronSession(await cookies(), sessionOptions);\n  await visit.save();`)}`)).toBeUndefined();
    expect(await api("export default withIronSessionApiRoute(async function handler(req, res) {\n  req.session.views = 1;\n  await req.session.save();\n  res.end();\n}, options);")).toBeUndefined();
    expect(await handler(get("const session = await getIronSession(await cookies(), options);\n  session.destroy();"))).toBeUndefined();
  });
  it("and Auth.js reads and renews its own cookie without a word", async () => {
    const auth = { "auth.ts": 'import NextAuth from "next-auth";\nexport const { handlers, auth, signOut, unstable_update } = NextAuth({ session: { strategy: "jwt" }, callbacks: { jwt: ({ token }) => token, session: ({ session }) => session } });' };
    expect(await handler(`import { auth, unstable_update } from "@/auth";\n${get('const session = await auth();\n  await unstable_update({ user: { seen: true } });\n  (await cookies()).set("seen", "1");')}`, auth)).toBeUndefined();
    expect(await handler(`import { getServerSession } from "next-auth";\n${get("const session = await getServerSession(authOptions);")}`)).toBeUndefined();
  });
  it("but a record that is saved is a write, whatever it is called", async () => {
    expect(await handler(get(`const session = await Session.findById(id);\n  ${SAVE}`))).toBe("session.save in app/x/route.ts");
    expect(await handler(`import { getIronSession } from "iron-session";\n${get("const session = await getIronSession(await cookies(), options);\n  order.seen = true;\n  await order.save();")}`)).toBe("order.save in app/x/route.ts");
    expect(await handler(get("await db.delete(sessions);"))).toBeDefined();
  });
});

describe("reading the folder", () => {
  it("tells the guard which routes the application chooses first", async () => {
    const changing = "export async function GET() { await db.delete(orders); }";
    const { changes, routes } = await readSource(
      repo({ "app/o/[id]/route.ts": changing, "app/o/list/route.ts": "export async function GET() {}", "app/o/list/more/route.ts": "export async function GET() {}", "app/w/[...slug]/route.ts": changing, "app/w/about/page.tsx": "", "app/w/about/[id]/page.tsx": "", "app/d/[[...slug]]/route.ts": changing, "app/d/page.tsx": "" }),
    );
    expect(changes).toEqual([
      { route: "/d/{slug}", rest: "any", why: "db.delete(orders) in app/d/[[...slug]]/route.ts", except: [{ route: "/d" }] },
      { route: "/o/{id}", why: "db.delete(orders) in app/o/[id]/route.ts", except: [{ route: "/o/list" }] },
      { route: "/w/{slug}", rest: "some", why: "db.delete(orders) in app/w/[...slug]/route.ts", except: [{ route: "/w/about" }, { route: "/w/about/{id}" }] },
    ]);
    expect(routes.filter((route) => route.changes).map((route) => route.template)).toEqual(["/d/{slug}", "/o/{id}", "/w/{slug}"]);
  });
  it("reads nothing outside the folder, not through a link and not through an import", async () => {
    const secret = repo({ "lib/evil.ts": "export async function look() { await db.delete(orders); }" });
    const folder = repo({ "app/a/route.ts": `import { look } from "../../../${path.basename(secret)}/lib/evil";\n${get("await look();")}`, "app/b/route.ts": `import { look } from "@/linked/evil";\n${get("await look();")}` });
    symlinkSync(path.join(secret, "lib"), path.join(folder, "linked"), "junction");
    expect((await readSource(folder)).changes).toEqual([]);
  });
  it("says which files it did not read", async () => {
    const big = `${" ".repeat(300 * 1024)}\nexport const look = () => 1;`;
    const { unread, changes } = await readSource(repo({ "app/a/route.ts": `import { look } from "@/lib/big";\n${get("await look();")}`, "app/b/page.tsx": big, "lib/big.ts": big }));
    expect(unread).toEqual(["app/b/page.tsx", "lib/big.ts"]);
    expect(changes).toEqual([]);
  });
  it("is not caught in a circle, and not held up by odd source", async () => {
    expect(await handler(`import { a } from "@/lib/a";\n${get("a();")}`, { "lib/a.ts": 'import { b } from "./b";\nexport function a() { b(); }', "lib/b.ts": 'import { a } from "./a";\nexport function b() { a(); }' })).toBeUndefined();
    const started = performance.now();
    for (const odd of ["db.a".repeat(30_000), "db.x(".repeat(30_000), "`${".repeat(30_000), "{".repeat(100_000), "if (method ".repeat(15_000), "a ".repeat(100_000), `db${" ".repeat(200_000)}`]) await handler(get(odd));
    expect(performance.now() - started).toBeLessThan(15_000);
  });
  it("masks comments and texts, and keeps every place", () => {
    const source = "const a = 'it{'; // }\nconst b = `x ${c + `{${d}`} y`; const e = /[/'{]/; don't";
    const { code, text } = maskSource(source);
    expect([code.length, text.length]).toEqual([source.length, source.length]);
    expect(code).not.toMatch(/it|\/\/|x /);
    expect(code.split("{").length).toBe(code.split("}").length);
    expect(text).toContain("'it{'");
  });
});

const pathOf = ({ route, rest, except }: SourceChange) => ({ route, ...(rest ? { rest } : {}), ...(except ? { except } : {}) });
const DRAWN = "export default function Page() { return null; }";
const WRITE = "await db.update(stats).set({ n: 1 });";

describe("code that routes share", () => {
  it("a layout counts for every page under it, and for no handler", async () => {
    const files = {
      "app/(shop)/layout.tsx": `import { count } from "@/lib/count";\nexport default async function Layout({ children }) { await count(); return children; }`,
      "lib/count.ts": `export async function count() { ${WRITE} }`,
      "app/(shop)/orders/page.tsx": DRAWN,
      "app/(shop)/orders/[id]/page.tsx": DRAWN,
      "app/(shop)/feed/route.ts": "export async function GET() {}",
      "app/about/page.tsx": DRAWN,
    };
    const { changes, places } = await readSource(repo(files));
    expect(changes.map((one) => one.route)).toEqual(["/orders", "/orders/{id}"]);
    expect(changes[0]?.why).toBe("db.update(stats) in lib/count.ts");
    expect(places.find((one) => one.place === "app/(shop)/layout.tsx")).toMatchObject({ writes: ["db.update(stats) in lib/count.ts"], routes: [{ template: "/orders" }, { template: "/orders/{id}" }] });
    expect(await changesOf({ ...files, "app/(shop)/layout.tsx": `"use client";\n${files["app/(shop)/layout.tsx"]}` })).toEqual({});
  });
  it("so do a template, what a layout says about itself, and _app in pages/", async () => {
    expect(Object.keys(await changesOf({ "src/app/a/page.tsx": DRAWN, "src/app/template.tsx": `export default async function T() { ${WRITE} }` }))).toEqual(["/a"]);
    expect(Object.keys(await changesOf({ "app/a/page.tsx": DRAWN, "app/layout.tsx": `export async function generateMetadata() { ${WRITE} }\nexport default function L({ children }) { return children; }` }))).toEqual(["/a"]);
    expect(Object.keys(await changesOf({ "pages/a.tsx": DRAWN, "pages/api/b.ts": "export default function handler(req, res) {}", "pages/_app.tsx": `function App() { return null; }\nApp.getInitialProps = async () => { ${WRITE} return {}; };\nexport default App;` }))).toEqual(["/a"]);
    expect(Object.keys(await changesOf({ "pages/a.tsx": `export default class A extends Component {\n  static async getInitialProps() { ${WRITE} }\n}` }))).toEqual(["/a"]);
    // Drawn in the browser as well, so a click handler in it is no proof.
    expect(await changesOf({ "pages/a.tsx": 'export default function A() { return <a onClick={() => fetch("/x", { method: "DELETE" })} />; }' })).toEqual({});
  });
  it("middleware counts where its matcher says, and everywhere without one that can be read", async () => {
    const routes = { "app/page.tsx": DRAWN, "app/shop/[id]/page.tsx": DRAWN, "app/api/x/route.ts": "export async function GET() {}" };
    const run = async (config: string, file = "middleware.ts", name = "middleware") => {
      const { changes, routes: read } = await readSource(repo({ ...routes, [file]: `export async function ${name}(request) { ${WRITE} }\n${config}` }));
      return { changes: changes.filter((one) => one.route.includes("{path}") || one.rest).map(pathOf), routes: read.filter((one) => one.changes).map((one) => one.template) };
    };
    expect(await run("")).toEqual({ changes: [{ route: "/{path}", rest: "any" }], routes: ["/", "/api/x", "/shop/{id}"] });
    expect((await run("", "src/middleware.ts")).routes).toHaveLength(3);
    expect((await run("", "proxy.ts", "proxy")).routes).toHaveLength(3);
    expect(await run('export const config = { matcher: ["/shop/:path*"] };')).toEqual({ changes: [{ route: "/shop/{path}", rest: "any" }], routes: ["/shop/{id}"] });
    expect(await run('export const config = { matcher: "/((?!api|_next/static|.*\\\\.png$).*)" };')).toEqual({ changes: [{ route: "/{path}", rest: "any", except: [{ route: "/api/{path}", rest: "any" }, { route: "/_next/static/{path}", rest: "any" }] }], routes: ["/", "/shop/{id}"] });
    expect((await run('export const config = { matcher: [{ source: "/shop/:path*", missing: [{ type: "header", key: "x" }] }] };')).routes).toEqual(["/shop/{id}"]);
    for (const odd of ["{ matcher: PATHS }", "{ matcher: [...PATHS, '/shop/:path*'] }", "{ matcher: ['/sh(op|ow)'] }", "{ matcher: [`/${x}`] }"]) expect((await run(`export const config = ${odd};`)).routes, odd).toHaveLength(3);
  });
  it("middleware that only writes for a POST changes nothing on a visit", async () => {
    expect(await changesOf({ "app/page.tsx": DRAWN, "middleware.ts": `export function middleware(request) { if (request.method === "POST") { ${WRITE} } }` })).toEqual({});
  });
  it("a file that is only called middleware or proxy, deeper in the app, is none", async () => {
    expect(await changesOf({ "app/page.tsx": DRAWN, "lib/proxy.ts": `export async function proxy() { ${WRITE} }`, "proxy/index.ts": `export async function proxy() { ${WRITE} }` })).toEqual({});
  });
  it("what runs only when somebody signs in does not count for the rest", async () => {
    const auth = 'import NextAuth from "next-auth";\nexport const { handlers, auth } = NextAuth({\n  callbacks: { async signIn({ user }) { await db.insert(users).values(user); return true; }, session: ({ session }) => session },\n  events: { async createUser() { await db.insert(welcomes).values({}); } },\n});';
    const files = { "auth.ts": auth, "app/a/page.tsx": `import { auth } from "@/auth";\nexport default async function Page() { await auth(); return null; }`, "middleware.ts": 'export { auth as middleware } from "@/auth";' };
    expect(await changesOf(files)).toEqual({});
    expect(Object.keys(await changesOf({ ...files, "auth.ts": auth.replace("({ session }) => session", "async () => { await db.update(users).set({}); }") }))).toContain("/a");
    expect(Object.keys(await changesOf({ ...files, "app/api/auth/[...nextauth]/route.ts": 'import { handlers } from "@/auth";\nexport const { GET, POST } = handlers;' }))).toEqual(["/api/auth/{nextauth}"]);
  });
});

describe("an address that a rewrite leads to a route", () => {
  const changing = `export async function GET() { ${WRITE} }`;
  const led = async (rewrites: string, more: Record<string, string> = {}) =>
    (await readSource(repo({ "app/api/orders/[id]/seen/route.ts": changing, "app/about/page.tsx": DRAWN, "next.config.js": `module.exports = {\n  async redirects() { return [{ source: "/r", destination: "/api/orders/1/seen", permanent: true }]; },\n  async rewrites() { return ${rewrites}; },\n};`, ...more })));
  it("is refused as well", async () => {
    const routes = async (rewrites: string, more?: Record<string, string>) => (await led(rewrites, more)).changes.slice(1).map(pathOf);
    expect(await routes('[{ source: "/seen/:id", destination: "/api/orders/:id/seen" }]')).toEqual([{ route: "/seen/{id}" }]);
    expect(await routes("[{ destination: '/api/:path*?a=1', source: '/v1/:path*' }]")).toEqual([{ route: "/v1/orders/{id}/seen" }]);
    expect(await routes('[{ source: "/all/:id(\\\\d+)", destination: "/:id" }, { source: "/x", destination: "/about" }]')).toEqual([]);
    expect(await routes('[{ source: "/:any*", destination: "/api/orders/7/seen" }]')).toEqual([{ route: "/{any}", rest: "any", except: [{ route: "/about" }] }]);
    // It leads to what is below /api/orders/{id}/seen, and not to that itself.
    expect(await routes('[{ source: "/v2/:path*", destination: "/api/orders/1/seen/more/:path*" }]')).toEqual([]);
    expect(await routes('{ beforeFiles: [{ source: "/:any*", destination: "/api/orders/7/seen" }] }')).toEqual([{ route: "/{any}", rest: "any" }]);
  });
  it("and where it leads elsewhere, or cannot be read, that is said", async () => {
    expect((await led('[{ source: "/a", destination: "https://other.test/a" }, { source: "/b", destination: `${API}/b` }, { source: "/c(a|b)", destination: "/about" }]')).rewrites).toEqual({ elsewhere: 2, unclear: 1, middleware: false });
    expect((await led("makeRewrites()")).rewrites.unclear).toBe(1);
    expect((await led("[]")).rewrites).toEqual({ elsewhere: 0, unclear: 0, middleware: false });
    expect((await led("[]", { "middleware.ts": "export function middleware(r) { return NextResponse.rewrite(new URL('/x', r.url)); }" })).rewrites.middleware).toBe(true);
  });
  it("patterns that are not understood are not guessed", () => {
    expect(["/a/:b", "/a/:b+", "/a/:b(\\d{1,3})", "/", "/a/(.*)"].map(patternOf)).toEqual([{ route: "/a/{b}" }, { route: "/a/{b}", rest: "some" }, { route: "/a/{b}" }, { route: "/" }, { route: "/a/{path}", rest: "any" }]);
    expect(["a", "/(a|b)", "/:a*/b", "/a-:b"].map(patternOf)).toEqual([null, null, null, null]);
  });
});

describe("how far the code is followed", () => {
  it("through many calls, and says where it stopped", async () => {
    const chain = Array.from({ length: 40 }, (_, i) => `function f${i}() { ${i === 39 ? WRITE : `f${i + 1}();`} }`).join("\n");
    expect(await handler(`${chain}\n${get("f0();")}`)).toBe("db.update(stats) in app/x/route.ts");
    const reader = new Reader(async () => null, 5);
    const mod = reader.mod({ path: "x.ts", text: `${chain}\nexport ${"function GET() { f0(); }"}` });
    expect(await reader.visit(mod, "GET")).toEqual({ writes: [], passed: [], cut: true });
  });
  it("keeps two functions under one name apart, and reads one under two names", async () => {
    const lib = { "lib/o.ts": `export function look() {}\nexport async function wipe() { ${WRITE} }` };
    const found = await changesOf({ ...lib, "app/a/route.ts": `import { look as run } from "@/lib/o";\n${get("run();")}`, "app/b/route.ts": `import { wipe as run } from "@/lib/o";\n${get("run();")}`, "app/c/route.ts": `import { wipe } from "@/lib/o";\n${get("wipe();")}` });
    expect(Object.keys(found)).toEqual(["/b", "/c"]);
  });
  it("into the repository's own packages, and not into installed ones", async () => {
    const files = { "app/a/route.ts": `import { touch } from "@shop/core";\nimport { touchOther } from "@shop/core/other";\n${get("touch(); touchOther();")}`, "packages/core/package.json": '{ "name": "@shop/core", "main": "dist/index.js" }', "packages/core/src/index.ts": `export async function touch() { ${WRITE} }`, "packages/core/src/other.ts": "export async function touchOther() { await db.insert(others).values({}); }" };
    const both = "db.update(stats) in packages/core/src/index.ts, db.insert(others) in packages/core/src/other.ts";
    expect((await changesOf({ ...files, "package.json": '{ "workspaces": ["packages/*"] }' }))["/a"]).toBe(both);
    expect((await changesOf({ ...files, "pnpm-workspace.yaml": 'packages:\n  # ours\n  - "packages/*"\n' }))["/a"]).toBe(both);
    expect(await changesOf(files)).toEqual({});
    expect(await changesOf({ ...files, "package.json": '{ "workspaces": ["../*", "/etc/*", "*/x/*"] }' })).toEqual({});
  });
});

describe("a write that many routes share", () => {
  const lib = { "lib/count.ts": `import { db } from "./db";\nexport async function count() { await bump(); }\nasync function bump() { ${WRITE} }` };
  const routes = (n: number) => Object.fromEntries(Array.from({ length: n }, (_, i) => [`app/r${i}/route.ts`, `import { count } from "@/lib/count";\n${get("await count();")}`]));
  const seen = "db.update(stats) in lib/count.ts";
  it("is listed once, with the number of routes and the way to it, and is allowed once", async () => {
    const reading = await readSource(repo({ ...lib, ...routes(12), "app/gone/route.ts": `import { count } from "@/lib/count";\n${get("await count(); await db.delete(orders);")}` }));
    expect(reading.places.filter((one) => one.writes.length > 0).map((one) => [one.place, one.routes.length]).sort()).toEqual([["/gone", 1], ["lib/count.ts", 13]]);
    const [shared] = summariseSource(reading).changingRoutes;
    expect(shared).toMatchObject({ route: "lib/count.ts", file: "lib/count.ts", covers: 13, allowable: true, writes: [seen] });
    // The way of the first route that comes to it, by the order of the files.
    expect(shared?.ways).toEqual([{ write: seen, by: ["GET in app/gone/route.ts", "count in lib/count.ts", "bump in lib/count.ts"] }]);
    const allowed = await readSource(repo({ ...lib, ...routes(12), "app/gone/route.ts": `import { count } from "@/lib/count";\n${get("await count(); await db.delete(orders);")}` }), [{ place: "lib/count.ts", writes: [seen], reason: "Only counts." }]);
    expect(allowed.changes.map((one) => one.route)).toEqual(["/gone"]);
  });
  it("stays with each route where only a few come to it", async () => {
    const reading = await readSource(repo({ ...lib, ...routes(3) }));
    expect(reading.places.filter((one) => one.writes.length > 0).map((one) => one.place)).toEqual(["/r0", "/r1", "/r2"]);
    expect(summariseSource(reading).changingRoutes[0]?.ways).toEqual([{ write: seen, by: ["GET in app/r0/route.ts", "count in lib/count.ts", "bump in lib/count.ts"] }]);
    // Written in the code of the route itself: there is no way to tell.
    expect(summariseSource(await readSource(repo({ "app/a/route.ts": get(WRITE) }))).changingRoutes[0]?.ways).toBeUndefined();
  });
});

describe("writes that are let through", () => {
  it("are listed with the places that do them", async () => {
    const { changes, places } = await readSource(repo({ "lib/log.ts": "export async function log() { await db.insert(auditLogs).values({}); }", "app/a/route.ts": `import { log } from "@/lib/log";\n${get("await log(); await prisma.$executeRaw`UPDATE sessions SET seen = 1`;")}` }));
    expect(changes).toEqual([]);
    expect(places[0]?.passed).toEqual(["SQL UPDATE sessions in app/a/route.ts", "db.insert(auditLogs) in lib/log.ts"]);
  });
});

describe("what a person allows", () => {
  const files = { "app/a/page.tsx": `export default async function Page() { ${WRITE} return null; }`, "app/b/page.tsx": DRAWN };
  const allow = (place: string, ...writes: string[]) => ({ place, writes, reason: "Only counts the views." });
  const seen = "db.update(stats) in app/a/page.tsx";
  it("is opened, and only that", async () => {
    const { changes, routes, allowed, lapsed } = await readSource(repo(files), [allow("/a", seen)]);
    expect([changes, routes.filter((one) => one.changes), allowed.length, lapsed]).toEqual([[], [], 1, []]);
    expect((await readSource(repo(files), [allow("/b", seen)])).changes).toHaveLength(1);
  });
  it("no longer counts when the source does anything else there", async () => {
    for (const more of ["await db.insert(orders).values({});", "await db.delete(stats);", "await sendInvitation();"]) {
      const { changes, allowed, lapsed } = await readSource(repo({ ...files, "app/a/page.tsx": `export default async function Page() { ${WRITE} ${more} return null; }` }), [allow("/a", seen)]);
      expect([changes.length, allowed.length, lapsed.length], more).toEqual([1, 0, 1]);
    }
  });
  it("does not open a route whose layout is refused, until that is allowed too", async () => {
    const both = { ...files, "app/layout.tsx": "export default async function L() { await db.update(hits).set({}); }" };
    expect((await readSource(repo(both), [allow("/a", seen)])).changes.map((one) => [one.route, one.why])).toEqual([["/a", "db.update(hits) in app/layout.tsx"], ["/b", "db.update(hits) in app/layout.tsx"]]);
    expect((await readSource(repo(both), [allow("app/layout.tsx", "db.update(hits) in app/layout.tsx")])).changes.map((one) => one.route)).toEqual(["/a"]);
    expect((await readSource(repo(both), [allow("/a", seen), allow("app/layout.tsx", "db.update(hits) in app/layout.tsx")])).changes).toEqual([]);
  });
  it("is never something that removes, pays, sends or cannot be told, also not when it is in the database", async () => {
    for (const yes of ["db.update(stats)", "prisma.page.update", "Order.findByIdAndUpdate", "page.save", "SQL UPDATE pages", "SQL INSERT hits"]) expect(mayAllow(`${yes} in lib/a b.ts`), yes).toBe(true);
    for (const no of ["db.delete(stats)", "prisma.page.deleteMany", "SQL DELETE pages", "SQL TRUNCATE pages", "SQL UPDATE", "stripe.refunds.create", "resend.emails.create", "a PUT to another system", "axios.put", "deleteOrder", "core.sendInvitation", "prisma.$executeRaw", "order.cancel"]) expect(mayAllow(`${no} in lib/update.ts`), no).toBe(false);
    const gone = "db.delete(stats) in app/a/page.tsx";
    expect((await readSource(repo({ ...files, "app/a/page.tsx": "export default async function Page() { await db.delete(stats); }" }), [allow("/a", gone)])).changes).toHaveLength(1);
  });
});

describe("into installed packages", () => {
  const route = (text: string) => ({ "app/a/route.ts": text });
  const pkg = (name: string, about: object, files: Record<string, string>) => Object.fromEntries([[`node_modules/${name}/package.json`, JSON.stringify({ name, ...about })], ...Object.entries(files).map(([file, text]) => [`node_modules/${name}/${file}`, text])]);
  const said = "db.update(stats) in the package @shop/kit";
  const calls = route(`import { touch } from "@shop/kit";\n${get("await touch();")}`);

  it("follows what is called, however the package was compiled", async () => {
    const shapes: Record<string, Record<string, string>> = {
      "plain ESM": { "index.js": `export async function touch() { ${WRITE} }` },
      "bundled ESM": { "index.js": `import { db } from "./db.js";\nvar t = async () => { ${WRITE} };\nexport { t as touch };` },
      "TypeScript to CommonJS": { "index.js": `"use strict";\nObject.defineProperty(exports, "__esModule", { value: true });\nexports.touch = void 0;\nconst orders_1 = require("./orders");\nObject.defineProperty(exports, "touch", { enumerable: true, get: function () { return orders_1.touch; } });`, "orders.js": `"use strict";\nexports.touch = touch;\nconst deep_1 = require("./deep");\nasync function touch() { await (0, deep_1.inner)(); }`, "deep.js": `exports.inner = async () => { ${WRITE} };` },
      "__exportStar": { "index.js": `"use strict";\nvar __exportStar = function (m, e) {};\n__exportStar(require("./orders"), exports);`, "orders.js": `exports.touch = touch;\nfunction touch() { ${WRITE} }` },
      "esbuild to CommonJS": { "index.js": `var src_exports = {};\n__export(src_exports, {\n  touch: () => touch2\n});\nmodule.exports = __toCommonJS(src_exports);\nasync function touch2() { ${WRITE} }\n0 && (module.exports = { touch });` },
      "module.exports of names": { "index.js": `function touch() { ${WRITE} }\nmodule.exports = { touch, other: 1 };` },
      "module.exports with methods": { "index.js": `module.exports = {\n  look() {},\n  async touch() { ${WRITE} }\n};` },
    };
    for (const [shape, files] of Object.entries(shapes)) expect((await changesOf({ ...calls, ...pkg("@shop/kit", { main: "index.js" }, files) }))["/a"], shape).toBe(said);
  });
  it("finds the file that a server would load, also for a part of a package and one inside another", async () => {
    const exports = { ".": { browser: "./browser.js", import: "./dist/index.mjs", require: "./dist/index.cjs" }, "./parts/*": { default: "./dist/parts/*.js" } };
    const files = { "dist/index.mjs": `export { touch } from "inner";`, "dist/parts/b.js": `export function touchPart() { ${WRITE} }`, "browser.js": "export function touch() {}", "node_modules/inner/package.json": '{ "name": "inner", "main": "lib" }', "node_modules/inner/lib/index.js": `exports.touch = () => { ${WRITE} };` };
    const repository = pkg("@shop/kit", { exports }, files);
    expect((await changesOf({ ...calls, ...repository }))["/a"]).toBe("db.update(stats) in the package inner");
    expect((await changesOf({ ...route(`import { touchPart } from "@shop/kit/parts/b";\n${get("touchPart();")}`), ...repository }))["/a"]).toBe(said);
    expect(await changesOf({ ...route(`import { touchPart } from "@shop/kit/dist/parts/b.js";\n${get("touchPart();")}`), ...repository })).toEqual({});
  });
  it("follows the default, the whole module, and a class by the method that is called", async () => {
    const kit = pkg("@shop/kit", {}, { "index.js": `class Orders { constructor() { this.db = 1; } look() {} async touch() { ${WRITE} } }\nexports.Orders = Orders;\nexports.orders = new Orders();\nexports.touch = async () => { ${WRITE} };\nexports.look = () => 1;` });
    const found = async (imports: string, body: string) => (await changesOf({ ...route(`${imports}\n${get(body)}`), ...kit }))["/a"];
    expect(await found('import * as kit from "@shop/kit";', "kit.touch();")).toBe(said);
    expect(await found('import kit from "@shop/kit";', "kit.touch();")).toBe(said);
    expect(await found('import { orders } from "@shop/kit";', "orders.touch();")).toBe(said);
    expect(await found('import { orders } from "@shop/kit";', "orders.look();")).toBeUndefined();
    expect(await found('import { Orders } from "@shop/kit";', "new Orders().look();")).toBeUndefined();
    expect(await found('import * as kit from "@shop/kit";', "kit.look();")).toBeUndefined();
    // Passed on as a whole, and a whole module that is called.
    const passed = { ...kit, "lib/all.ts": 'export * as kit from "@shop/kit";\nexport * from "./more";', "lib/more.ts": 'import * as other from "@shop/kit";\nexport { other };' };
    for (const name of ["kit", "other"]) expect((await changesOf({ ...route(`import { ${name} } from "@/lib/all";\n${get(`${name}.touch();`)}`), ...passed }))["/a"], name).toBe(said);
    const one = pkg("@shop/kit", {}, { "index.js": 'const run = require("./run");\nexports.touch = () => { run(); };', "run.js": `module.exports = async function () { ${WRITE} };` });
    expect((await changesOf({ ...calls, ...one }))["/a"]).toBe(said);
  });
  it("counts only what leaves the process, and still goes by a name that says it", async () => {
    const kit = (body: string) => pkg("@shop/kit", {}, { "index.js": `export function touch() { ${body} }\nexport function sendReminder() { return fetch("/x", { method: "POST" }); }` });
    for (const body of ["collection.delete(1);", "context.save();", "cancelRender();", "port.sendMessage(1);", "cache.remove(1);"]) expect(await changesOf({ ...calls, ...kit(body) }), body).toEqual({});
    for (const [body, why] of [['fetch(url, { method: "DELETE" });', "a DELETE to another system"], ['run("DELETE FROM orders WHERE id = 1");', "SQL DELETE orders"], ["axios.put(url);", "axios.put"], ["Order.findByIdAndDelete(1);", "Order.findByIdAndDelete"]] as const) expect((await changesOf({ ...calls, ...kit(body) }))["/a"], body).toBe(`${why} in the package @shop/kit`);
    expect((await changesOf({ ...route(`import { sendReminder } from "@shop/kit";\n${get("sendReminder();")}`), ...kit("") }))["/a"]).toBe("sendReminder in app/a/route.ts");
  });
  it("says what it read and what it could not, and leaves database clients to the names of what is called", async () => {
    const minified = { "index.js": `!function(e){e.touch=function(){${WRITE}}}(exports);` };
    const { packages, unread } = await readSource(repo({ ...calls, ...pkg("@shop/kit", {}, minified), ...pkg("knex", {}, { "index.js": `exports.knex = () => { ${WRITE} };` }) }));
    expect(packages).toEqual({ read: ["@shop/kit"], unread: ["@shop/kit"] });
    const big = await readSource(repo({ ...calls, ...pkg("@shop/kit", {}, { "index.js": `export function touch() {}\n//${"x".repeat(1_100_000)}` }) }));
    expect(big.packages).toEqual({ read: [], unread: ["@shop/kit"] });
    expect([unread, big.unread]).toEqual([[], []]);
    expect(await changesOf({ ...route(`import { knex } from "knex";\n${get("knex();")}`), ...pkg("knex", {}, { "index.js": `exports.knex = () => { ${WRITE} };` }) })).toEqual({});
  });
  it("leaves the folder by no package, and comes to an end", async () => {
    const outside = path.join(repo({ "node_modules/@shop/kit/index.js": `export function touch() { ${WRITE} }`, "node_modules/@shop/kit/package.json": "{}" }), "node_modules/@shop/kit");
    const folder = repo({ ...calls, "node_modules/x/package.json": "{}" });
    mkdirSync(path.join(folder, "node_modules/@shop"), { recursive: true });
    symlinkSync(outside, path.join(folder, "node_modules/@shop/kit"), "junction");
    expect((await readSource(folder)).changes).toEqual([]);
    expect(await changesOf({ ...calls, ...pkg("@shop/kit", { main: "../../../lib/secret.js" }, {}), "lib/secret.js": `export function touch() { ${WRITE} }` })).toEqual({});
    expect(await changesOf({ ...calls, ...pkg("@shop/kit", { main: "../other/index.js" }, {}), ...pkg("@shop/other", {}, { "index.js": `export function touch() { ${WRITE} }` }) })).toEqual({});
    const loop = pkg("@shop/kit", {}, { "index.js": 'export { touch } from "./b.js";\nexport * from "./index.js";', "b.js": 'export { touch } from "./index.js";' });
    expect(await changesOf({ ...calls, ...loop })).toEqual({});
  });
  it("can be allowed like any other write, and only for that", async () => {
    const files = { ...calls, ...pkg("@shop/kit", {}, { "index.js": `export function touch() { ${WRITE} }` }) };
    expect(mayAllow(said)).toBe(true);
    expect(mayAllow("SQL DELETE orders in the package @shop/kit")).toBe(false);
    expect((await readSource(repo(files), [{ place: "/a", writes: [said], reason: "Counts views." }])).changes).toEqual([]);
  });
});
