import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { maskSource } from "@/lib/engine/source-changes";
import { readSource } from "@/lib/scan/source-routes";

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
      ["await db.update(orders).set({ paid: now() }).where(eq(orders.id, id));", "db.update"],
      ["await prisma.order.delete({ where: { id } });", "prisma.order.delete"],
      ["await this.db\n    .insert(orders)\n    .values(x);", "db.insert"],
      ["await db.transaction(async (tx) => { await tx.delete(orders); });", "tx.delete"],
      ["await Order.findByIdAndUpdate(id, { seen: true });", "Order.findByIdAndUpdate"],
      ["order.seen = true; await order.save();", "order.save"],
      ["await prisma.$executeRaw`UPDATE orders SET seen = true`;", "prisma.$executeRaw"],
      ["await pool.query('DELETE FROM orders WHERE id = $1', [id]);", "SQL DELETE"],
      ["await sql`update orders set seen = true where id = ${id}`;", "SQL UPDATE"],
      ["await sql`insert into ${orders} (id) values (${id})`;", "SQL INSERT"],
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
    const why = "db.update in lib/orders.ts";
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
    expect(await handler('export { show as GET } from "./show";', { "app/x/show.ts": "export async function show() { await db.delete(orders); }" })).toBe("db.delete in app/x/show.ts");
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
      'export default async function handler(req, res) {\n  if (req.method === "GET") {\n    return res.json({});\n  } else {\n    await db.delete(orders);\n  }\n}',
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
    ]) expect(await api(text), text).toBe("db.delete in pages/api/x.ts");
  });
});

describe("reading the folder", () => {
  it("tells the guard which routes the application chooses first", async () => {
    const changing = "export async function GET() { await db.delete(orders); }";
    const { changes, routes } = await readSource(
      repo({ "app/o/[id]/route.ts": changing, "app/o/list/route.ts": "export async function GET() {}", "app/o/list/more/route.ts": "export async function GET() {}", "app/w/[...slug]/route.ts": changing, "app/w/about/page.tsx": "", "app/w/about/[id]/page.tsx": "", "app/d/[[...slug]]/route.ts": changing, "app/d/page.tsx": "" }),
    );
    expect(changes).toEqual([
      { route: "/d/{slug}", rest: "any", why: "db.delete in app/d/[[...slug]]/route.ts", except: [{ route: "/d" }] },
      { route: "/o/{id}", why: "db.delete in app/o/[id]/route.ts", except: [{ route: "/o/list" }] },
      { route: "/w/{slug}", rest: "some", why: "db.delete in app/w/[...slug]/route.ts", except: [{ route: "/w/about" }, { route: "/w/about/{id}" }] },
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
