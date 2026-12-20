import { describe, expect, it } from "vitest";
import { correlate, SOURCE_RULE_TOOLS, type Weakness } from "@/lib/engine/correlate";
import { nextRoutes } from "@/lib/engine/routes";

const inFile = (id: string, file: string, cwe: string | null = "CWE-89", lastSeenAt = 1): Weakness => ({ id, location: { kind: "file", value: file, line: 5 }, cwe, lastSeenAt });
const at = (id: string, url: string, cwe: string | null = "CWE-89", lastSeenAt = 1): Weakness => ({ id, location: { kind: "url", value: url, method: "GET" }, cwe, lastSeenAt });
/** The inventory of a small Next.js app, read the way a scan reads it. */
const ROUTES = nextRoutes([
  { path: "app/products/route.js", text: "export async function GET() {}" },
  { path: "app/orders/[id]/route.js", text: "export async function GET() {}" },
  { path: "app/files/[...path]/route.js", text: "export async function GET() {}" },
]);

describe("a mistake in the source and the same mistake on the running target", () => {
  it("are joined when the file serves the route of the address and both name the same CWE", () => {
    expect(correlate([inFile("s", "app/products/route.js")], [at("r", "http://shop.test/products?category=tea")], ROUTES)).toEqual([
      { sourceId: "s", runningId: "r", route: "/products", file: "app/products/route.js", about: "the code of the route /products, which is in app/products/route.js" },
    ]);
    // A part of the address that the route takes as a parameter.
    expect(correlate([inFile("s", "app/orders/[id]/route.js")], [at("r", "http://shop.test/orders/41")], ROUTES)).toMatchObject([{ route: "/orders/{id}" }]);
    // The file as Windows writes it.
    expect(correlate([inFile("s", "app\\products\\route.js")], [at("r", "http://shop.test/products")], ROUTES)).toHaveLength(1);
  });

  it("are not joined by anything less", () => {
    const source = [inFile("s", "app/products/route.js")];
    // Another address, another weakness, a file that serves no route, or no route inventory at all.
    expect(correlate(source, [at("r", "http://shop.test/item?id=1")], ROUTES)).toEqual([]);
    expect(correlate(source, [at("r", "http://shop.test/products/extra")], ROUTES)).toEqual([]);
    expect(correlate(source, [at("r", "http://shop.test/products", "CWE-79")], ROUTES)).toEqual([]);
    expect(correlate([inFile("s", "lib/report.js")], [at("r", "http://shop.test/products")], ROUTES)).toEqual([]);
    expect(correlate(source, [at("r", "http://shop.test/products")], [])).toEqual([]);
    // No CWE on either side: nothing says that they are one weakness.
    expect(correlate([inFile("s", "app/products/route.js", null)], [at("r", "http://shop.test/products", null)], ROUTES)).toEqual([]);
    expect(correlate(source, [at("r", "http://shop.test/products", null)], ROUTES)).toEqual([]);
    // A finding that is not at an address, and an address that cannot be read.
    expect(correlate(source, [inFile("r", "app/products/route.js")], ROUTES)).toEqual([]);
    expect(correlate(source, [at("r", "not an address")], ROUTES)).toEqual([]);
  });

  it("a route that takes any number of parts is left out: its template does not say which address is its own", () => {
    expect(ROUTES.find((route) => route.file === "app/files/[...path]/route.js")?.rest).toBe("some");
    expect(correlate([inFile("s", "app/files/[...path]/route.js", "CWE-22")], [at("r", "http://shop.test/files/a/b", "CWE-22")], ROUTES)).toEqual([]);
  });

  it("a source finding never goes behind one that was seen less lately, which may be repaired", () => {
    expect(correlate([inFile("s", "app/products/route.js", "CWE-89", 5)], [at("r", "http://shop.test/products", "CWE-89", 4)], ROUTES)).toEqual([]);
    expect(correlate([inFile("s", "app/products/route.js", "CWE-89", 4)], [at("r", "http://shop.test/products", "CWE-89", 5)], ROUTES)).toHaveLength(1);
  });

  it("one file can stand behind every finding of its route, and two files each behind their own", () => {
    const pairs = correlate([inFile("a", "app/products/route.js"), inFile("b", "app/orders/[id]/route.js")], [at("r1", "http://shop.test/products?category=tea"), at("r2", "http://shop.test/products?category=x"), at("r3", "http://shop.test/orders/7")], ROUTES);
    expect(pairs.map((pair) => `${pair.sourceId}>${pair.runningId}`)).toEqual(["a>r1", "a>r2", "b>r3"]);
  });

  it("only the source rules are read as code of a route: a package or a secret is about no route", () => {
    expect(SOURCE_RULE_TOOLS).toEqual(["opengrep", "routes"]);
  });
});
