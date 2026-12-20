import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { addressesGiven, addressesNamed, addressLine, gitFolderOf, hashIn, headOf, judgeSource, looksLikeObject, MOST_ADDRESSES, names, objectPath, packedHash, whatWouldProve } from "@/lib/engine/link-tests";
import { addressAt, declaredBy, roleAt, scriptAt, sessionCookieGives, sessionIn, SOURCE } from "@/lib/engine/path-facts";
import { joinFindings, pathsOf, type Reported } from "@/lib/engine/paths";
import { FACT_KINDS, type Facts, type FindingLocation } from "@/lib/engine/types";
import { commitInSource } from "@/lib/scan/source-commit";

const ORIGIN = "http://shop.test";
const at = (pathname: string): FindingLocation => ({ kind: "url", value: `${ORIGIN}${pathname}`, method: "GET" });
const HASH = "0123456789abcdef0123456789abcdef01234567";

const finding = (id: string, said: { reader?: string | null; facts: Facts }[], more: Partial<Reported> = {}): Reported => ({ id, verified: true, scanId: "s1", said: said.map((one) => ({ reader: one.reader ?? null, facts: one.facts })), ...more });
const only = (findings: Reported[]) => {
  const links = joinFindings(findings);
  expect(links).toHaveLength(1);
  return links[0] as (typeof links)[number];
};

describe("what the rules declare for the three new kinds", () => {
  it("a .git folder that is handed out gives the source, and a key in a file of the source needs it", () => {
    for (const rule of ["config:git-folder", "zap:40035", "nuclei:git-config"]) expect(declaredBy(rule, at("/.git/config")), rule).toEqual({ gives: [SOURCE] });
    // The same rules somewhere that is no .git folder say nothing.
    expect(declaredBy("zap:40035", at("/.env"))).toBeUndefined();
    expect(declaredBy("nuclei:git-config", at("/.gitignore"))).toBeUndefined();
    expect(declaredBy("gitleaks:stripe-access-token", { kind: "file", value: "config/payment.php", line: 3 })).toEqual({ needs: [SOURCE] });
    // A key in a script that the site sends to every browser needs nothing.
    expect(declaredBy("gitleaks:stripe-access-token", at("/assets/app.js"))).toBeUndefined();
    expect(declaredBy("trivy:CVE-2021-1", { kind: "package", value: "lodash" })).toBeUndefined();
  });

  it("a finding of the API test needs its own address, without the query", () => {
    expect(declaredBy("schemathesis:500", { kind: "url", value: `${ORIGIN}/api/orders/7?x=1`, method: "GET" })).toEqual({ needs: [{ kind: "address", value: `${ORIGIN}/api/orders/7`, of: "/api/orders/7" }] });
    expect(addressAt({ kind: "file", value: "a.php" })).toBeNull();
    expect(declaredBy("zap:10021", at("/api/orders/7"))).toBeUndefined();
  });

  it("the cookie of the session gives the session and being signed in, and every kind is in the list", () => {
    expect(sessionCookieGives(ORIGIN, "sid")).toEqual({ needs: [scriptAt(ORIGIN)], gives: [sessionIn(ORIGIN, "sid"), roleAt(ORIGIN)] });
    expect(sessionCookieGives(ORIGIN, "")).toBeUndefined();
    expect([...FACT_KINDS]).toEqual(["identifier", "script", "session", "role", "source", "address"]);
    for (const kind of FACT_KINDS) for (const state of ["supported", "unproven"] as const) expect(whatWouldProve(kind, state), kind).toMatch(/\.$/);
    for (const kind of FACT_KINDS) expect(whatWouldProve(kind, "proven")).toBeNull();
  });
});

describe("a link through being signed in", () => {
  const forged = finding("a-forged", [{ reader: "alice", facts: { gives: [roleAt(ORIGIN)] } }]);
  const cookie = finding("b-cookie", [{ reader: "alice", facts: sessionCookieGives(ORIGIN, "sid") as Facts }]);
  const record = (more: Partial<Reported> = {}) => finding("c-record", [{ reader: "bob", facts: { needs: [{ kind: "identifier", value: "locker-12345678" }, roleAt(ORIGIN)] } }], more);

  it("a made-up session leads to a record that only somebody signed in saw: supported, and never proven", () => {
    const link = only([forged, record()]);
    expect(link).toMatchObject({ fromId: "a-forged", toId: "c-record", state: "supported" });
    expect(link.about).toBe("Whoever makes up a session is signed in at http://shop.test, and the next finding was seen only by somebody who was signed in (bob). Both findings are verified. No check used such a session at the next finding, so that the one opens the other was not seen.");
  });

  it("the cookie of the session says so in its own words", () => {
    expect(only([cookie, record()]).about).toMatch(/^The cookie sid holds a signed-in session of http:\/\/shop\.test, and the next finding was seen only by somebody who was signed in \(bob\)\. Both findings are verified\./);
  });

  it("what a visitor saw too needs no session, so nothing is joined", () => {
    expect(joinFindings([forged, record({ visitor: true })])).toEqual([]);
    // Another site's session is not this one's.
    expect(joinFindings([finding("a-forged", [{ facts: { gives: [roleAt("http://other.test")] } }]), record()])).toEqual([]);
  });

  it("not verified, or not seen again: not proven, with the reason", () => {
    expect(only([forged, record({ verified: false })])).toMatchObject({ state: "unproven", about: expect.stringContaining("The second finding is not verified, so this is a possibility and no more.") });
    expect(only([{ ...forged, gone: true }, record()])).toMatchObject({ state: "unproven", about: expect.stringContaining("did not see the first finding again, so this path may be closed") });
  });

  it("a script, the cookie it reads, and the record that the session opens: one path of three steps", () => {
    const script = finding("a-script", [{ facts: { gives: [scriptAt(ORIGIN)], shown: [sessionIn(ORIGIN, "sid")] } }]);
    const links = joinFindings([script, cookie, record()]);
    expect(links.map((link) => [link.fromId, link.toId, link.state])).toEqual([
      ["a-script", "b-cookie", "proven"],
      ["b-cookie", "c-record", "supported"],
    ]);
    expect(pathsOf(links).map((one) => one.steps)).toEqual([["a-script", "b-cookie", "c-record"]]);
  });
});

describe("a link through the source", () => {
  const folder = (facts: Facts = { gives: [SOURCE] }, more: Partial<Reported> = {}) => finding("a-folder", [{ facts }], more);
  const key = (more: Partial<Reported> = {}) => finding("b-key", [{ facts: { needs: [SOURCE] } }], { verified: false, ...more });
  const seen: Facts = { gives: [SOURCE], shown: [SOURCE] };

  it("seen and the key not verified: supported, and the sentence says which half is missing", () => {
    const link = only([folder(seen, { verified: false }), key()]);
    expect(link.state).toBe("supported");
    expect(link.about).toBe(
      "The .git folder that the site hands out is a copy of its source, and the next finding is in the source that was scanned. The repository that the site hands out holds a commit of the source that was scanned, and one of its objects was fetched, in one scan. The next finding itself is not verified: no second method looked at it.",
    );
  });

  it("seen and the key verified: proven", () => {
    expect(only([folder(seen), key({ verified: true })])).toMatchObject({ state: "proven", about: expect.stringContaining("in one scan. The next finding is verified.") });
  });

  it("not seen: supported only when both are verified, and seen by another scan is not seen", () => {
    expect(only([folder(), key({ verified: true })])).toMatchObject({ state: "supported", about: expect.stringContaining("Both findings are verified. That the repository that is handed out is the source that was scanned was not shown.") });
    expect(only([folder(), key()])).toMatchObject({ state: "unproven", about: expect.stringContaining("was not shown, and the next finding is not verified.") });
    expect(only([folder({ gives: [SOURCE] }, { verified: false }), key({ verified: true })])).toMatchObject({ state: "unproven", about: expect.stringContaining("The first finding is not verified") });
    expect(only([folder(seen), key({ verified: true, scanId: "s2" })])).toMatchObject({ state: "supported", about: expect.stringContaining("was not shown: the two were not seen by the same scan.") });
    expect(only([folder(seen), key({ gone: true })]).state).toBe("unproven");
  });
});

describe("a link through an address that only a specification names", () => {
  const address = addressAt(at("/api/orders/7")) as NonNullable<ReturnType<typeof addressAt>>;
  const spec = (more: Partial<Reported> = {}) => finding("a-spec", [{ facts: { gives: [address] } }], more);
  const fault = (more: Partial<Reported> = {}) => finding("b-fault", [{ facts: { needs: [address] } }], { verified: false, ...more });

  it("read in the same scan: supported while the fault itself is not verified, proven when it is", () => {
    const link = only([spec(), fault()]);
    expect(link.state).toBe("supported");
    expect(link.about).toBe(
      "The specification that the site hands out names /api/orders/7, where the next finding is, and no page of the site leads there. The file was read in the scan that found the next finding, and the scan knew the address from nowhere else. The next finding itself is not verified: no second method looked at it.",
    );
    expect(only([spec(), fault({ verified: true })]).state).toBe("proven");
  });

  it("another scan, or another address: not joined as seen", () => {
    expect(only([spec(), fault({ scanId: "s2" })])).toMatchObject({ state: "unproven", about: expect.stringContaining("The two were not seen by the same scan, and the next finding is not verified.") });
    const other = addressAt(at("/api/orders/8")) as typeof address;
    expect(joinFindings([spec(), finding("b-fault", [{ facts: { needs: [other] } }])])).toEqual([]);
  });
});

describe("the test of a link to the source", () => {
  it("reads what a repository says of itself", () => {
    expect(gitFolderOf(`${ORIGIN}/app/.git/config`)).toBe(`${ORIGIN}/app/.git/`);
    expect(gitFolderOf(`${ORIGIN}/.git/HEAD?x=1`)).toBe(`${ORIGIN}/.git/`);
    expect(gitFolderOf(`${ORIGIN}/.gitignore`)).toBeNull();
    expect(gitFolderOf("not an address")).toBeNull();
    expect(headOf("ref: refs/heads/main\n")).toEqual({ ref: "refs/heads/main" });
    expect(headOf(`${HASH}\n`)).toEqual({ hash: HASH });
    for (const not of ["<html>ref: refs/heads/main</html>", "ref: refs/../../etc/passwd", "ref: http://other.test/x", ""]) expect(headOf(not), not).toBeNull();
    expect(hashIn(` ${HASH}\n`)).toBe(HASH);
    expect(hashIn("<html>")).toBeNull();
    expect(packedHash(`# pack-refs with: peeled\n${HASH} refs/heads/main\n${"f".repeat(40)} refs/tags/v1\n`, "refs/heads/main")).toBe(HASH);
    expect(packedHash("nothing", "refs/heads/main")).toBeNull();
    expect(objectPath(HASH)).toBe(`objects/01/${HASH.slice(2)}`);
  });

  it("an object is a compressed file, and a page of words is not", () => {
    // The proxy keeps no text of an answer that does not call itself text.
    expect(looksLikeObject({ status: 200, body: "", contentType: "application/octet-stream" })).toBe(true);
    // A server that calls everything text: the compressed file arrives as text.
    expect(looksLikeObject({ status: 200, body: "x\u0001\u2022binary", contentType: "text/plain" })).toBe(true);
    expect(looksLikeObject({ status: 200, body: "x\u0001binary", contentType: "" })).toBe(true);
    expect(looksLikeObject({ status: 200, body: "", contentType: "text/plain" })).toBe(false);
    expect(looksLikeObject({ status: 200, body: "", contentType: "" })).toBe(false);
    expect(looksLikeObject({ status: 404, body: "x", contentType: "" })).toBe(false);
    expect(looksLikeObject({ status: 200, body: "<html>Not found</html>", contentType: "text/html" })).toBe(false);
    expect(looksLikeObject({ status: 200, body: "xylophone", contentType: "text/html" })).toBe(false);
  });

  it("shown only when the commit is in the source and an object came back, and only then is anything declared", () => {
    const base = { folder: `${ORIGIN}/.git/` };
    const shown = judgeSource({ ...base, hash: HASH, inSource: true, object: true, control: true });
    expect(shown).toMatchObject({ shown: true, facts: { gives: [SOURCE], shown: [SOURCE] } });
    expect(shown.reason).toBe("The link to the source was tested and shown: the repository that the site hands out is at commit 0123456, which is a commit of the source that was scanned, and the object of that commit was fetched.");
    // Seven characters of the commit, as a person writes one, and nothing of the object.
    expect([shown.reason, ...shown.evidence].join("\n")).not.toContain(HASH);
    for (const [seen, words] of [
      [{ ...base, hash: null, why: "the folder did not say which commit it is at", inSource: null, object: null }, "could not be told: the folder did not say which commit it is at."],
      [{ ...base, hash: HASH, inSource: null, object: null }, "could not be told: the source that was scanned has no repository of its own to compare with."],
      [{ ...base, hash: HASH, inSource: false, object: null }, "not shown: commit 0123456 is not in the source that was scanned."],
      [{ ...base, hash: HASH, inSource: true, object: false }, "its object did not come back. The objects may be packed, which this step does not read."],
      [{ ...base, hash: HASH, inSource: true, object: true, control: false }, "could not be told: commit 0123456 is in the source that was scanned, but the site answers in the same way for an object that cannot exist."],
      [{ ...base, hash: HASH, inSource: true, object: true }, "the site answers in the same way for an object that cannot exist."],
    ] as const) {
      const judged = judgeSource(seen);
      expect(judged.reason).toContain(words);
      expect(judged.shown).toBe(false);
      expect(judged.facts).toBeUndefined();
    }
  });

  describe("looking for a commit in the files of a repository", () => {
    const root = mkdtempSync(path.join(tmpdir(), "qaphela-commit-"));
    afterAll(() => rmSync(root, { recursive: true, force: true }));
    const repo = (name: string, files: Record<string, string>) => {
      const folder = path.join(root, name);
      for (const [file, text] of Object.entries(files)) {
        mkdirSync(path.dirname(path.join(folder, file)), { recursive: true });
        writeFileSync(path.join(folder, file), text);
      }
      mkdirSync(folder, { recursive: true });
      return folder;
    };

    it("by its object, by a branch, by the packed list and by the log, and not otherwise", async () => {
      expect(await commitInSource(repo("loose", { [`.git/objects/01/${HASH.slice(2)}`]: "x" }), HASH)).toBe(true);
      expect(await commitInSource(repo("branch", { ".git/refs/heads/feature/one": `${HASH}\n` }), HASH)).toBe(true);
      expect(await commitInSource(repo("packed", { ".git/packed-refs": `${HASH} refs/heads/main\n` }), HASH)).toBe(true);
      expect(await commitInSource(repo("log", { ".git/logs/HEAD": `${"0".repeat(40)} ${HASH} A <a@b> 1 +0000\tcommit\n` }), HASH)).toBe(true);
      expect(await commitInSource(repo("other", { ".git/refs/heads/main": `${"a".repeat(40)}\n` }), HASH)).toBe(false);
      // A folder without a repository: nothing to compare with.
      expect(await commitInSource(repo("plain", { "index.php": "<?php" }), HASH)).toBeNull();
      expect(await commitInSource(repo("loose", {}), "../../etc/passwd")).toBe(false);
    });
  });
});

describe("the test of a link to an address", () => {
  const spec = JSON.stringify({ openapi: "3.0.0", servers: [{ url: "/api" }], paths: { "/orders/{id}": { get: {} }, "/health": { get: {} }, "/orders": { get: {} } } });

  it("reads the addresses a specification names, under its base", () => {
    expect(addressesNamed(spec, ORIGIN)).toEqual(["/api/health", "/api/orders", "/api/orders/{id}"]);
    expect(addressesNamed(JSON.stringify({ swagger: "2.0", basePath: "/v2", paths: { "/pets": {} } }), ORIGIN)).toEqual(["/v2/pets"]);
    expect(addressesNamed("openapi: 3.0.0\npaths:\n  /orders: {}\n", ORIGIN)).toBeNull();
    expect(addressesNamed("<html>", ORIGIN)).toBeNull();
  });

  it("a part in braces stands for any one part, and for nothing else", () => {
    expect(names("/api/orders/{id}", "/api/orders/7")).toBe(true);
    expect(names("/api/orders/{id}", "/api/orders/7/")).toBe(true);
    expect(names("/api/orders/{id}", "/api/orders")).toBe(false);
    expect(names("/api/orders/{id}", "/api/orders/7/items")).toBe(false);
    expect(names("/api/orders", "/api/Orders")).toBe(false);
  });

  it("gives only the addresses where the scan found something and that the crawl did not reach", () => {
    const patterns = addressesNamed(spec, ORIGIN) ?? [];
    const found = [at("/api/orders/7?x=1"), at("/api/health"), at("/about"), { kind: "url" as const, value: "http://other.test/api/orders/9" }, { kind: "file" as const, value: "a.php" }];
    const given = addressesGiven(patterns, ORIGIN, found, [`${ORIGIN}/api/health`, `${ORIGIN}/`, "not an address"]);
    expect(given).toEqual([{ kind: "address", value: `${ORIGIN}/api/orders/7`, of: "/api/orders/7" }]);
    expect(addressLine(patterns, given)).toBe("Read for the addresses it names, for attack paths: 3. This scan found something at /api/orders/7, and no page of the site leads there.");
    expect(addressLine(patterns, [])).toContain("None of them is an address where this scan found something");
    expect(addressLine(null, [])).toContain("the file is not JSON");
    const many = Array.from({ length: MOST_ADDRESSES + 5 }, (_, n) => at(`/api/orders/${n}`));
    expect(addressesGiven(patterns, ORIGIN, many, [])).toHaveLength(MOST_ADDRESSES);
  });
});
