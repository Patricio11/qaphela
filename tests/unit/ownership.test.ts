import http from "node:http";
import type { AddressInfo } from "node:net";
import { describe, expect, it } from "vitest";
import { type ProofDeps, proveOwnership, realProof } from "@/lib/ownership/check";
import { holdsProof, judgeFile, judgeTxt, needsProof, NOT_PROVEN, PROOF_PATH, proofLine, proofNames, proofUrl } from "@/lib/ownership/proof";

/** The proof that a target is the person's own: a file under /.well-known/ or a TXT record, with the line of the target. */

const TOKEN = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const OTHER = "f".repeat(64);
const LINE = proofLine(TOKEN);
const NOW = new Date("2026-12-22T10:00:00Z");
const target = (baseUrl = "https://shop.example/app") => ({ baseUrl, ownershipToken: TOKEN });
const deps = (file: Awaited<ReturnType<ProofDeps["getFile"]>> | Error, txt: Record<string, string[]> = {}, asked: string[] = []): ProofDeps => ({
  async getFile(url) {
    asked.push(url);
    if (file instanceof Error) throw file;
    return file;
  },
  async getTxt(name) {
    asked.push(name);
    return txt[name] ?? [];
  },
});

describe("the line of a target", () => {
  it("is asked for on the origin of the target, whatever folder it lives in", () => {
    expect(proofUrl("https://shop.example:8443/app/v2?x=1")).toBe(`https://shop.example:8443${PROOF_PATH}`);
    expect(LINE).toBe(`qaphela-verification=${TOKEN}`);
  });

  it("counts only alone on a line of its own", () => {
    expect(holdsProof(LINE, TOKEN)).toBe(true);
    expect(holdsProof(`\uFEFF  ${LINE}  \r\n`, TOKEN)).toBe(true);
    expect(holdsProof(`${proofLine(OTHER)}\n${LINE}\n`, TOKEN)).toBe(true);
    expect(holdsProof(`<p>${LINE}</p>`, TOKEN)).toBe(false);
    expect(holdsProof(`you asked for ${LINE}`, TOKEN)).toBe(false);
    expect(holdsProof(proofLine(OTHER), TOKEN)).toBe(false);
    expect(holdsProof(`${LINE}0`, TOKEN)).toBe(false);
    expect(holdsProof(`${" ".repeat(5000)}\n${LINE}`, TOKEN)).toBe(false);
    // A token that is short or empty proves nothing.
    expect(holdsProof(proofLine(""), "")).toBe(false);
    expect(holdsProof(proofLine("abc"), "abc")).toBe(false);
  });

  it("is in a file that answers 200 itself", () => {
    expect(judgeFile({ status: 200, body: `${LINE}\n` }, TOKEN).ok).toBe(true);
    expect(judgeFile({ status: 200, body: "<html>not found</html>" }, TOKEN)).toMatchObject({ ok: false });
    expect(judgeFile({ status: 404, body: LINE }, TOKEN).note).toContain("answered 404");
    // A redirect is never followed: the other address may be somebody else's.
    expect(judgeFile({ status: 302, body: LINE, location: "https://elsewhere.example/" }, TOKEN).note).toContain("sends the request on");
  });

  it("or is a TXT record, whole", () => {
    expect(judgeTxt(["v=spf1 -all", LINE], TOKEN)).toBe(true);
    expect(judgeTxt([`${LINE} and more`], TOKEN)).toBe(false);
    expect(judgeTxt([proofLine(OTHER)], TOKEN)).toBe(false);
    expect(judgeTxt([], TOKEN)).toBe(false);
  });

  it("has records only where the target has a name", () => {
    expect(proofNames("https://Shop.Example./x")).toEqual(["_qaphela.shop.example", "shop.example"]);
    expect(proofNames("http://10.0.0.5:8080/")).toBeNull();
    expect(proofNames("http://[::1]:3000/")).toBeNull();
    expect(proofNames("http://intranet/")).toBeNull();
  });
});

describe("looking for the proof", () => {
  it("finds the file, and asks nothing more", async () => {
    const asked: string[] = [];
    const found = await proveOwnership(target(), NOW, deps({ status: 200, body: LINE }, {}, asked));
    expect(found).toEqual({ ok: true, method: "file", checkedAt: NOW.toISOString(), note: `${PROOF_PATH} holds the line of this target.` });
    expect(asked).toEqual([`https://shop.example${PROOF_PATH}`]);
  });

  it("finds the record where there is no file, under the name of its own or the name itself", async () => {
    const own = await proveOwnership(target(), NOW, deps({ status: 404, body: "" }, { "_qaphela.shop.example": [LINE] }));
    expect(own).toMatchObject({ ok: true, method: "dns" });
    expect(own.note).toContain("_qaphela.shop.example");
    expect(await proveOwnership(target(), NOW, deps(new Error("certificate"), { "shop.example": [LINE] }))).toMatchObject({ ok: true, method: "dns" });
  });

  it("says no, and what was missing, without the token and without what the network said", async () => {
    const none = await proveOwnership(target(), NOW, deps({ status: 200, body: "hello" }, { "shop.example": [proofLine(OTHER)] }));
    expect(none.ok).toBe(false);
    expect(none.method).toBeUndefined();
    expect(none.note).toContain("is not in it");
    expect(none.note).toContain("No TXT record of _qaphela.shop.example or shop.example");
    const failed = await proveOwnership(target(), NOW, deps(new Error(`getaddrinfo ENOTFOUND ${TOKEN}`)));
    expect(failed.ok).toBe(false);
    expect(failed.note).toContain("could not be asked for");
    expect(JSON.stringify([none, failed])).not.toContain(TOKEN);
    expect(JSON.stringify([none, failed])).not.toContain(OTHER);
  });

  it("asks no DNS of an address without a name", async () => {
    const asked: string[] = [];
    const found = await proveOwnership(target("http://10.0.0.5:8080/"), NOW, deps({ status: 404, body: "" }, {}, asked));
    expect(found.ok).toBe(false);
    expect(found.note).toContain("only the file can prove it");
    expect(asked).toEqual([`http://10.0.0.5:8080${PROOF_PATH}`]);
  });
});

describe("the real read of the file", () => {
  it("takes the line from a server, follows no redirect, and reads no more than the start of a long answer", async () => {
    const seen: string[] = [];
    const server = http.createServer((req, res) => {
      seen.push(`${req.method} ${req.url}`);
      if (req.url === PROOF_PATH) res.writeHead(200, { "content-type": "text/plain" }).end(`${LINE}\n`);
      else if (req.url === "/moved") res.writeHead(302, { location: PROOF_PATH }).end();
      else res.writeHead(200).end("x".repeat(200_000));
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    try {
      expect(await proveOwnership({ baseUrl: `${origin}/app`, ownershipToken: TOKEN }, NOW)).toMatchObject({ ok: true, method: "file" });
      expect(await realProof.getFile(`${origin}/moved`)).toMatchObject({ status: 302, location: PROOF_PATH });
      const long = await realProof.getFile(`${origin}/long`);
      expect(long.body.length).toBeLessThanOrEqual(4096);
      expect(seen).toEqual([`GET ${PROOF_PATH}`, "GET /moved", "GET /long"]);
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });
});

describe("of which targets the proof is asked", () => {
  const about = { required: true, local: [], contained: false };
  it("of none while the platform admin has it off", () => {
    expect(needsProof({ baseUrl: "https://shop.example/" }, { ...about, required: false })).toBe(false);
  });

  it("of every target that is not this computer itself, a private address too", () => {
    for (const url of ["https://shop.example/", "http://10.0.0.5/", "http://192.168.1.20:8080/", "http://intranet/", "https://127.evil.example/"]) expect(needsProof({ baseUrl: url }, about), url).toBe(true);
  });

  it("never of this computer, by its own names or by one that its hosts file gives it, nor of a named container", () => {
    for (const url of ["http://localhost:3000/", "http://127.0.0.1:8080/", "http://[::1]:3000/", "http://127.0.0.2/"]) expect(needsProof({ baseUrl: url }, about), url).toBe(false);
    expect(needsProof({ baseUrl: "https://shop.test/" }, { ...about, local: ["shop.test"] })).toBe(false);
    expect(needsProof({ baseUrl: "https://shop.test/" }, { ...about, local: ["other.test"] })).toBe(true);
    expect(needsProof({ baseUrl: "http://shop-test:3000/" }, { ...about, contained: true })).toBe(false);
  });

  it("and a scan that may not start says so in plain words", () => {
    expect(NOT_PROVEN("shop.example", "It answered 404.")).toBe("Blocked: it is not proven that shop.example is yours. It answered 404. The page of the target says what to put where. This platform asks for the proof before every scan.");
  });
});
