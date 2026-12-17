import { describe, expect, it } from "vitest";
import { IMAGES } from "@/lib/docker/images";
import { NUCLEI_NEVER_TAGS, nucleiChangeCommand, nucleiCommand } from "@/lib/runners/nuclei";
import { NUCLEI_LEFT_OUT, NUCLEI_RAW, NUCLEI_RAW_POSTS } from "@/lib/runners/nuclei-left-out";
import { NUCLEI_QUARANTINED, QUARANTINED_FOR, quarantined } from "@/lib/runners/nuclei-quarantine";
import { everyTemplate } from "@/tests/nuclei-all";

const valueAfter = (args: string[], flag: string) => args[args.indexOf(flag) + 1];
const HELD = [
  "CVE-2019-7256", "CVE-2023-26802", "CVE-2026-4631", "hiboss-rce", "sslvpn-client-rce", "ruijie-nmc-sync-rce",
  "CVE-2019-5127", "CVE-2020-13167", "CVE-2020-15568", "CVE-2021-23394", "CVE-2021-34427", "CVE-2022-25082", "CVE-2024-7120",
  "CVE-2024-11238", "CVE-2025-52970", "CVE-2026-13001", "CVE-2026-39808", "raisecom-rce", "topsec-topacm-rce", "weaver-group-xml-sqli",
];

/** What the image itself makes of this: tests/e2e/phase3f-quarantine.spec.ts. */
describe("the nuclei templates in quarantine", () => {
  it("are these twenty, each with its file, its hash and why", () => {
    expect(NUCLEI_QUARANTINED.map((one) => one.id).sort()).toEqual([...HELD].sort());
    for (const one of NUCLEI_QUARANTINED) {
      expect(one.path, one.id).toMatch(new RegExp(`^/opt/nuclei-templates/http/.+/${one.id}\\.yaml$`));
      expect(one.sha256, one.id).toMatch(/^[0-9a-f]{64}$/);
      expect(one.observed.length, one.id).toBeGreaterThan(40);
      expect(one.reason.length, one.id).toBeGreaterThan(40);
      // Nobody has put one in a class yet, and this list cannot say that somebody has.
      expect(one.reviewed, one.id).toBeNull();
    }
    expect(new Set(NUCLEI_QUARANTINED.map((one) => one.sha256)).size).toBe(20);
  });

  it("were read in the image that is used", () => {
    expect(QUARANTINED_FOR, "read the templates of the new image again").toBe(IMAGES.nuclei.ref);
  });

  it("are excluded by id and by file from every command, on Standard and Deep, raw or not", () => {
    for (const intrusive of [false, true]) {
      for (const raw of [false, true]) {
        const command = nucleiCommand({ urls: ["https://shop.test/"], proxyUrl: "http://egress:8080", intrusive, raw, list: everyTemplate(intrusive, raw) });
        // Twice the same flag could undo the first.
        for (const flag of ["-exclude-id", "-exclude-templates"]) expect(command.filter((arg) => arg === flag)).toHaveLength(1);
        const ids = valueAfter(command, "-exclude-id")?.split(",");
        const files = valueAfter(command, "-exclude-templates")?.split(",");
        for (const one of NUCLEI_QUARANTINED) {
          expect(ids, one.id).toContain(one.id);
          expect(files, one.id).toContain(one.path);
        }
        // What was left out before still is.
        for (const id of [...NUCLEI_LEFT_OUT.map((one) => one.id), ...NUCLEI_RAW_POSTS]) expect(ids).toContain(id);
        expect(command.some((arg) => /^-(include-templates|it|include-tags|itags)$/.test(arg))).toBe(false);
      }
    }
  });

  it("are let out one at a time by the command of the change step, and what is never run is not", () => {
    for (const one of NUCLEI_QUARANTINED) {
      const command = nucleiChangeCommand({ url: "https://shop.test/", proxyUrl: "http://egress:40000", list: "/reviewed/list.txt", template: one });
      const others = NUCLEI_QUARANTINED.filter((other) => other !== one);
      expect(valueAfter(command, "-exclude-templates")?.split(",")).toEqual(others.map((other) => other.path));
      const ids = valueAfter(command, "-exclude-id")?.split(",") ?? [];
      expect(ids).not.toContain(one.id);
      for (const id of [...others.map((other) => other.id), ...NUCLEI_LEFT_OUT.map((cut) => cut.id), "gradio-ssrf"]) expect(ids).toContain(id);
      expect(valueAfter(command, "-exclude-tags")).toBe(NUCLEI_NEVER_TAGS.join(","));
      expect([valueAfter(command, "-templates"), valueAfter(command, "-proxy"), valueAfter(command, "-retries"), valueAfter(command, "-type")]).toEqual(["/reviewed/list.txt", "http://egress:40000", "0", "http"]);
      expect(command).toContain("-no-interactsh");
      expect(command.at(-1)).toBe("https://shop.test/");
    }
  });

  it("rolls the file name itself, once, for the templates whose name nuclei can roll twice", () => {
    const rolled = (id: string) => {
      const command = nucleiChangeCommand({ url: "https://shop.test/", proxyUrl: "x", list: "y", template: { id, path: id } });
      return command.includes("-var") ? valueAfter(command, "-var") : null;
    };
    expect(rolled("raisecom-rce")).toMatch(/^filename=[a-z]{5}$/);
    expect(rolled("CVE-2026-39808")).toMatch(/^filename=[a-z]{8}$/);
    expect(new Set(Array.from({ length: 20 }, () => rolled("CVE-2026-39808"))).size).toBeGreaterThan(1);
    expect(NUCLEI_QUARANTINED.filter((one) => rolled(one.id) !== null).map((one) => one.id).sort()).toEqual(["CVE-2026-39808", "raisecom-rce"]);
  });

  it("gives a raw template that posts the port in writing, like the other raw ones", () => {
    const url = (id: string, path = `/opt/nuclei-templates/http/${id}.yaml`) => nucleiChangeCommand({ url: "https://shop.test/", proxyUrl: "x", list: "y", template: { id, path } }).at(-1);
    expect([url(NUCLEI_RAW_POSTS[0]!), url("raw", NUCLEI_RAW[0]!.path), url("other")]).toEqual(["https://shop.test:443/", "https://shop.test:443/", "https://shop.test/"]);
  });

  it("are not among the files that the raw run names one by one", () => {
    const raw = new Set(NUCLEI_RAW.map((one) => one.path));
    for (const one of NUCLEI_QUARANTINED) expect(raw.has(one.path), one.id).toBe(false);
  });

  it("says which of them a profile would have run", () => {
    expect(quarantined(false).map((one) => one.id)).toEqual(["CVE-2019-7256"]);
    expect(quarantined(true)).toHaveLength(20);
  });
});
