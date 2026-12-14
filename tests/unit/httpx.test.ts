import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { httpxCommand, parseHttpxOutput } from "@/lib/runners/httpx";

const fixture = readFileSync("tests/fixtures/httpx.jsonl", "utf8");

describe("httpx runner", () => {
  it("parses JSON lines and ignores anything else", () => {
    const results = parseHttpxOutput(fixture);
    expect(results).toHaveLength(2);
    expect(results[1]).toEqual({
      input: "http://localhost:4310/api/health",
      url: "http://localhost:4310/api/health",
      statusCode: 200,
      title: "Health",
      webServer: "nginx",
      technologies: ["Next.js", "React"],
      failed: false,
    });
    expect(results[0]).toMatchObject({ url: "http://example.com/", statusCode: 403, title: null, technologies: [] });
  });

  it("returns nothing for empty output", () => {
    expect(parseHttpxOutput("")).toEqual([]);
  });

  it("builds a command that goes through the proxy and never updates itself", () => {
    const cmd = httpxCommand({ urls: ["http://localhost:3000/", "http://localhost:3000/api"], proxyUrl: "http://egress:8080" });
    expect(cmd).toContain("-json");
    expect(cmd).toContain("-disable-update-check");
    expect(cmd.join(" ")).toContain("-http-proxy http://egress:8080");
    expect(cmd.join(" ")).toContain("-u http://localhost:3000/ -u http://localhost:3000/api");
    expect(httpxCommand({ urls: ["http://x.test/"] })).not.toContain("-http-proxy");
  });
});
