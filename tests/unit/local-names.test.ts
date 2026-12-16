import { describe, expect, it } from "vitest";
import { normaliseTestssl } from "@/lib/engine/normalisers/testssl";
import { proxyConfigFor } from "@/lib/scan/egress";
import { hostsFile, localNamesIn, parseHosts } from "@/lib/scan/local-names";
import { isLocalTarget } from "@/lib/writes/permission";

const HOSTS = "\uFEFF# a comment\r\n127.0.0.1\t\t\tshop.test Agent.Shop.Test # 10.0.0.1 not.this\r\n::1 shop.test\r\n#127.0.0.1 off.test\r\n10.0.0.5 lab.test\r\n127.0.0.1 both.test\r\n10.0.0.5 both.test\r\n127.0.0.2 second.test\r\n192.168.0.187 host.docker.internal\r\n\r\n127.0.0.1 localhost\r\n";

describe("a local name", () => {
  it("is read from the hosts file as the system reads it", () => {
    expect(parseHosts(HOSTS).get("shop.test")).toEqual(["127.0.0.1", "::1"]);
    expect([...parseHosts(HOSTS).keys()]).not.toContain("off.test");
    expect([...parseHosts(HOSTS).keys()]).not.toContain("not.this");
    expect(hostsFile("win32", "D:\\Win")).toBe("D:\\Win\\System32\\drivers\\etc\\hosts");
    expect(hostsFile("linux")).toBe("/etc/hosts");
  });
  it("is this computer only when the file says so, whole name by whole name", () => {
    expect(localNamesIn(["shop.test", "AGENT.shop.test"], HOSTS)).toEqual(["shop.test", "AGENT.shop.test"]);
    expect(localNamesIn(["www.shop.test", "hop.test", "example.com", "localhost", "host.docker.internal"], HOSTS)).toEqual([]);
  });
  it("is refused when the file sends it anywhere else, also when only one of two lines does", () => {
    expect(() => localNamesIn(["lab.test"], HOSTS)).toThrow("sends lab.test to 10.0.0.5");
    expect(() => localNamesIn(["both.test"], HOSTS)).toThrow("10.0.0.5");
    expect(() => localNamesIn(["second.test"], HOSTS)).toThrow("127.0.0.2");
  });
  it("goes to the Docker host, and no other name does", () => {
    const scope = { origins: [{ host: "shop.test", port: 443 }, { host: "api.example.com", port: 443 }], pathPrefixes: ["/"] };
    expect(proxyConfigFor(scope, false, ["shop.test"]).hostMap).toEqual({ "shop.test": "host.docker.internal" });
    expect(proxyConfigFor(scope).hostMap).toEqual({});
  });
  it("cannot be disposable: such a name may be changed to another computer after it was confirmed", () => {
    expect(isLocalTarget({ baseUrl: "https://shop.test", scope: { origins: [{ host: "shop.test", port: 443 }], pathPrefixes: ["/"] } })).toBe(false);
  });
  it("has its own certificate taken as normal, as localhost has", () => {
    const entry = { id: "cert_chain_of_trust", ip: "", port: "443", severity: "CRITICAL", finding: "self signed", cve: null, cwe: null };
    expect(normaliseTestssl([entry], { host: "shop.test", port: 443, local: true })[0]?.severity).toBe("info");
    expect(normaliseTestssl([entry], { host: "shop.test", port: 443 })[0]?.severity).not.toBe("info");
  });
});
