import { describe, expect, it } from "vitest";
import { propose } from "@/lib/runners/nuclei-proposals";

/**
 * The rules may only put a template in a group when all of it is understood. Most of these are taken from real
 * templates that wrote to a target with nothing but a GET, or that an earlier form of the rules let through.
 */
const get = (...path: string[]) => ({ id: "x", info: {}, http: [{ method: "GET", path: path.map((one) => `{{BaseURL}}${one}`), matchers: [] }] });
const raw = (text: string, more: object = {}) => ({ id: "x", info: {}, http: [{ raw: [text], ...more }] });
const groupOf = (template: unknown) => propose(template).group;
const whyNot = (template: unknown) => {
  const proposal = propose(template);
  return proposal.group ? `proposed as ${proposal.group}` : proposal.why;
};

describe("the proposals", () => {
  it("know four plain forms", () => {
    expect(groupOf(get("", "/.git/config", "/wp-content/plugins/woocommerce/readme.txt", "/{{randstr}}"))).toBe("fixed-address");
    expect(groupOf(get("/?author=1", "/index.php?page=about&lang=en"))).toBe("plain-query");
    expect(groupOf(get("/search?q=%3Cscript%3Ealert(document.domain)%3C/script%3E"))).toBe("reflected-text");
    expect(groupOf(get("/download?file=..%252f..%252fetc%252fpasswd"))).toBe("file-reading");
    expect(groupOf(raw("GET /login HTTP/1.1\nHost: {{Hostname}}\nUser-Agent: x\n\n"))).toBe("fixed-address");
  });

  it("take the whole template for what its least plain request is", () => {
    expect(groupOf(get("/readme.txt", "/search?q=%3Csvg/onload=alert(1)%3E"))).toBe("reflected-text");
    expect(groupOf(get("/readme.txt", "/x?file=/etc/passwd;id"))).toBeNull();
    const later = get("/readme.txt");
    later.http.push({ method: "POST", path: ["{{BaseURL}}/"], matchers: [] });
    expect(whyNot(later)).toBe("it sends POST");
    const flow = { ...get("/a"), flow: "http(1) && http(2)" };
    expect(groupOf(flow)).toBe("fixed-address");
    expect(whyNot({ ...flow, flow: "for (let i of iterate(1)) { http(1) }" })).toBe("its flow is a program");
  });

  it("propose nothing for what writes with a GET", () => {
    for (const path of [
      "/cgi-bin/x.sh?ReaderNo=%60cat%20/etc/passwd%20%3E%20test.txt%60",
      "/wp-json/bookit/v1/commerce/stripe/return?stripe=eyJzdHJpcGVfdXNlcl9pZCI6IkFDQ1RfSEFDS0VSIn0",
      "/?postie=get-mail",
      "/git/notifyCommit?url=x&branches=x",
      "/?alg_wc_ev_verify_email=eyJpZCI6MSwiY29kZSI6MH0=",
      "/wp-admin/admin-ajax.php?action=lwp_forgot_password&ID=%3Csvg%20onload=alert(1)%3E",
      "/wp-admin/admin-ajax.php?action=dprv_log_event&message=x",
      "/usces-cart/?acting_return=1",
      "/api/v1/auto_login",
      "/?auto-login=1&user_id=1&token=c4ca4238a0",
      "/autoinstall.php", "/setup/create", "/cron.php", "/%64elete/1", "/%2564elete/1",
    ]) expect(groupOf(get(path)), path).toBeNull();
  });

  it("propose nothing for a command, code, a database statement or another site", () => {
    for (const path of ["/?x=$(id)", "/?x=a|id", "/?x=${7*7}", "/?id=1 union select 1", "/?id=1%20AND%20sleep(5)", "/c.php?strip=printf&host=x", "/?redirect=https://interact.sh", "/proxy/http/oast.me", "//example.com/", "/?u=%2f%2fevil.com", "/?x=a%0d%0aSet-Cookie:a"]) {
      expect(groupOf(get(path)), path).toBeNull();
    }
    expect(groupOf(get("/x?file=../../../../root/.ssh/id_rsa"))).toBeNull();
  });

  it("propose nothing for what they do not understand", () => {
    expect(whyNot(get("/{{token}}"))).toBe("an address holds a value that is filled in while it runs");
    expect(whyNot({ ...get("/"), javascript: [] })).toBe('it uses "javascript"');
    expect(whyNot({ ...get("/"), "self-contained": true })).toBe('it uses "self-contained"');
    const http = (more: object) => ({ id: "x", info: {}, http: [{ method: "GET", path: ["{{BaseURL}}/"], ...more }] });
    expect(whyNot(http({ payloads: { a: ["b"] } }))).toBe('it uses "payloads"');
    expect(whyNot(http({ body: "a=b" }))).toBe("it sends a body");
    expect(whyNot(http({ "a-new-feature": true }))).toBe('it uses "a-new-feature"');
    expect(whyNot(http({ headers: { "X-HTTP-Method-Override": "PUT" } }))).toBe('it sends the header "X-HTTP-Method-Override"');
    expect(whyNot(http({ headers: { "User-Agent": "() { :; }; $(id)" } }))).toBe('its header "User-Agent" is not plain');
    expect(whyNot(http({ path: ["https://elsewhere.example/"] }))).toBe("an address is not below the target's own");
    expect(whyNot(http({ path: ["{{BaseURL}}.elsewhere.example/"] }))).toBe("an address is not below the target's own");
    expect(whyNot(raw("GET / HTTP/1.1\nHost: x\n\n", { unsafe: true }))).toBe("it writes its requests byte by byte");
    expect(whyNot(raw("@timeout: 20s\nGET / HTTP/1.1\nHost: x\n\n"))).toMatch(/could not be read/);
    expect(whyNot(raw("GET / HTTP/1.1\nHost: x\n\nbody"))).toBe("it sends a body");
    for (const broken of [null, "text", [], {}, { http: "x" }, { http: [] }, { http: [null] }, { http: [{ method: "GET" }] }]) expect(groupOf(broken)).toBeNull();
  });
});
