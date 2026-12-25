import { describe, expect, it } from "vitest";
import { askAs } from "@/lib/scan/ask";
import type { ToolEnv } from "@/lib/scan/tool-env";
import { DENIED_HEADER, REASON_HEADER } from "@/scanner-images/egress-proxy/proxy";

/** A stand-in for the proxy of a scan: it answers what it is given. */
const envWith = (answer: { status: number; body: string; headers: Record<string, string | string[]> }) =>
  ({ signal: new AbortController().signal, proxy: { ask: async () => answer } }) as unknown as ToolEnv;

describe("one request of our own, and what the proxy said of it", () => {
  it("takes the whole reason of a refusal from the header, where the text of the answer says less", async () => {
    const whole = "not opened: its source changes something ($model->save in frontend/controllers/OrderController.php)";
    const got = await askAs(envWith({ status: 403, body: "Qaphela egress proxy: refused (not opened: its source changes something; the log of the scan says where)", headers: { [DENIED_HEADER]: "denied", [REASON_HEADER]: whole } }), null, "http://app.test/orders/save");
    expect(got.blocked).toBe(whole);
  });

  it("reads the text of the answer of a proxy that sends no such header, and says so when there is neither", async () => {
    const old = await askAs(envWith({ status: 403, body: "Qaphela egress proxy: refused (not opened: it signs out)", headers: { [DENIED_HEADER]: "denied" } }), "alice", "http://app.test/logout");
    expect(old.blocked).toBe("not opened: it signs out");
    const bare = await askAs(envWith({ status: 403, body: "", headers: { [DENIED_HEADER]: "denied" } }), null, "http://app.test/x");
    expect(bare.blocked).toBe("refused by the proxy");
  });

  it("tells an answer of the target from one of the proxy", async () => {
    const page = await askAs(envWith({ status: 200, body: "<p>(hello)</p>", headers: { "content-type": "text/html" } }), null, "http://app.test/");
    expect(page).toEqual({ status: 200, body: "<p>(hello)</p>", contentType: "text/html" });
    const down = await askAs(envWith({ status: 502, body: "", headers: { [DENIED_HEADER]: "unreachable" } }), null, "http://app.test/");
    expect(down.blocked).toBe("the target did not answer");
  });
});
