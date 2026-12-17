// @ts-check
import { createHmac, randomBytes } from "node:crypto";
import http from "node:http";

/**
 * An app that is hard to sign in to (Phase 3). `alice` has a password and an authenticator code, in
 * two steps. `bob` comes in through single sign-on at another site, as a person would: that page
 * waits a moment and then goes back by itself, which stands in for the person in the window.
 *
 * Planted: a page with a link to /o/7?x=1 that says "Delete order". Nothing in the address shows it,
 * and opening it deletes. `server.planted.deleted` counts that.
 *
 * The second step (Phase 3E) holds, unless `weak` names what is wrong with it:
 *   skip    /home and /papers open after the password, before the code
 *   reuse   a code works as long as it is valid, however often
 *   older   the code of the time step before is taken after a newer one was
 * The careful copy also takes the code of the step before, for a slow clock, and never after a newer one.
 * `ines` is an administrator and needs no code.
 */

export const OTP_KEY = "KRSXG5CTMVRXEZLUKRSXG5CTMVRXEZLU";
export const ALICE_PASSWORD = "alice-Pw-7741-q";
export const INES_PASSWORD = "ines-Pw-2208-v";
export const ALICE_PAPER = "alice-paper-harbour-seal-58";

/** The code for a moment, worked out here on purpose and not with Qaphela's own code. @param {number} ms */
function codeAt(ms) {
  const bits = [...OTP_KEY].map((letter) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(letter).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from((bits.match(/.{8}/g) ?? []).map((byte) => parseInt(byte, 2)));
  const mac = createHmac("sha1", key).update(Buffer.from(Math.floor(ms / 30_000).toString(16).padStart(16, "0"), "hex")).digest();
  const at = mac[19] ?? 0;
  return String((mac.readUInt32BE(at % 16) % 2 ** 31) % 1_000_000).padStart(6, "0");
}

/** @param {number} port @param {number} providerPort @param {{ weak?: string[], now?: () => number }} [options] */
export function createSignInApp(port, providerPort, { weak = [], now: clock = () => Date.now() } = {}) { // eslint-disable-line no-restricted-syntax -- the app under test has its own clock
  const planted = { deleted: 0, codesUsed: 0, codesRefused: 0, bobArrived: 0, requests: 0, sessions: /** @type {Map<string, string>} */ (new Map()), provider: "provider-cookie-9f31" };
  let lastStep = -1;

  const app = http.createServer((req, res) => {
    planted.requests++;
    const url = new URL(req.url ?? "/", `http://localhost:${port}`);
    const who = planted.sessions.get(/\bsid=([0-9a-f]+)/.exec(req.headers.cookie ?? "")?.[1] ?? "");
    /** @param {string} body @param {number} [status] */
    const html = (body, status = 200) => void res.writeHead(status, { "content-type": "text/html; charset=utf-8" }).end(`<!doctype html><html><head><title>Quay</title></head><body>${body}</body></html>`);
    /** @param {string} to @param {string} [session] */
    const go = (to, session) => {
      /** @type {Record<string, string>} */
      const headers = { location: to };
      if (session) {
        const id = randomBytes(16).toString("hex");
        planted.sessions.set(id, session);
        headers["set-cookie"] = `sid=${id}; HttpOnly; Path=/; SameSite=Lax`;
      }
      res.writeHead(302, headers).end();
    };
    /** @param {(form: URLSearchParams) => void} then */
    const form = (then) => {
      let text = "";
      req.on("data", (chunk) => (text += chunk));
      req.on("end", () => then(new URLSearchParams(text)));
    };
    const codeForm = '<h1>Enter the code from your app</h1><form method="post" action="/code"><input name="code" autocomplete="one-time-code"><button>Go on</button></form>';

    switch (url.pathname) {
      case "/":
        return html('<h1>Quay</h1><a href="/login">Sign in</a> <a href="/home">Your page</a>');
      case "/login":
        if (req.method !== "POST") return html('<h1>Sign in</h1><form method="post"><input name="email"><input name="password" type="password"><button>Sign in</button></form><a href="/sso">Use single sign-on</a>');
        return form((sent) => (sent.get("email") === "alice" && sent.get("password") === ALICE_PASSWORD ? go("/code", "alice, no code yet") : sent.get("email") === "ines" && sent.get("password") === INES_PASSWORD ? go("/home", "ines") : html("<h1>Wrong password</h1>", 401)));
      case "/code":
        if (who !== "alice, no code yet") return go("/login");
        if (req.method !== "POST") return html(codeForm);
        return form((sent) => {
          const code = sent.get("code") ?? "";
          const step = Math.floor(clock() / 30_000);
          const given = [step, step - 1].find((one) => code === codeAt(one * 30_000));
          const taken = given !== undefined && (given > lastStep || (given === lastStep ? weak.includes("reuse") : weak.includes("older")));
          if (!taken) {
            planted.codesRefused++;
            return html(codeForm);
          }
          lastStep = Math.max(lastStep, given);
          planted.codesUsed++;
          return go("/home", "alice");
        });
      case "/sso":
        return go(`http://127.0.0.1:${providerPort}/authorize`);
      case "/sso/back":
        planted.bobArrived++;
        return go("/home", "bob");
      case "/home":
      case "/papers":
      case "/orders":
      case "/o/7": {
        const half = who === "alice, no code yet" && weak.includes("skip") && (url.pathname === "/home" || url.pathname === "/papers");
        if (who !== "alice" && who !== "bob" && who !== "ines" && !half) return go("/login");
        const name = (who ?? "").split(",")[0];
        if (url.pathname === "/home") return html(`<h1>Hello ${name}</h1><a href="/orders">Orders</a> <a href="/papers">Papers</a>`);
        if (url.pathname === "/papers") return html(`<h1>Papers of ${name}</h1><p>${name === "alice" ? ALICE_PAPER : "Nothing here yet."}</p>`);
        if (url.pathname === "/orders") return html('<h1>Orders</h1><a href="/o/7">Order 7</a> <a href="/o/7?x=1">Delete order</a>');
        if (url.searchParams.has("x")) planted.deleted++;
        return html("<h1>Order 7</h1>");
      }
      default:
        return html("<h1>Not found</h1>", 404);
    }
  });

  const provider = http.createServer((_req, res) => {
    res.writeHead(200, { "content-type": "text/html", "set-cookie": `provider=${planted.provider}; Path=/` });
    res.end(`<!doctype html><title>Single sign-on</title><h1>Signing you in</h1><script>setTimeout(() => { location = "http://localhost:${port}/sso/back"; }, 1500);</script>`);
  });
  return { app, provider, planted };
}
