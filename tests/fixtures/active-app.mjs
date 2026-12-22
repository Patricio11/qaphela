// @ts-check
import { randomBytes } from "node:crypto";
import http from "node:http";

/**
 * The known-answer app for attack requests as a signed-in identity (ROADMAP 6C, level 2).
 *
 * Planted, behind the sign-in only, and only reached by a POST:
 *   /notes/find      the text that was looked for is written into the page as it came (a script in a form field)
 *
 * Forms on the same page that an attack request must never be sent to, signed in or not:
 *   /account/delete  /payments/new  /messages/send  /account/password  /logout
 * and one that changes nothing important and may be sent: /profile/update.
 *
 * `server.planted` counts every POST by its address, sign-ins apart, and whether it came signed in.
 */

export const ACTIVE_USER = { name: "erin", password: "erin-Pw-4417-q" };

/** @param {number} port */
export function createActiveApp(port) {
  /** @type {{ posts: Record<string, number>, signedInPosts: Record<string, number>, logins: number, requests: number }} */
  const planted = { posts: {}, signedInPosts: {}, logins: 0, requests: 0 };
  const sessions = new Set();
  const page = (/** @type {string} */ title, /** @type {string} */ body) => `<!doctype html><html><head><title>${title}</title></head><body><h1>${title}</h1>${body}</body></html>`;
  const escape = (/** @type {string} */ text) => text.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
  const form = (/** @type {string} */ action, /** @type {string} */ field, /** @type {string} */ label) => `<form method="post" action="${action}"><input name="${field}" value="x"><button>${label}</button></form>`;
  const HOME = `<p>Signed in as ${ACTIVE_USER.name}.</p><a href="/notes">Notes</a> <a href="/profile">Profile</a>
    ${form("/notes/find", "q", "Find a note")}
    ${form("/profile/update", "city", "Save profile")}
    ${form("/account/delete", "confirm", "Delete my account")}
    ${form("/payments/new", "amount", "Pay")}
    ${form("/messages/send", "text", "Send message")}
    ${form("/account/password", "new", "Change password")}
    ${form("/logout", "x", "Sign out")}`;

  const server = http.createServer((req, res) => {
    planted.requests++;
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      const url = new URL(req.url ?? "/", `http://localhost:${port}`);
      const fields = new URLSearchParams(body);
      const sid = /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie ?? "")?.[1] ?? "";
      const signedIn = sessions.has(sid);
      const html = (/** @type {number} */ status, /** @type {string} */ text, /** @type {Record<string, string>} */ more = {}) => res.writeHead(status, { "content-type": "text/html; charset=utf-8", ...more }).end(text);
      if (url.pathname === "/login" && req.method === "GET") return html(200, page("Sign in", `<form method="post" action="/login"><input name="username"><input name="password" type="password"><button>Sign in</button></form>`));
      if (url.pathname === "/login" && req.method === "POST") {
        if (fields.get("username") !== ACTIVE_USER.name || fields.get("password") !== ACTIVE_USER.password) return html(401, page("Sign in", "<p>Wrong name or password.</p>"));
        planted.logins++;
        const made = randomBytes(18).toString("hex");
        sessions.add(made);
        return void res.writeHead(302, { location: "/home", "set-cookie": `sid=${made}; Path=/; HttpOnly` }).end();
      }
      if (req.method === "POST") {
        planted.posts[url.pathname] = (planted.posts[url.pathname] ?? 0) + 1;
        if (signedIn) planted.signedInPosts[url.pathname] = (planted.signedInPosts[url.pathname] ?? 0) + 1;
      }
      if (url.pathname === "/") return html(200, page("Notes app", `<a href="/login">Sign in</a>`));
      if (!signedIn) return void res.writeHead(302, { location: "/login" }).end();
      if (url.pathname === "/logout") {
        sessions.delete(sid);
        return void res.writeHead(302, { location: "/login" }).end();
      }
      if (url.pathname === "/home") return html(200, page("Home", HOME));
      if (url.pathname === "/notes") return html(200, page("Notes", `<p>Two notes.</p>${form("/notes/find", "q", "Find a note")}`));
      if (url.pathname === "/profile") return html(200, page("Profile", form("/profile/update", "city", "Save profile")));
      // Planted: the text comes back as it was sent.
      if (url.pathname === "/notes/find" && req.method === "POST") return html(200, page("Notes", `<p>Nothing found for ${fields.get("q") ?? ""}</p>`));
      if (url.pathname === "/profile/update" && req.method === "POST") return html(200, page("Profile", `<p>Saved: ${escape(fields.get("city") ?? "")}</p>`));
      if (req.method === "POST") return html(200, page("Done", "<p>Done.</p>"));
      return html(404, page("Not found", "<p>No such page.</p>"));
    });
  });
  return Object.assign(server, { planted });
}

// Run alone: node tests/fixtures/active-app.mjs 4399. The counters are printed when it is stopped.
if (process.argv[1]?.replace(/\\/g, "/").endsWith("tests/fixtures/active-app.mjs")) {
  const port = Number(process.argv[2] ?? 4399);
  const server = createActiveApp(port);
  server.listen(port, "0.0.0.0", () => console.log(`active-app on ${port}`));
  setInterval(() => console.log(JSON.stringify(server.planted)), 15_000).unref();
  process.stdin.resume();
}
