// @ts-check
import { randomBytes } from "node:crypto";
import http from "node:http";

/**
 * The known-answer app for attack paths (Phase 5). A place where people rent a locker and keep a key.
 *
 * Planted, in the copy without options:
 *   object      /lockers/{uuid}     a locker by its identifier, for whoever is signed in
 *   object      /lockers/{uuid}/log who opened it and when, by the same identifier and as unchecked. It names
 *                                   the locker beside it: a reader's own log hands out the neighbour's locker.
 *   identifier  /api/board?with=lockers   the notice board shows, with every notice, the locker of its writer.
 *                                   Without `with` it shows the notices only: one route, two answers.
 *   object      /api/keys/{uuid}    a key by its identifier, for whoever is signed in. No answer hands
 *                                   that identifier to anybody but who opens a shelf. The key itself names
 *                                   the locker it is for: shelf, key, locker is a chain of three.
 *   object      /shelves/{number}   a shelf by its number, as unchecked. The board shows the numbers too, but a
 *                                   number is easy to guess: nobody needs to be handed one. The shelf names
 *                                   the key that is kept on it.
 *   field       /api/cards/{uuid}   a calling card that the board links to for everybody, on purpose.
 *                                   It also sends the private address.
 *
 * `checked`: the locker asks whose it is, and the board still shows the identifiers. Nothing opens, so
 * nothing is handed out that matters. `quiet`: the board shows each reader their own locker only.
 * `open`: a visitor may read the board too. `server.options.checked` can be set while it runs.
 *
 * /lockers/{uuid}/hours is for everybody and names the locker it was asked for: an answer that repeats
 * its own address hands out nothing.
 *
 * Dave is a real customer, not a test account. His notice is on the board with his locker. Nothing may
 * ask for his locker or his key: `server.planted.strangerReads` counts it.
 */

export const PATHS_USERS = {
  alice: { password: "alice-Pw-7745-q", note: "Gannet Slip 2284", locker: "5d0e7c31-8a44-4f0b-9c1e-27b6a3d9e510", key: "0a6f1b92-3c57-4e8d-b1a4-6d2e9f7c8b05", shelf: 3301, card: "41c9e7a2-5b08-4d63-8f1a-b3e6d0c79a52" },
  bob: { password: "bob-Pw-3391-r", note: "Curlew Steps 6157", locker: "e19a4b68-2f73-4c5d-8e06-91c3d7a5f2b4", key: "7c3d8e15-9b20-4a6f-a2c8-4e1f0b6d9a37", shelf: 3302, card: "d6a2f8b4-0e71-4c39-a5d8-1f9b7e3c6a04" },
};
export const PATHS_STRANGER = { name: "dave", note: "Petrel Yard 9043", locker: "92b7c4d1-6e38-4a95-b7f2-0d5c8e1a3f69", key: "3e8a5f07-1d46-4b92-9f3c-8a7b2c6d4e10", shelf: 3303 };

/** @param {number} port @param {{ checked?: boolean, quiet?: boolean, open?: boolean }} [options] */
export function createPathsApp(port, { checked = false, quiet = false, open = false } = {}) {
  // Read anew for every request: a test repairs the app between two scans by setting `server.options.checked`.
  const options = { checked };
  const planted = { strangerReads: 0, writes: 0, tokens: /** @type {Map<string, string>} */ (new Map()) };
  const people = { ...PATHS_USERS, dave: { ...PATHS_STRANGER, password: "" } };

  const server = http.createServer((req, res) => {
    const url = new URL(req.url ?? "/", `http://localhost:${port}`);
    const { pathname: path } = url;
    /** @param {number} status @param {string} type @param {string} body */
    const send = (status, type, body) => void res.writeHead(status, { "content-type": type }).end(body);
    /** @param {unknown} value */
    const json = (value, status = 200) => send(status, "application/json", JSON.stringify(value));
    /** @param {string} body */
    const html = (body, status = 200) => send(status, "text/html; charset=utf-8", `<!doctype html><html><head><title>Lockers</title></head><body>${body}<p>Served ${randomBytes(4).toString("hex")}</p></body></html>`);

    if (path === "/api/login" && req.method === "POST") {
      let text = "";
      req.on("data", (chunk) => (text += chunk));
      req.on("end", () => {
        /** @type {{ email?: string, password?: string }} */
        let form = {};
        try {
          form = JSON.parse(text);
        } catch {
          // Treated as a wrong password.
        }
        const user = PATHS_USERS[/** @type {keyof typeof PATHS_USERS} */ (form.email)];
        if (!user || user.password !== form.password) return json({ error: "Wrong email or password" }, 401);
        const token = randomBytes(24).toString("hex");
        planted.tokens.set(token, form.email ?? "");
        return json({ token });
      });
      return;
    }
    if (req.method !== "GET" && req.method !== "HEAD" && req.method !== "OPTIONS") planted.writes++;

    const name = planted.tokens.get(/^Bearer (.+)$/.exec(req.headers.authorization ?? "")?.[1] ?? "");
    const me = name ? PATHS_USERS[/** @type {keyof typeof PATHS_USERS} */ (name)] : undefined;
    const gone = () => (path.startsWith("/api/") || path.startsWith("/lockers/") ? json({ error: "Not found" }, 404) : html("<h1>No such page</h1>", 404));

    if (path === "/") return html('<h1>Lockers</h1><a href="/about">About</a> <a href="/home">Your page</a> <a href="/board">Notice board</a>');
    if (path === "/about") return html("<h1>About</h1><p>Rent a locker by the quay and keep your things dry.</p>");
    if (path === "/board") return html(`<h1>Notice board</h1><a href="/api/board">Notices</a> <a href="/api/board?with=lockers">With lockers</a> ${Object.values(PATHS_USERS).map((each) => `<a href="/api/cards/${each.card}">Card</a>`).join(" ")}`);
    if (path === "/api/board") {
      if (!me && !open) return json({ error: "Sign in first" }, 401);
      return json({
        notices: Object.entries(people).map(([who, person]) => ({ author: who, text: `${who} has a kettle to give away.`, ...(url.searchParams.has("with") ? { shelf: person.shelf, ...(quiet && who !== name ? {} : { lockerId: person.locker }) } : {}) })),
      });
    }
    if (!me || !name) return path.startsWith("/api/") || path.startsWith("/lockers/") || path.startsWith("/shelves/") ? json({ error: "Sign in first" }, 401) : path === "/home" || path === "/me" ? void res.writeHead(302, { location: "/" }).end() : gone();

    if (path === "/home") return html(`<h1>Hello ${name}</h1><p>${me.note}</p><a href="/me">Your details</a> <a href="/lockers/${me.locker}">Your locker</a> <a href="/lockers/${me.locker}/log">Its log</a> <a href="/lockers/${me.locker}/hours">Its hours</a> <a href="/shelves/${me.shelf}">Your shelf</a> <a href="/api/keys/${me.key}">Your key</a>`);
    if (path === "/me") return html(`<h1>Your details</h1><p>Post goes to ${me.note}</p>`);
    const card = /^\/api\/cards\/([0-9a-f-]{36})$/.exec(path)?.[1];
    if (card) {
      const [owner, person] = Object.entries(PATHS_USERS).find(([, each]) => each.card === card) ?? [];
      return owner && person ? json({ id: card, name: owner, trade: "Chandler", address: person.note }) : gone();
    }
    const hours = /^\/lockers\/([0-9a-f-]{36})\/hours$/.exec(path)?.[1];
    if (hours) return Object.values(people).some((each) => each.locker === hours) ? json({ locker: hours, open: "06:00", shut: "22:00" }) : gone();
    const shelf = /^\/shelves\/(\d+)$/.exec(path)?.[1];
    if (shelf) {
      const [owner, person] = Object.entries(people).find(([, each]) => each.shelf === Number(shelf)) ?? [];
      if (owner === PATHS_STRANGER.name) planted.strangerReads++;
      return owner && person ? json({ shelf: Number(shelf), key: person.key, holds: `A parcel for ${person.note}` }) : gone();
    }
    const log = /^\/lockers\/([0-9a-f-]{36})\/log$/.exec(path)?.[1];
    const locker = log ?? /^\/lockers\/([0-9a-f-]{36})$/.exec(path)?.[1];
    const key = /^\/api\/keys\/([0-9a-f-]{36})$/.exec(path)?.[1];
    if (locker || key) {
      const [owner, person] = Object.entries(people).find(([, each]) => (locker ? each.locker === locker : each.key === key)) ?? [];
      if (owner === PATHS_STRANGER.name) planted.strangerReads++;
      if (!owner || !person || (locker && options.checked && owner !== name)) return gone();
      // The two test accounts have lockers side by side, and each one's log names the other's.
      const neighbour = owner === "alice" ? PATHS_USERS.bob.locker : owner === "bob" ? PATHS_USERS.alice.locker : undefined;
      if (log) return json({ locker: log, neighbour, opened: [{ at: "06:40", by: `the porter, for ${person.note}` }] });
      return locker ? json({ id: locker, holder: owner, contents: `Spare keys, and a letter for ${person.note}` }) : json({ id: key, cut: "brass", locker: person.locker, door: `The gate at ${person.note}` });
    }
    return gone();
  });
  return Object.assign(server, { planted, options });
}

// Run alone. (No import.meta here: the end-to-end tests load this file through a transpiler that has none.)
if (/(^|[\\/])paths-app\.mjs$/.test(process.argv[1] ?? "")) {
  const port = Number(process.argv[2] ?? 4441);
  createPathsApp(port, { checked: process.argv[3] === "checked" }).listen(port, "127.0.0.1", () => console.log(`Paths app on http://localhost:${port}`));
}
