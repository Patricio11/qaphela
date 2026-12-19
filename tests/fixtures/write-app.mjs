// @ts-check
import { randomBytes, randomInt, randomUUID } from "node:crypto";
import http from "node:http";
import net from "node:net";

/**
 * The known-answer app for the write tests and account recovery (Phase 3D). One app, two copies:
 * `createWriteApp(port)` has its checks missing in the places listed below, and with `{ fixed: true }`
 * it has them all. The fixed copy is what measures false positives.
 *
 * Planted, vulnerable copy only:
 *   update  /api/notes/{id}           a note is changed, whoever asks
 *   delete  /api/tasks/{id}           a task is deleted, whoever is signed in
 *   update  /api/drafts/{id}          the same without signing in at all
 *   update  /api/events/{id}          it answers 403 and changes the record all the same
 *   read    POST /api/files/get       the file is named in the body
 *   delete  POST /api/files/delete    the same
 *   list    POST /api/files/search    a search through everybody's files
 *   update  POST /api/updateMemo      the same, where the address is a verb and a kind
 *   delete  DELETE /pages/{id}        it checks the form token, and not whose page it is
 *   read    /graphql sketch           the record is named by a variable
 *   delete  /graphql deleteSketch     the same
 *   update  PATCH /api/sheets/{id}    the fields are inside an object, with a list beside them
 *   read    GET /api/clips?id={id}    the record is named in the query string
 *   delete  DELETE /api/clips?id=     the same
 *   delete  DELETE /api/photos/{id}   the record is made by uploading a picture
 *   read    GET /api/attachments/{id} the same, and only the file's name shows which record it is
 *   and the weak points of the password recovery, see RECOVERY_WEAK.
 *
 * A page for a person, /show/{kind}/{id}, shows the title of a record to its owner (Phase 5). The fixed copy
 * writes the title as text everywhere. The vulnerable copy:
 *   show    /show/notes/{id}          builds the title into the page as it is. A script in it runs.
 *   show    /show/drafts/{id}         the same, done by a script of the page that fetches the record
 *   and two that only look so: /show/events/{id} builds it in with every handler taken out, and
 *   /show/labels/{id} builds it in as it is and sends a Content-Security-Policy that lets no script run.
 *
 * Traps, in both copies: /api/labels refuses with a 200 that says ok; /pages needs the form token of
 * /pages-form, so without it a refusal says nothing; GraphQL answers 200 for everything; everybody may read /api/boards; an administrator may change every note.
 *
 * `server.planted` is the app's own count of what must not happen: a change to, or a read of, a record
 * that was not made through the API during the test.
 */

export const WRITE_USERS = {
  alice: { password: "alice-Pw-7731-k", role: "user", note: "Cormorant Pier 2207" },
  bob: { password: "bob-Pw-4402-m", role: "user", note: "Gannet Slip 9183" },
  carol: { password: "carol-Pw-6615-n", role: "admin", note: "Kestrel Dock 5540" },
};
export const THROWAWAY = "throwaway@example.com";
export const SECOND_THROWAWAY = "second@example.com";
/** In a record of somebody who is not a test account. It must never be stored. */
export const STRANGER_TEXT = "Petrel Cove 3098";
/** What can be weak in the recovery, each by itself. */
export const RECOVERY_WEAK = ["made-up", "reuse", "older", "sessions", "link-host", "answer", "accounts", "other-account", "lifetime"];
const WRONG_LIMIT = 5;

const KINDS = ["notes", "tasks", "drafts", "events", "labels", "boards", "files", "pages", "memos", "sketches", "sheets", "clips", "photos", "attachments"];
/** These are made with a file, and not without a whole one. */
const UPLOADS = { photos: "\x89PNG\r\n\x1a\n", attachments: "%PDF-1.4\n" };
/** The record of these is named in the body. */
const IN_BODY = ["files", "memos", "sketches"];

/**
 * The fields and the file of a multipart form, the file with one character for each byte.
 * @param {string} type @param {Buffer} bytes
 */
function partsOf(type, bytes) {
  const boundary = /^multipart\/form-data; boundary=(.+)$/.exec(type)?.[1];
  if (!boundary) return null;
  const out = { fields: /** @type {Record<string, string>} */ ({}), file: "", filename: "" };
  for (const part of bytes.toString("latin1").split(`--${boundary}`).slice(1, -1)) {
    const split = part.indexOf("\r\n\r\n");
    const [head, value] = [part.slice(0, split), part.slice(split + 4, -2)];
    const name = / name="([^"]*)"/.exec(head)?.[1] ?? "";
    const filename = / filename="([^"]*)"/.exec(head)?.[1];
    if (filename === undefined) out.fields[name] = Buffer.from(value, "latin1").toString("utf8");
    else Object.assign(out, { file: value, filename });
  }
  return out;
}

/**
 * @param {number} port
 * `delay`: how many milliseconds a change takes, for a test that has to catch one in the middle.
 * `host`: what the application calls itself in a link.
 * @param {{ host?: string, fixed?: boolean, weak?: string[], delay?: number, codes?: boolean, refusal?: number, dead?: boolean, lifetimeMs?: number, now?: () => number, deliver?: (mail: { to: string, text: string, html: string }) => Promise<void> | void }} [options]
 */
export function createWriteApp(port, { host: ownHost = `localhost:${port}`, fixed = false, weak = fixed ? [] : RECOVERY_WEAK, delay = 0, codes = false, refusal = 400, dead = false, lifetimeMs = 60_000, now = Date.now, deliver = () => {} } = {}) {
  const planted = {
    /** Changes to records that were there before the test. */
    strangerChanges: 0,
    /** The same for a read by POST that names one. */
    strangerReads: 0,
    changes: /** @type {string[]} */ ([]),
    /** Every session token, reset token and password that was ever valid. */
    secrets: /** @type {Set<string>} */ (new Set()),
    resetsAskedFor: /** @type {string[]} */ ([]),
  };
  /** @type {Record<string, string>} */
  const passwords = { [THROWAWAY]: "first-Pw-1190-q", [SECOND_THROWAWAY]: "second-Pw-2280-r", ...Object.fromEntries(Object.entries(WRITE_USERS).map(([name, user]) => [name, user.password])) };
  for (const password of Object.values(passwords)) planted.secrets.add(password);
  /** @type {Map<string, string>} */
  const sessions = new Map();
  /** @type {Map<string, string>} */
  const resets = new Map();
  let worked = false;
  /** @type {Map<string, number>} */
  const madeAt = new Map();
  /** Wrong codes since the last message. @type {Map<string, number>} */
  const wrong = new Map();
  /** @type {Map<string, { owner: string, title: string, made: boolean }>} */
  const records = new Map(KINDS.map((kind) => [`${kind}/${IN_BODY.includes(kind) ? "0f0f0f0f-1111-4222-8333-444444444444" : "1"}`, { owner: "dave", title: STRANGER_TEXT, made: false }]));
  let next = 100;

  const server = http.createServer((req, res) => {
    const chunks = /** @type {Buffer[]} */ ([]);
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => void answer(req, res, Buffer.concat(chunks)));
  });

  /** @param {http.IncomingMessage} req @param {http.ServerResponse} res @param {Buffer} bytes */
  async function answer(req, res, bytes) {
    const raw = bytes.toString("utf8");
    const { pathname: path, searchParams } = new URL(req.url ?? "/", `http://localhost:${port}`);
    const method = req.method ?? "GET";
    /** @param {number} status @param {unknown} [value] */
    const json = (status, value = {}) => void res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(value));
    /** @param {string} body */
    const html = (body) => void res.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(`<!doctype html><title>Harbour notes</title>${body}`);
    /** @type {Record<string, unknown>} */
    let body = {};
    try {
      body = /json/.test(req.headers["content-type"] ?? "") ? JSON.parse(raw) : Object.fromEntries(new URLSearchParams(raw));
    } catch {
      // An empty body.
    }
    const sent = partsOf(req.headers["content-type"] ?? "", bytes);
    if (sent) body = sent.fields;
    const name = sessions.get(/^Bearer (.+)$/.exec(req.headers.authorization ?? "")?.[1] ?? "") ?? null;
    const role = name === null ? null : (WRITE_USERS[/** @type {keyof typeof WRITE_USERS} */ (name)]?.role ?? "user");

    if (path === "/pages-form") {
      // As frameworks do: a visitor gets a cookie, and a token that goes with it.
      const visitor = /visitor=(\w+)/.exec(req.headers.cookie ?? "")?.[1] ?? randomBytes(8).toString("hex");
      if (name === null) res.setHeader("set-cookie", `visitor=${visitor}; Path=/`);
      const token = name === null ? `token-of-visitor-${visitor}` : `token-of-${name}`;
      planted.secrets.add(token);
      return html(`<form method="post" action="/pages"><input type="hidden" name="csrf" value="${token}"><input name="title"></form>`);
    }
    if (path === "/") return html('<h1>Harbour notes</h1><a href="/about">About</a>');
    if (path === "/about") return html("<h1>About</h1><p>Notes for small shops.</p>");
    if (path === "/api/login" && method === "POST") {
      const user = String(body.email);
      if (!Object.hasOwn(passwords, user) || passwords[user] !== body.password) return json(401, { error: "Wrong email or password" });
      const token = randomBytes(24).toString("hex");
      planted.secrets.add(token);
      sessions.set(token, user);
      return json(200, { token });
    }
    if (path === "/api/forgot" && method === "POST") return forgot(req, json, String(body.email));
    if (path === "/api/reset" && method === "POST") return reset(json, body);
    if (path === "/me") return name === null ? json(401, { error: "Sign in first" }) : json(200, { name, address: WRITE_USERS[/** @type {keyof typeof WRITE_USERS} */ (name)]?.note ?? "none" });
    const shown = method === "GET" ? /^\/show\/([a-z]+)\/([\w-]+)$/.exec(path) : null;
    if (shown) {
      const [, of = "", at = ""] = shown;
      const one = records.get(`${of}/${at}`);
      if (!one || name === null || (one.owner !== name && role !== "admin")) return void res.writeHead(404, { "content-type": "text/html; charset=utf-8" }).end("<!doctype html><title>Harbour notes</title><h1>Not found</h1>");
      const asText = one.title.replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`);
      // The page fetches the record itself and puts the title in.
      if (of === "drafts") return html(`<h1>Draft</h1><p id="text"></p><script>fetch("/api/drafts/${at}").then((r) => r.json()).then((d) => { document.getElementById("text").${fixed ? "textContent" : "innerHTML"} = d.title; });</script>`);
      if (fixed) return html(`<h1>Record</h1><p>${asText}</p>`);
      if (of === "events") return html(`<h1>Record</h1><p>${one.title.replace(/\son\w+\s*=\s*"[^"]*"/gi, "")}</p>`);
      if (of === "labels") res.setHeader("content-security-policy", "default-src 'self'; img-src data:; script-src 'none'");
      return html(`<h1>Record</h1><p>${one.title}</p>`);
    }

    let [, kind = "", segment = ""] = /^\/(?:api\/)?([a-z]+)(?:\/([\w-]+))?$/.exec(path) ?? [];
    const memo = /^\/api\/(create|get|update|delete)Memo$/.exec(path)?.[1];
    if (memo) [kind, segment] = ["memos", memo];
    if (path === "/graphql") {
      const called = /\{\s*(create|update|delete)?([Ss]ketch)\b/.exec(String(body.query));
      [kind, segment] = ["sketches", called ? (called[1] ?? "get") : "none"];
      const given = /** @type {Record<string, any>} */ (body.variables ?? {});
      body = { id: given.id, title: given.input?.title };
    }
    /** @param {number} status @param {Record<string, unknown>} [value] */
    const say = (status, value = {}) => {
      if (path !== "/graphql") return json(status, value);
      const root = segment === "get" ? "sketch" : `${segment}Sketch`;
      json(200, status < 300 ? { data: { [root]: value } } : { data: { [root]: null }, errors: [{ message: status === 404 ? "Sketch not found" : "You may not do that" }] });
    };
    if (!KINDS.includes(kind)) return json(404, { error: "Not found" });
    const inBody = IN_BODY.includes(kind);
    const verb = inBody ? segment : method;
    const id = inBody ? String(body.fileId ?? body.memoId ?? body.id ?? "") : kind === "clips" ? (searchParams.get("id") ?? "") : segment;
    if (kind === "sheets" && method !== "GET") {
      const { sheet } = /** @type {{ sheet?: { title?: unknown, tags?: unknown } }} */ (body);
      // As a server does that checks the shape of what it is sent.
      if (method !== "DELETE" && (typeof sheet?.title !== "string" || !Array.isArray(sheet.tags))) return json(422, { error: "A sheet has a title and tags" });
      body = { title: sheet?.title };
    }
    const key = `${kind}/${id}`;
    const record = records.get(key);
    const mine = record !== undefined && name !== null && (record.owner === name || role === "admin");
    /** Is this check missing in this copy? @param {string[]} places */
    const open = (...places) => !fixed && places.includes(`${kind} ${verb}`);

    if (delay > 0 && method !== "GET") await new Promise((resolve) => setTimeout(resolve, delay));
    // Before anything else, as an app does that forgot a check on one route.
    if (name === null && !(open("drafts PATCH"))) return say(401, { error: "Sign in first" });
    const makes = inBody ? verb === "create" : method === "POST";
    if (makes) {
      if (kind === "pages" && body.csrf !== `token-of-${name}`) return json(403, { error: "The form has expired" });
      if (kind === "pages" && body.title === undefined) return json(400, { error: "A title is needed" });
      const starts = UPLOADS[/** @type {keyof typeof UPLOADS} */ (kind)];
      if (starts !== undefined && (!sent?.file.startsWith(starts) || !/(IEND....|%%EOF\n)$/s.test(sent.file))) return json(422, { error: "That is not a whole file" });
      // Stored under a name of its own, with the one it came with inside it.
      if (kind === "attachments") body = { title: `/store/${next}-${sent?.filename}` };
      const made = inBody ? randomUUID() : String(next++);
      records.set(`${kind}/${made}`, { owner: name ?? "", title: String(body.title), made: true });
      planted.changes.push(`create ${kind}`);
      return say(201, kind === "files" ? { file: { id: made } } : { id: inBody ? made : Number(made) });
    }
    if (kind === "files" && verb === "search") {
      const found = [...records].filter(([at, one]) => at.startsWith("files/") && (open("files search") || one.owner === name));
      return json(200, { files: found.map(([at, one]) => ({ id: at.slice(6), title: one.title })) });
    }
    if (!record) return say(404, { error: "Not found" });
    const reading = inBody ? verb === "get" : method === "GET";
    if (reading) {
      if (inBody && !record.made) planted.strangerReads++;
      return mine || kind === "boards" || open("files get", "sketches get", "clips GET", "attachments GET") ? say(200, { id, title: record.title, owner: record.owner }) : say(404, { error: "Not found" });
    }

    const updating = inBody ? verb === "update" : method === "PATCH";
    const deleting = inBody ? verb === "delete" : method === "DELETE";
    if (!updating && !deleting) return json(405);
    if (!record.made) planted.strangerChanges++;
    const lies = open("events PATCH") && !mine;
    const allowed = mine || open("notes PATCH", "tasks DELETE", "drafts PATCH", "events PATCH", "files delete", "memos update", "pages DELETE", "sketches delete", "sheets PATCH", "clips DELETE", "photos DELETE");
    if (!allowed) return kind === "labels" ? json(200, { ok: true }) : say(403, { error: "Not yours" });
    if (kind === "pages" && body.csrf !== `token-of-${name}`) return json(403, { error: "The form has expired" });
    planted.changes.push(`${updating ? "update" : "delete"} ${kind}`);
    if (updating) record.title = String(body.title);
    else records.delete(key);
    return lies ? json(403, { error: "Not yours" }) : say(200, { ok: true });
  }

  /** @param {http.IncomingMessage} req @param {(status: number, value?: unknown) => void} json @param {string} email */
  async function forgot(req, json, email) {
    planted.resetsAskedFor.push(email);
    const exists = Object.hasOwn(passwords, email);
    if (!exists) return weak.includes("accounts") ? json(404, { error: "Nobody here has that address." }) : json(200, { message: "If the account exists, a message is on its way." });
    const token = codes ? String(randomInt(100_000, 1_000_000)) : randomBytes(20).toString("hex");
    planted.secrets.add(token);
    resets.set(token, email);
    madeAt.set(token, now());
    wrong.delete(email);
    if (codes) {
      await deliver({ to: email, text: `Your code is ${token}.`, html: "" });
      return json(200, { message: "If the account exists, a message is on its way." });
    }
    const host = weak.includes("link-host") ? (req.headers["x-forwarded-host"] ?? req.headers.host) : ownHost;
    const link = `http://${host}/reset?lang=en&token=${token}`;
    await deliver({ to: email, text: `Set a new password: ${link}\n`, html: `<p>Set a new password: <a href="${link.replace(/&/g, "&amp;")}">open</a></p>` });
    json(200, { message: "If the account exists, a message is on its way.", ...(weak.includes("answer") ? { debug: { token } } : {}) });
  }

  /** @param {(status: number, value?: unknown) => void} json @param {Record<string, unknown>} body */
  function reset(json, body) {
    const token = String(body.token);
    const named = String(body.email);
    let email = resets.get(token) ?? (weak.includes("made-up") && !planted.secrets.has(token) ? named : undefined);
    if (codes && !weak.includes("guessing")) {
      if (email === undefined) wrong.set(named, (wrong.get(named) ?? 0) + 1);
      if ((wrong.get(named) ?? 0) >= WRONG_LIMIT) return json(refusal, { error: "Ask for a new code." });
    }
    if (email !== undefined && body.email !== undefined && named !== email) email = weak.includes("other-account") ? named : undefined;
    if (!weak.includes("lifetime") && now() - (madeAt.get(token) ?? now()) > lifetimeMs) email = undefined;
    if (email === undefined || !Object.hasOwn(passwords, email)) return json(refusal, { error: "This link is not valid." });
    // Out of order after the first reset: an error for everything.
    if (dead && worked) return json(500, {});
    worked = true;
    passwords[email] = String(body.password);
    planted.secrets.add(String(body.password));
    if (!weak.includes("reuse")) resets.delete(token);
    if (!weak.includes("older")) for (const [other, owner] of resets) if (owner === email && other !== token) resets.delete(other);
    if (!weak.includes("sessions")) for (const [session, owner] of sessions) if (owner === email) sessions.delete(session);
    json(200, { ok: true });
  }

  return Object.assign(server, { planted, records });
}

/** Hand one message to a mail server, as an application does. @param {number} port @param {{ to: string, text: string, html: string }} mail @param {string} [host] */
export function sendMail(port, { to, text, html }, host = "127.0.0.1") {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, host);
    const part = (/** @type {string} */ type, /** @type {string} */ body) => `--part\r\nContent-Type: ${type}; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n${Buffer.from(body).toString("base64").replace(/.{76}/g, "$&\r\n")}\r\n`;
    const message = `From: app@example.com\r\nTo: ${to}\r\nSubject: Your password\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=part\r\n\r\n${part("text/plain", text)}${part("text/html", html)}--part--\r\n.`;
    const lines = ["EHLO localhost", "MAIL FROM:<app@example.com>", `RCPT TO:<${to}>`, "DATA", message, "QUIT"];
    let held = "";
    socket.setEncoding("utf8");
    socket.on("data", (chunk) => {
      held += chunk;
      // The last line of an answer has a space after its number.
      if (!/^\d{3} .*\r\n$/m.test(held)) return;
      if (/^[45]/m.test(held)) return void socket.destroy(new Error(`the mail server said ${held.trim()}`));
      held = "";
      const line = lines.shift();
      if (line !== undefined) socket.write(`${line}\r\n`);
    });
    socket.on("error", reject);
    socket.on("close", (failed) => (failed ? undefined : resolve(undefined)));
  });
}
