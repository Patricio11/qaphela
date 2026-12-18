import { randomBytes, randomInt } from "node:crypto";
import http from "node:http";

/**
 * A small site with known answers for what a visitor who is not signed in is handed
 * (lib/runners/exposure.ts).
 *
 *   open   hands a visitor its customers, one customer's record, an export of its orders and a status
 *          page with a password hash, a key and the inner addresses of its servers.
 *   fixed  the same site: those four ask for a sign-in or are gone.
 *
 * Both have a list of the staff that is public on purpose, a contact address on a page, and a list of
 * products with numbers that look like identity numbers and are none.
 *
 * Every person is made up, and so is every number. They are made when the site is made, so none lies
 * in this repository. The numbers have the right check digits: that is what the scan goes by.
 */

const digits = (n) => Array.from({ length: n }, () => randomInt(10)).join("");
const hex = (n) => randomBytes(n).toString("hex");
/** The digit that makes the whole pass the check of Luhn. */
const checkDigit = (start) => {
  let sum = 0;
  [...start].reverse().forEach((char, i) => {
    let n = Number(char);
    if (i % 2 === 0) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
  });
  return String((10 - (sum % 10)) % 10);
};
const withCheck = (start) => start + checkDigit(start);
const two = (n) => String(n).padStart(2, "0");
const madeId = () => withCheck(`${two(60 + randomInt(39))}${two(1 + randomInt(12))}${two(1 + randomInt(28))}${digits(4)}08`);
const madeCard = () => withCheck(`4${digits(14)}`);
const madeIban = () => {
  const rest = `HARB${digits(14)}`;
  const asNumber = [...`${rest}GB00`].map((char) => (/\d/.test(char) ? char : String(char.charCodeAt(0) - 55))).join("");
  let left = 0;
  for (const digit of asNumber) left = (left * 10 + Number(digit)) % 97;
  return `GB${two(98 - left)}${rest}`;
};
const ALPHABET = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const madeHash = () => `$2y$10$${Array.from({ length: 53 }, () => ALPHABET[randomInt(64)]).join("")}`;

const NAMES = ["Thandi Mokoena", "Pieter Naidoo", "Aisha Dlamini", "Johan Khumalo", "Lerato Botha"];
const json = (status, value) => ({ status, headers: { "content-type": "application/json" }, body: JSON.stringify(value) });
const text = (status, body, type = "text/html") => ({ status, headers: { "content-type": type }, body });

const FRONT =
  '<!doctype html><title>Harbour</title><h1>Harbour</h1><a href="/about">About</a> <a href="/api/products">Products</a> <a href="/api/staff">Staff</a> ' +
  '<a href="/api/customers">Customers</a> <a href="/api/customers/2">A customer</a> <a href="/export/orders">Orders</a> <a href="/debug/status">Status</a>';

/** @param {"open" | "fixed"} mode */
export function createExposureApp(mode) {
  const customers = NAMES.map((name, i) => ({
    id: i + 1,
    name,
    email: `c${hex(5)}@harbour.example`,
    phone: `+27 82 ${digits(3)} ${digits(4)}`,
    id_number: madeId(),
    date_of_birth: `19${60 + randomInt(39)}-0${1 + randomInt(9)}-1${randomInt(10)}`,
    account_number: `1${digits(9)}`,
    iban: madeIban(),
  }));
  const orders = NAMES.slice(0, 4).map((name, i) => ({ name, email: customers[i].email, card: madeCard(), phone: customers[i].phone }));
  const staff = ["ops", "sales", "help"].map((team) => ({ team, email: `${team}.${hex(3)}@harbour.example` }));
  const hash = madeHash();
  const key = `sk_live_${hex(12)}`;
  const contact = `hello.${hex(3)}@harbour.example`;

  /** What the site answers a visitor's GET for this path. */
  const answer = (path) => {
    if (path === "/") return text(200, FRONT);
    if (path === "/about") return text(200, `<!doctype html><title>About</title><p>Write to ${contact} or call 021 555 0100.</p>`);
    // Thirteen digits, as a bar code has. None of them is an identity number.
    if (path === "/api/products") return json(200, [1, 2, 3, 4].map((n) => ({ id: n, name: `Rope ${n}`, barcode: `600123456789${n}`, price: 100 + n })));
    if (path === "/api/staff") return json(200, staff);
    if (mode === "open") {
      if (path === "/api/customers") return json(200, customers);
      if (path === "/api/customers/2") return json(200, customers[1]);
      if (path === "/api/customers/3") return json(200, customers[2]);
      if (path === "/export/orders") return text(200, `name,email,card,phone\n${orders.map((o) => `${o.name},${o.email},${o.card},${o.phone}`).join("\n")}\n`, "text/csv");
      if (path === "/debug/status") return json(200, { ok: true, db_host: "10.0.3.14", cache_host: "10.0.3.15", root: "/var/www/harbour/current", admin: { name: "Root", email: `root.${hex(3)}@harbour.example`, password_hash: hash }, payment_key: key });
    } else if (path.startsWith("/api/customers") || path === "/export/orders") return json(401, { error: "Sign in first." });
    return text(404, "Not found", "text/plain");
  };

  const opened = [];
  const server = http.createServer((req, res) => {
    opened.push(`${req.method} ${req.url}`);
    const got = answer((req.url ?? "/").split("?")[0]);
    res.writeHead(got.status, got.headers).end(req.method === "HEAD" ? undefined : got.body);
  });
  /** Every made-up value that no row of a scan may hold: whole, and for an email address the part before the `@`. */
  const values = [...customers.flatMap((c) => [c.email.split("@")[0], c.phone, c.id_number, c.account_number, c.iban]), ...orders.map((o) => o.card), hash.slice(7), key.slice(8)];
  return { server, answer, opened, values, customers, orders, staff, contact, hash, key };
}
