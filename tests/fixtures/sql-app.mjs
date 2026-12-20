import http from "node:http";
import { DatabaseSync } from "node:sqlite";

/**
 * A small shop over a real SQLite database in memory, for the second method for SQL injection
 * (lib/engine/verify.ts). In the vulnerable copy two queries are built from the address:
 *
 *   /products?category=   the value is put into the query as a text in quotes       (injection)
 *   /item?id=             the value is put into the query as a number               (injection)
 *   /echo?q=              shows what was asked and asks no database                  (looks alike, is not)
 *   /clock?q=             shows what was asked and a number that changes every time  (cannot be told)
 *
 * Every page shows the value it was asked with, as a page of results does. The fixed copy hands the
 * value to the database as a value. Nothing can be written: no statement here changes a row, and
 * SQLite runs only the first statement of a text. It listens on loopback only.
 */

const page = (title, body) => `<!doctype html><html><head><title>${title}</title></head><body>${body}</body></html>`;
const esc = (text) => text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");

/** @param {{ fixed?: boolean }} [options] */
export function createSqlApp({ fixed = false } = {}) {
  const db = new DatabaseSync(":memory:");
  db.exec("CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, category TEXT); INSERT INTO products (name, category) VALUES ('Assam', 'tea'), ('Sencha', 'tea'), ('Arabica', 'coffee');");
  const opened = [];
  let ticks = 0;
  const server = http.createServer((req, res) => {
    opened.push(`${req.method} ${req.url}`);
    const url = new URL(req.url ?? "/", "http://shop.test");
    const send = (status, body) => res.writeHead(status, { "content-type": "text/html; charset=utf-8" }).end(body);
    if (req.method !== "GET" && req.method !== "HEAD") return send(405, page("No", "<p>Only reads are answered here.</p>"));
    const value = url.searchParams.get(url.pathname === "/item" ? "id" : url.pathname === "/products" ? "category" : "q") ?? "";
    try {
      if (url.pathname === "/") return send(200, page("Shop", '<h1>Shop</h1><a href="/products?category=tea">Tea</a> <a href="/item?id=1">The first item</a> <a href="/echo?q=tea">Echo</a>'));
      if (url.pathname === "/products") {
        const rows = fixed ? db.prepare("SELECT name FROM products WHERE category = ?").all(value) : db.prepare(`SELECT name FROM products WHERE category = '${value}'`).all();
        return send(200, page("Products", `<h1>Products</h1><p>Results for ${esc(value)}</p><ul>${rows.map((row) => `<li>${esc(String(row.name))}</li>`).join("")}</ul>`));
      }
      if (url.pathname === "/item") {
        const rows = fixed ? db.prepare("SELECT name FROM products WHERE id = ?").all(value) : db.prepare(`SELECT name FROM products WHERE id = ${value || "0"}`).all();
        return send(rows.length > 0 ? 200 : 404, page("Item", `<h1>Item ${esc(value)}</h1><p>${rows.length > 0 ? esc(String(rows[0].name)) : "No such item."}</p>`));
      }
      if (url.pathname === "/echo") return send(200, page("Echo", `<h1>Echo</h1><p>You asked for ${esc(value)}, in the address as ${esc(encodeURIComponent(value))}.</p>`));
      if (url.pathname === "/clock") return send(200, page("Clock", `<h1>Clock</h1><p>You asked for ${esc(value)}. Visit ${++ticks}.</p>`));
      return send(404, page("Not found", "<p>Not found.</p>"));
    } catch (error) {
      // Planted with the injection: the words of the database are shown.
      return send(500, page("Error", `<h1>Error</h1><pre>SQLITE_ERROR: ${esc(error instanceof Error ? error.message : "error")}</pre>`));
    }
  });
  return { server, opened };
}
