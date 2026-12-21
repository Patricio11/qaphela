// @ts-check
import http from "node:http";
import { createPayApp } from "./pay-app.mjs";

/**
 * The payment app in a container of its own, on a network that leads nowhere. What the app counted is asked
 * from inside the container only (tests/e2e/contained.ts), on a port that no other container can reach.
 * Usage: node contained-pay-app.mjs <port> <options as JSON, with the provider and the public address>
 */
const [port = "8080", options = "{}"] = process.argv.slice(2);
const app = createPayApp(Number(port), JSON.parse(options));
app.listen(Number(port), "0.0.0.0");
http
  .createServer((_req, res) => {
    res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ planted: app.planted, orders: [...app.orders.values()], wallets: app.wallets }));
  })
  .listen(9900, "127.0.0.1");
