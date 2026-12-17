// @ts-check
import http from "node:http";
import { createWriteApp, sendMail } from "./write-app.mjs";

/**
 * The write app in a container of its own, on a network that leads nowhere. What the app counted is asked
 * from inside the container only (tests/e2e/contained.ts), on a port that no other container can reach.
 * Usage: node contained-write-app.mjs <port> <options as JSON> <host of the mailbox>
 */
const [port = "8080", options = "{}", mailbox = "mailbox"] = process.argv.slice(2);
const app = createWriteApp(Number(port), { ...JSON.parse(options), deliver: (mail) => sendMail(1025, mail, mailbox) });
app.listen(Number(port), "0.0.0.0");
http
  .createServer((_req, res) => {
    const { planted, records } = app;
    res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ planted: { ...planted, secrets: [...planted.secrets] }, records: [...records.values()] }));
  })
  .listen(9900, "127.0.0.1");
