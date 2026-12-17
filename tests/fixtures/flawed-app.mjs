// @ts-check
import http from "node:http";

/**
 * Two products with a flaw that writes a file, for the nuclei templates that use it (raisecom-rce and CVE-2026-4631).
 * The "files" are in memory. With `fixed` nothing is written. What arrived is asked from inside the container only.
 * Usage: node flawed-app.mjs <port> <options as JSON>. `lose`: text of an address that gets no answer, though it is
 * acted on. `slow`: milliseconds before the answer to an address that writes.
 */
const [port = "8080", given = "{}"] = process.argv.slice(2);
/** @type {{ fixed?: boolean, lose?: string, slow?: number }} */
const options = JSON.parse(given);
/** @type {string[]} */
const arrived = [];
/** @type {Map<string, string>} */
const files = new Map();

http
  .createServer((req, res) => {
    const url = req.url ?? "/";
    arrived.push(`${req.method} ${url}`);
    const plain = decodeURIComponent(url.replaceAll("+", " "));
    const raisecom = url.startsWith("/vpn/vpn_template_style.php") ? /echo -e '([^']+)'>\/www(\/tmp\/[a-z]+\.txt)/.exec(plain) : null;
    const cockpit = url.startsWith("/cockpit+=") ? /ProxyCommand=echo (\S+) > \/usr\/share\/cockpit(\/static\/[a-z]+\.txt)/.exec(plain) : null;
    const wrote = raisecom ?? cockpit;
    if (wrote && !options.fixed) files.set(`${cockpit ? "/cockpit" : ""}${wrote[2]}`, wrote[1] ?? "");
    if (options.lose && url.includes(options.lose)) return void req.socket.destroy();
    const answer = () => {
      const file = files.get(url);
      if (file !== undefined) res.writeHead(200, { "content-type": "text/plain" }).end(file);
      else if (url === "/") res.writeHead(200, { "content-type": "text/html" }).end("<html><head><title>Web user login</title></head><body>Web user login</body></html>");
      else if (cockpit) res.writeHead(401, { "content-type": "text/html" }).end("authentication-failed");
      else if (raisecom) res.writeHead(200, { "content-type": "text/html" }).end("ok");
      else res.writeHead(404, { "content-type": "text/plain" }).end("not found");
    };
    if (wrote && options.slow) setTimeout(answer, options.slow);
    else answer();
  })
  .listen(Number(port), "0.0.0.0");
http.createServer((_req, res) => void res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ arrived, files: [...files.keys()] }))).listen(9900, "127.0.0.1");
