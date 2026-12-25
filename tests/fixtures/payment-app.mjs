import http from "node:http";

/**
 * A small shop with payment pages, for the list of scripts of a payment page
 * (lib/engine/payment-page.ts). Nothing is paid here: the pages are HTML and the forms go nowhere.
 *
 *   /checkout        card fields of its own. Loads its own script, a script of a payment provider,
 *                    and a script of another party without a hash: reported. A script in the page
 *                    carries a token that differs on every load.
 *   /checkout-safe   the card is typed in a frame of the provider. The script of another party has
 *                    a hash. Nothing to report but that this copy runs without encryption.
 *   /pay/1001, /pay/1002   one route. Only the address says that it is a payment page.
 *   /about           no payment page, with the same loose script: one finding for the whole site and
 *                    that party, rated lower than on a payment page.
 *   /contact         no payment page. Its script of another party has a hash, and it loads one from
 *                    a host under the shop's own name: nothing to report.
 *
 * `set("released")`: the same shop after a release. The script of the checkout says something else,
 * and a new script of another party stands on the page.
 */

export const OTHER_HOST = "cdn.metrics.example";
export const NEW_HOST = "tags.newvendor.example";

const page = (title, body) => `<!doctype html><html><head><title>${title}</title></head><body><h1>${title}</h1>${body}</body></html>`;
let loads = 0;

/** The answers of the shop by path: content type and body. */
export function pagesOf(mode = "first") {
  const released = mode === "released";
  loads++;
  return {
    "/": ["text/html", page("Kestrel shop", '<a href="/checkout">Checkout</a> <a href="/checkout-safe">Checkout in a frame</a> <a href="/pay/1001">Invoice 1001</a> <a href="/pay/1002">Invoice 1002</a> <a href="/about">About</a> <a href="/contact">Contact</a><script src="/static/app.js"></script>')],
    "/contact": ["text/html", page("Contact", `<p>Write to us.</p><script src="https://${OTHER_HOST}/tag.js" integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC" crossorigin="anonymous"></script><script src="/static/app.js"></script>`)],
    "/about": ["text/html", page("About", `<p>A shop.</p><script src="https://${OTHER_HOST}/tag.js"></script>`)],
    "/checkout": [
      "text/html",
      page(
        "Checkout",
        [
          '<form method="post" action="/checkout"><label>Card number <input name="card_number" autocomplete="cc-number"></label><label>Security code <input name="cvc" autocomplete="cc-csc"></label><button>Pay</button></form>',
          "<!-- <script src=\"https://commented.example/out.js\"></script> -->",
          '<script src="/static/checkout.js?v=3"></script>',
          '<script src="https://js.stripe.com/v3/"></script>',
          `<script src="https://${OTHER_HOST}/tag.js" async></script>`,
          released ? `<script src="https://${NEW_HOST}/pixel.js"></script>` : "",
          '<script>window.shop = { currency: "ZAR" };</script>',
          `<script>window.csrf = "t${loads}-${Math.random().toString(36).slice(2)}";</script>`,
          '<script type="application/json" id="state">{"cart":[1,2]}</script>',
        ].join("\n"),
      ),
    ],
    "/checkout-safe": [
      "text/html",
      page(
        "Checkout in a frame",
        [
          '<iframe src="https://js.stripe.com/v3/elements-inner-card.html" title="Card"></iframe>',
          '<script src="/static/app.js"></script>',
          `<script src="https://${OTHER_HOST}/tag.js" integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC" crossorigin="anonymous"></script>`,
        ].join("\n"),
      ),
    ],
    "/pay/1001": ["text/html", page("Invoice 1001", `<form method="post" action="/pay/1001"><button>Pay now</button></form><script src="https://${OTHER_HOST}/tag.js"></script>`)],
    "/pay/1002": ["text/html", page("Invoice 1002", `<form method="post" action="/pay/1002"><button>Pay now</button></form><script src="https://${OTHER_HOST}/tag.js"></script>`)],
    "/static/app.js": ["application/javascript", 'console.log("Kestrel");\n'],
    "/static/checkout.js": ["application/javascript", released ? 'document.title = "Checkout";\nconsole.log("release 4");\n' : 'document.title = "Checkout";\n'],
  };
}

/**
 * What the first scan must report, by rule and page, and nothing else. The shop runs on this computer
 * without encryption, so every payment page is also reported for that, as Info.
 */
export const PLANTED_PAYMENT = [
  { rule: "payment-pages:plain-http", path: "/checkout", severity: "info", confidence: "high" },
  { rule: "payment-pages:script-not-pinned", path: "/checkout", severity: "medium", confidence: "high" },
  { rule: "payment-pages:plain-http", path: "/checkout-safe", severity: "info", confidence: "high" },
  { rule: "payment-pages:plain-http", path: "/pay/1001", severity: "info", confidence: "low" },
  { rule: "payment-pages:script-not-pinned", path: "/pay/1001", severity: "low", confidence: "low" },
  // For the whole site: the script of the other party on /about, which is no payment page.
  { rule: "payment-pages:script-not-pinned-elsewhere", path: "/", severity: "low", confidence: "high" },
];

/** @param {{ mode?: "first" | "released" }} [options] */
export function createPaymentApp({ mode = "first" } = {}) {
  const opened = [];
  const state = { mode };
  const server = http.createServer((req, res) => {
    opened.push(`${req.method} ${req.url}`);
    const url = (req.url ?? "/").split("?")[0];
    if (req.method !== "GET" && req.method !== "HEAD") return void res.writeHead(405, { "content-type": "text/plain" }).end("Only reads are answered here.");
    const found = pagesOf(state.mode)[url];
    if (found) return void res.writeHead(200, { "content-type": `${found[0]}; charset=utf-8` }).end(found[1]);
    res.writeHead(404, { "content-type": "text/html; charset=utf-8" }).end("<!doctype html><title>Not found</title><h1>404</h1>");
  });
  // `set`: the same shop after a release, from now on.
  return { server, opened, set: (next) => void (state.mode = next) };
}
