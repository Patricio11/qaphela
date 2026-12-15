# Phase 2 complete: Recon and the DAST core

Shipped 2026-12-15. Roadmap v0.2.

## What shipped

**Three profiles** (`lib/scan/plan.ts` is the one place that says what a profile runs).

| Profile | Steps | May send |
|---------|-------|----------|
| Recon | httpx, katana, testssl.sh | GET, HEAD, OPTIONS |
| Standard (default) | Recon, then ZAP passive, nuclei (read-only templates), schemathesis | GET, HEAD, OPTIONS |
| Deep | Standard with ZAP active and nuclei's full set, then the out-of-band SSRF probe | GET, HEAD, OPTIONS, POST |

Deep cannot be saved on a target without ticking a confirmation, and the server checks it again
(`lib/targets/validate.ts`). A Deep scan is labelled Intrusive on its page.

**The crawl and the site map** (`lib/runners/katana.ts`, `lib/engine/sitemap.ts`). katana runs
twice: plain HTTP, then a headless browser, which sees what a single-page app requests once its
scripts have run. Forms are recorded and never submitted (a GET form becomes a URL with empty
parameters; a POST form is listed as "not requested"). The map is de-duplicated, held to the scope,
stored on the scan (`scan_urls`, migration 0002) and is what ZAP and the SSRF probe are pointed at.
The scan page shows it as a tree with the count of findings on each branch.

**OWASP ZAP** (`lib/runners/zap.ts`, `lib/engine/normalisers/zap.ts`). One container per scan,
run under ZAP's Automation Framework: import the crawl map, spider, passive scan, and on Deep the
active scan. Passive alerts about the whole site become one finding each; active alerts become one
finding per endpoint and parameter, with the request and response as evidence. A High that rests
only on a version banner is lowered to Medium, and the reason is written on the finding. Five
active rules are switched off: buffer overflow, format string and the entity expansion bomb
(their method is to crash or exhaust the target), the user agent fuzzer (noise), and DOM XSS
(needs a browser inside the ZAP container, not proven in the sandbox yet).

**nuclei** (`scanner-images/nuclei`, `lib/runners/nuclei.ts`). Our own image: the engine by
digest, nuclei-templates v10.5.4 by checksum, baked in, because a scan network has no route out.
Only HTTP templates are kept (anything else would bypass the proxy). Password guessing, credential
stuffing, token checks against third-party services, OSINT lookups and wordlist fuzzing are not
shipped at all. When the image is built every template is sorted by the request methods it sends
(`classify.awk`): of 10,527 HTTP templates, 7,891 send only GET, HEAD or OPTIONS and 10,426 send
nothing beyond those and POST. Standard ran 4,778 when the phase shipped and runs 2,038 now (exposures,
misconfigurations, takeovers, the generic vulnerability checks and the CVE templates for
vulnerabilities known to be exploited, read-only ones only, nothing tagged `intrusive`; the
product login-panel and technology fingerprints moved to Deep, see "Fixed after the phase
shipped"). Deep runs 10,426. The 101 templates that send PUT, DELETE,
PATCH or a method that could not be read are run by no profile. The hosted interactsh service is
off (`-no-interactsh`).

**testssl.sh** (`lib/runners/testssl.ts`). It speaks raw TCP and cannot use an HTTP proxy, so the
egress proxy gained a scoped TCP relay: on each registered port it pipes bytes to the one
registered host with that port. The destination is fixed when the proxy starts and nothing the
client sends can change it. Certificate trust problems are recorded as Info on a local host name,
where a self-signed certificate is the normal case, and at the tool's own severity elsewhere.

**schemathesis** (`lib/runners/schemathesis.ts`). When the target serves an OpenAPI document (the
crawl and the usual paths are checked), its GET operations are tested with generated input. GET
only, on every profile. The step checks the proxy log afterwards and discards its own results if
anything but a read was sent.

**The out-of-band SSRF probe** (`scanner-images/oob`, `lib/runners/oob.ts`). Deep only. A listener
runs on this machine for the length of the scan. For each parameter that is named like a URL or
holds one, the probe requests the page with the parameter set to the listener's address and a
random token. If the listener then receives that token, the target's server made the request: a
High finding with CWE-918, and the callback as evidence. Nothing goes to a third-party service.

**The egress proxy** (`scanner-images/egress-proxy`, now 0.2.0) gained four things:

- **A method allowlist per profile.** A request with a method the profile does not send is refused
  and logged, in a plain proxy request and in a tunnel that carries plain HTTP.
- **A rate ceiling** of 150 requests a second for the whole scan, whatever a tool was told. A
  request over the ceiling waits; it is never dropped.
- **Idle timeouts.** A tunnel that carries nothing for 10 seconds is closed and a request the
  target does not answer in 30 gets a 504 from the proxy. Without this one unanswered raw request
  held nuclei for a minute at a time (a Standard scan took 14 minutes; it now takes 4).
- **The scoped TCP relay** described above.

**The pipeline** (`lib/scan/run-scan.ts`, `lib/scan/tools/`). A scan is a loop over the profile's
tools. Only the first probe is critical: when a later tool fails, the scan carries on and its page
says which steps failed. A step that has nothing to do says why and is marked skipped. After every
step the proxy log is checked, and if the target was answering and has stopped, the scan stops
with a sentence saying so.

**Screens.**

- **Findings explorer** (`/findings`): filter by severity, status, category, tool and target, sort,
  search. The filters live in the URL.
- **Finding page** (`/findings/[id]`): what it is, why this severity, the evidence from each tool
  rule that reported it, how to fix it, references, details, and the history.
- **Status control**: New, Triaged, Confirmed, False positive, Accepted, Fixed. False positive and
  Accepted need a note. Every change is a history row and an audit entry.
- **Site map panel** on the scan page, and a Requests line that names the hosts the proxy refused
  and counts the requests it refused for their method.

**Two known-answer targets.** The planted app (`tests/fixtures/planted-app.mjs`), a small site
with six flaws put there on purpose, which the end-to-end tests start and scan. And OWASP Juice
Shop v20.5.0 by digest (`scanner-images/dev-targets/docker-compose.yml`), bound to 127.0.0.1.

## Changed from the plan

- **ZAP is not a daemon.** The roadmap said to start ZAP as a service and drive it over REST. It
  is run one-shot under the Automation Framework instead: one plan in, one report out, no API
  listening on the scan network and no API key to protect.
- **No OpenAPI import into ZAP.** It would make ZAP send the PUT and DELETE operations the
  document lists.
- **schemathesis is GET only on every profile**, Deep included. Generated POST bodies against an
  API create data. That waits for Phase 3, when a scan has an identity and a target built for it.
- **The out-of-band listener covers SSRF only**, and only for a target on this machine. A target
  elsewhere could not reach a listener bound to loopback, so the step is skipped with that reason.
- **The method rule was added.** It was not in the plan. See the first bug below.
- **Cross-tool de-duplication is left to Phase 5**, where the roadmap already puts correlation.
  ZAP and nuclei both report the exposed `.git/config`, as two findings.

## How it was proven

On a production build with the worker running, Windows 11, Docker Desktop.

| Check | Result |
|-------|--------|
| `npm run typecheck`, `npm run lint` | clean |
| `npm test` | 213 tests in 12 files, all passing (215 after the fixes at the end of this page) |
| `npm run build` | compiles |
| `npm run test:e2e` | 28 tests, all passing (7 from Phase 0, 11 from Phase 1, 10 new), about 23 minutes |

The last full run passed 21 tests and stopped at the off-scope test, which ran out of its default
30 seconds reading the proxy logs of two scans. With that one timeout raised, it and the six
tests after it were run on the same scans and passed. So all 28 passed when the phase shipped, in
two parts. After the fixes at the end of this page all 28 passed in one run, in 25 minutes.

### The planted app: the known answer

Each fixture in `tests/fixtures/` is real output from the pinned tool, recorded from a run in the
sandbox against this app.

| Planted flaw | Standard | Deep | Found by |
|--------------|----------|------|----------|
| Reflected XSS in `/search?q=` | not claimed | **High**, on parameter `q` | ZAP active (40012) |
| SSRF in `/fetch?url=` | not claimed | **High**, callback received | out-of-band probe |
| `/.git/config` served | Medium | Medium | nuclei `git-config`, ZAP 40035 on Deep |
| Unhandled error in `/api/items/{id}` | Low | Low | schemathesis (ST101) |
| No security headers | Medium and Low | Medium and Low | ZAP passive, nuclei |
| Versioned `Server` header, cookie without flags | Low, Info | Low, Info | httpx, ZAP passive, nuclei |

Six of six on Deep. Four of six on Standard, and the two it misses are the two that cannot be
found without sending an attack, which Standard does not do. Standard: 20 findings in about 4
minutes. Deep: 23 findings in about 6 minutes.

### The end-to-end tests (`tests/e2e/phase2.spec.ts`)

1. **Deep needs its confirmation.** The form shows the warning, refuses to save without the tick,
   saves with it.
2. **Standard only reads.** A Standard scan of the planted app finds the exposed file, the missing
   headers and the API error, and does not claim the XSS or the SSRF. The planted app counts the
   methods it receives: GET, HEAD and OPTIONS, nothing else. The proxy log agrees.
3. **Deep finds every planted flaw**, with evidence, and the planted app never receives PUT,
   DELETE or PATCH.
4. **The off-scope test.** The planted app's front page links to `off-scope.example` and to the
   next port on this machine. From the stored proxy log, for both scans: every request the proxy
   let through went to the registered host and port. The log shows two layers at work. The
   crawler is told to stay on the registered host name, so it never asked for the other host at
   all. The other port has the same host name, so the crawler did ask for it, and the proxy
   refused. A real server listens on that other port and counts what reaches it: zero. The scan
   page lists every address that was refused.
5. **Rule 9.** The planted app sets a session cookie. Its value is in no stored evidence, no
   finding text and no log line, checked by a query over everything the scans stored.
6. **The explorer** filters by severity and tool, keeps the filter in the URL, and searches.
7. **The finding page and the status control.** False positive is refused without a note, saved
   with one, shown in the history, and drops out of the open list.
8. **A real Next.js app.** A Standard scan of Qaphela's own dashboard: 717 URLs mapped, 13
   findings in about 6 minutes, no step failed, and the proxy log shows it only read. The list:
   no Content-Security-Policy, no anti-clickjacking header, `X-Powered-By: Next.js`, error and
   debug text on some pages, a private IP address and timestamps in pages (the dashboard shows
   scan data, so some of this is the scanner reading its own reports), and one High from ZAP,
   "PII Disclosure", on a finding page. That High has not been triaged. ZAP's rule flags any run
   of digits that passes a card-number checksum, and the page is full of digests and ids, so it
   is probably a false positive, but it was not checked by hand. *(Since checked and the
   header findings fixed: see "Fixed after the phase shipped".)*
9. **Small screens and dark mode.** No new screen scrolls sideways at 1280, 820 or 360px.
10. **Audit.** The status change is in the audit log.

Screenshots: `screenshots/phase-2/` (on this machine only; the folder is in `.gitignore`). The
target form with the Deep warning, the Standard and Deep scan pages, the explorer, the finding
page in light, dark and at 360px, the Next.js scan, and from the runs by hand the two Juice Shop
scans, the SQL injection finding and the HTTPS scan.

### Juice Shop: the first accuracy number

OWASP Juice Shop v20.5.0, by digest, on `127.0.0.1:4380`, scanned as a visitor who is not logged in.

| | Standard | Deep |
|---|----------|------|
| Time | 5 minutes | 22 minutes (ZAP's active scan is 17 of them) |
| URLs mapped | 86 | 112 |
| Requests forwarded | 7,175 | 24,533 (20,269 GET, 3,956 POST) |
| Refused for the method | 12 POST (the app's own scripts, in the crawler's browser) | 3 POST to other hosts; no PUT, DELETE or PATCH was attempted |
| Findings | 17: 5 Medium, 4 Low, 8 Info | 18: 1 High, 5 Medium, 4 Low, 8 Info |

What Deep found, by class:

- **Injection: SQL injection in `/rest/products/search?q=`** (High, CWE-89, ZAP 40018). This is
  the product search injection Juice Shop is known for. The evidence is the request with `'(` in
  `q` and the 500 it caused. ZAP's own confidence is Low and the finding says so: it is an
  error-based signal, not yet confirmed by a second method (Phase 5).
- **Security misconfiguration:** no Content-Security-Policy, a CSP directive with no fallback,
  `Access-Control-Allow-Origin: *`, `X-Content-Type-Options` missing on some responses.
- **Information disclosure:** the Prometheus metrics endpoint open at `/metrics`, error pages
  with stack details at `/api`, a private IP address and timestamps in
  `/rest/admin/application-configuration`, which answers without a login.
- **Info:** `robots.txt`, `security.txt`, the Swagger UI, the product itself identified.

What it did not find, and why. Juice Shop has about a hundred challenges. Most need a login, a
second account, a request body, or a browser that runs the page, and nothing in Phase 2 has any of
those:

- **Reflected and DOM XSS.** Juice Shop's are in the Angular front end (`/#/search?q=`). The
  fragment never reaches the server, so a scanner that reads responses cannot see it. It needs
  the browser verifier (Phase 5).
- **Broken authentication and broken access control** (the login injection, other users'
  baskets, the admin section). No identity, no POST body testing. Phase 3.
- **The login SQL injection.** It is a POST with a JSON body. ZAP only attacks what is in its
  site tree, and the tree holds only what the crawl requested, which is GET.
- **Vulnerable components.** That is the dependency scan. Phase 4.
- **XXE, file upload, SSRF.** Each needs an authenticated POST.

So the first accuracy number, said plainly: without a login, Deep finds the one injection that
can be reached with a GET, and the misconfiguration and disclosure classes. One false positive
was stored: ZAP's "Session ID in URL Rewrite" is the socket.io session parameter.

Juice Shop's memory during these runs is the first item under "What was not proven". It stayed up
for both, with a heap raised to 6 GB, and reached 5.6 GB at the end of the Deep run.

### Also checked by hand

- **An HTTPS target, end to end.** A Recon scan of a local HTTPS server with a self-signed
  certificate and old protocols enabled: testssl.sh ran through the relay in 142 seconds and
  stored 12 findings (TLS 1.0 and 1.1 offered, CBC suites, no HSTS; the certificate problems as
  Info because the host is local). This closes "an HTTPS target has not been scanned end to end"
  from Phase 1.
- **No containers or networks are left** after any scan above, finished, failed or stopped.

## Bugs the tests caught, now fixed

- **Standard was not read-only.** The first full Standard scan was checked against the proxy log
  and had sent 279 POST requests, a DELETE, a PURGE, a PROPFIND and a TRACE: nuclei templates in
  the "safe" directories that probe with those methods. The interface said "Only reads". Fixed in
  two layers: templates are now selected by method when the image is built, and the proxy refuses
  what the profile does not send. After the fix the same scan sent 7,017 GET, 6 OPTIONS and 3
  HEAD, and the proxy had nothing to refuse for its method.
- **The crawler's browser presses buttons.** In the Recon scan of Qaphela's own dashboard the
  headless browser tried a POST, which on this dashboard is a server action. The proxy refused it.
  Before the method rule it would have gone through.
- **A session cookie reached the step logs.** Redaction covered `Set-Cookie` but not the `Cookie`
  request header inside a tool's JSON output, nor a cookie a tool quotes on its own ("Extracted:
  sid=..."). 13 log lines and one finding description held the planted cookie's value. Both shapes
  are now masked, with tests built from the real lines.
- **A scan carried on against a target that had died.** A probe crashed the planted app (a bug in
  the fixture) and nuclei ran for minutes against nothing. The pipeline now checks the proxy log
  after each step and stops when the target has stopped answering.
- **One finding became a new finding on every scan.** A nuclei template that tries several paths
  stops at its first hit, and which path that is changes from run to run. The finding's identity
  is now the template and the URL nuclei was given, not the path that happened to match.
- **ZAP's results were lost on a large site.** ZAP's report carries the whole body of every
  response behind every alert. On Qaphela's own dashboard (717 URLs) that was more than could be
  read back, the step failed with "wrote no report", and the first version of the test did not
  notice. Each body is now cut to the part around the evidence inside the container, before the
  report is printed, and the test checks that no step failed.
- **The site map repeated itself.** Juice Shop's polling endpoint was listed forty times, once
  per timestamp. A URL is now listed once per method, path and set of parameter names.
- **The scan page hid most of the refused addresses** behind "and 16 more". It lists them all
  now (the summary keeps at most 50): that list is how a reader checks where a scan was stopped.
- **The proxy refused legitimate probes.** With the whole origin in scope it still rejected paths
  with encoded separators or dot segments. Those checks now apply only when the scope is narrower
  than the origin, where they matter.

## What was not proven, and what is known

- **A scan can exhaust a fragile target, and one did.** Juice Shop v20.5.0 keeps about half a
  megabyte for every request that falls through to its single-page fallback or its error handler
  (measured: 1,500 plain GETs to a path that does not exist grow it by about 850 MB, at any
  concurrency, and it is never freed). A Standard scan sends about 7,000 requests, most of them
  nuclei asking for paths that do not exist, and with Node's default heap Juice Shop ran out of
  memory at the end of the scan. Twice. The compose file now gives it a 6 GB heap so a scan can
  finish (it reached 3.1 GB on Standard and 5.6 GB on Deep); that does not fix the leak and it is
  not something a real target would have. What
  Qaphela does today: the rate ceiling (which does not help here, the cost is per request, not
  per second), and the stop when the target stops answering (which worked, but only after the
  fact). What it should do is send less: choose templates by the technology that was detected,
  and take a request budget per target. Both are now on the roadmap under Phase 5. Until then,
  the profile descriptions say how many requests to expect, and Standard should be pointed at a
  staging copy before it is pointed at anything that matters. *(Partly addressed the same day:
  see "Fixed after the phase shipped".)*
- **Inside TLS the proxy cannot see a method or a path.** For an https target the method rule
  rests on template selection and each tool's settings, not on the proxy. Host and port are
  always enforced.
- **A browser crawl runs the target's own JavaScript.** Over plain HTTP the proxy refuses any
  write it tries. Over HTTPS it cannot, so the crawl may send what any visitor's browser sends.
- **Deep sends POST.** A POST can change data. Deep is opt-in, confirmed, labelled, and never
  sends PUT, DELETE or PATCH, but "never destructive" for a POST rests on the tools' own rules
  (ZAP's active scan rules, nuclei's templates), which were chosen, not audited one by one.
- **Method classification reads the template's text.** A template whose method could not be read
  is left out, not guessed. One that builds its request line from a variable in a way the
  classifier does not recognise would be classed by the lines it can see.
- **Your own app at `localhost:3000` was not scanned.** It is not registered, and registering a
  target is the authorisation. The Qaphela dashboard stood in as the real Next.js app again.
- **No target outside this machine has been scanned.** The out-of-band probe in particular only
  works for a target that can reach this machine's loopback.
- **ZAP and nuclei overlap.** The same exposed file, missing header or cookie flag is reported by
  both as separate findings. Phase 5 links them.
- **ZAP's "Session ID in URL Rewrite" on Juice Shop is a false positive** (it is the socket.io
  session parameter). When the phase shipped it was stored as the tool reported it, at Medium.
  It is now stored at Info with the reason: see "Fixed after the phase shipped".
- **No authenticated scanning.** Everything here sees the target as a visitor who is not logged
  in. Phase 3.
- **DOM XSS is not tested.** ZAP's rule for it is off until a browser inside the ZAP container is
  proven in the sandbox. Phase 5's browser verifier is the better home for it.
- **The planted app is small.** Six flaws on seven URLs is a known answer, not a benchmark. Its
  job is to fail the build when a tool stops finding what it found yesterday.
- **Scans are slow to wait for.** The end-to-end suite spends most of its time inside three full
  scans. Deep on Juice Shop took 22 minutes.
- **The browser crawl asks for Google's services** (Chrome's own background calls). The proxy
  refuses them, and they show in the refused list of every scan.
- **CI has still not run.** There is no remote yet.

## Fixed after the phase shipped (2026-12-15)

The phase left a list of things its own testing had found. These were fixed the same day.

- **The dashboard's own findings.** The Standard scan of Qaphela's dashboard reported no
  Content-Security-Policy, no anti-clickjacking header and `X-Powered-By: Next.js`. Fixed:
  `proxy.ts` sets a Content-Security-Policy with a fresh nonce on every page (scripts run only
  with the nonce, nothing may frame the dashboard, forms post only to it), `next.config.ts`
  sends `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, the three
  cross-origin policies, `X-Permitted-Cross-Domain-Policies` and `Permissions-Policy` on every
  response, gives the API and the static files a policy that allows nothing, and switches
  `X-Powered-By` off. The dialog primitive adds one style element while it is open; it gets the
  nonce through `get-nonce`, the package it already read it from (now named in `package.json`,
  nothing new is installed). Checked in a real browser over every screen, with a dialog opened
  and the theme switched: nothing blocked.
- **The rescan.** A Standard scan of the dashboard after the change: the three findings are gone,
  but the policy was missing on one address (`/api1`, a 404 page the matcher skipped because it
  starts with "api") and the API's policy had no `form-action`. Both were fixed, and a last scan
  (8 minutes, 8 findings) no longer reports either.
  What a scan of the dashboard still reports, and why:
  - *Recommended security headers are not set* (nuclei, Info): `Strict-Transport-Security`. The
    dashboard is served over plain HTTP on this machine, where a browser ignores that header. It
    belongs with HTTPS, when Qaphela is deployed (Phase 11).
  - *PII Disclosure* (ZAP, High). Checked by hand this time: it is a false positive. The page is
    a scan page showing the proxy log of a Juice Shop scan, and the "card numbers" are Juice
    Shop asset paths such as `/assets/6838955282856250676`, long runs of digits that happen to
    pass the card checksum.
  - *Application Error Disclosure*, *Debug Error Messages*, *Private IP Disclosure*, *Timestamp
    Disclosure* (ZAP): the Findings pages showing the evidence of other scans (Juice Shop's SQL
    error page, for one). The scanner is reading its own reports.
  These are stored as the tools reported them. Nothing marks them False positive automatically:
  a person does that, with a note (rule 4).
- **The site map filled up with paths that do not exist.** The map holds 2,000 URLs and kept
  whichever came first. On the dashboard, whose pages quote the paths of other scans, katana cuts
  thousands of "paths" out of page and script text, and they pushed real links out: `/targets`
  was found and then dropped, and ZAP was handed 8 URLs. The end-to-end test caught it. When there
  are more URLs than the map holds, it now keeps real links and answered pages first, then paths
  guessed from text, then pages that answered 404. The same scan now hands ZAP 300 URLs, which is
  its limit. A site with this much quoted text still fills the map, and the step log says so.
- **Standard sends less.** nuclei's Standard list went from 4,778 templates to 2,038: the
  fingerprints for other products' login panels and technologies are most of what asks a target
  for paths it does not have, and they find little that a missing header or an exposed file does
  not. They still run on Deep. Measured on Juice Shop: 5,650 requests forwarded instead of 7,175,
  16 findings instead of 17, and it finished on Node's default heap, which it did not do before
  (twice). The margin is thin: the container reached 2.45 GB, and that is one run. The compose
  file keeps the 6 GB heap because Deep needs it. On the planted app Standard still finds the
  four planted flaws it should (18 findings; the two fewer are fingerprints). Choosing
  templates by detected technology and a request budget per target are still open (Phase 5).
- **The socket.io false positive.** ZAP's "Session ID in URL Rewrite" on a socket.io polling
  address with the parameter `sid` is now stored at Info, with a sentence saying why: that id
  names a transport connection, not a login session. Anywhere else the rule keeps ZAP's severity.
- **The target form** no longer carries the dead "(not built yet)" branch for profiles.

## Running it

```
npm run db:migrate       # applies 0002 (the site map)
npm run images:build     # the proxy, nuclei with its templates, the out-of-band listener
npm run build
npm run start            # the dashboard, http://localhost:4310
npm run worker           # in a second terminal
```

Pull the other images from the Integrations screen (katana, ZAP, testssl.sh, schemathesis). ZAP
is 2.3 GB.

The known-answer targets:

```
node tests/fixtures/planted-app.mjs 4393
docker compose -f scanner-images/dev-targets/docker-compose.yml up -d --wait   # Juice Shop, port 4380
```

Register `http://localhost:4393/` or `http://localhost:4380/` as a target, choose a profile, press
Scan. Both are deliberately vulnerable and bound to this machine only.
