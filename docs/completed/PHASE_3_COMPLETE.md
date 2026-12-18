# Phase 3 complete: identities, access control and session testing

Completed 2026-12-18. Phase 3 was built in parts (ROADMAP.md), and this page records each part as it was built,
in that order. The last section, "Where Phase 3 ends", says what was decided at the end, what was run on the
final code, and every limit that is left.

## 3A. The foundation (built 2026-12-15)

A scan can sign in with test accounts and look at the target as each of them. It finds nothing new
about access control yet: comparing what each identity can reach is 3B. This part is what 3B needs.

### What was built

**The two proxy gaps are closed** (`scanner-images/egress-proxy`, now 0.3.0).

- *Inside TLS.* The proxy opens each tunnel with a certificate authority made for that scan
  (`certs.ts`). Its key exists only in the container's memory. Methods, paths and Host headers are
  held to the profile on https as on http. The target's own certificate problems are still reported,
  on the scan page and by testssl.sh, which keeps its raw relay.
- *The Host header.* Only a registered host or a name under `.invalid` passes.

**The credential vault** (`lib/vault`). AES-256-GCM. The key is `QAPHELA_SECRET_KEY` in the
environment, never in the database. Each credential is bound to its identity and to the origin it was
saved for: change the target's address and the credential must be entered again. Up to five
identities per target, each confirmed as a dedicated test account, checked on the server.

**Signing in** (`scanner-images/egress-proxy/identity.ts`). By form (hidden fields such as a CSRF
token included), by JSON, with a fixed header, or with a copied cookie. The proxy signs in and holds
the session. Each identity has its own port on the proxy, so **no scanner is ever given a
credential**, and the proxy masks new cookies before a tool sees them. The credential reaches the
proxy on its stdin, not in its environment or command line, and Docker keeps no log of that container.

- A check address must fail without the session and pass with it, or the sign-in is refused.
- A dropped session is renewed. At most three sign-ins per identity per scan, then it stops.
- No credential goes to an https host whose certificate is not trusted, unless it is this machine.
- **Check sign-in** tries one identity without a scan.

**Signed-in steps** run after the visitor's crawl (last, until 3B): sign in, crawl, and on Standard and Deep a passive ZAP pass over only
the pages that identity reached and nobody before it. Three limits hold on every profile, in the
proxy: only GET, HEAD and OPTIONS; nothing that looks like a sign-out; nothing whose address looks
like it deletes, cancels or resets. What was not opened is listed on the scan page.

**Recorded requests** (`exchanges`, migration 0003). What the crawl and each identity requested, with
the answer, cleaned by `lib/traffic/clean.ts` first. Up to 16 KB of a text body, 500 requests per
identity, kept for a target's five latest scans. Shown at `/scans/[id]/requests`.

**HAR and Burp import.** Out-of-scope requests are dropped, credentials stripped, and response bodies
never kept, because the recording was made as a real session. Its GET addresses start the next crawl.

### Bugs found while building it

- **httpx took a plain http site for a broken https one.** It tries https first, and the proxy now
  completes that handshake itself. When the target speaks no TLS, the proxy now breaks the connection.
- **A long scan could overlap the next one.** Queue jobs expired after 15 minutes, less than a Deep
  scan can take, and the queue would then start another. The limit is now 6 hours.
- **A connection that never opened was waited for without limit.** About one sign-in in a hundred
  hung. Docker Desktop's host gateway sometimes swallows a new connection, and a request's timeout in
  Node starts only once it is connected, so our 30 seconds never began. A firewall that drops packets
  would have done the same to any scan. The proxy now gives a connection 5 seconds and tries once
  more, for sign-ins, scanner requests and the raw relay. Nothing has been sent by then, so a sign-in
  is never repeated by this. Afterwards: 190 sign-ins in a row, none hung, one recovered in 5.5 s.
- **The first command to the proxy was sometimes unreadable.** The Docker client library sends a
  request body while the connection is being switched over, and it could land in the container's
  stdin. The worker now opens that stream itself, with no body and a time limit.
- **A long parameter list pushed the scan page wider than a phone.** It now wraps.
- A closed branch of the site map could show its arrow as open.

### How it was proven

On a production build with the worker running, Windows 11, Docker Desktop.

| Check | Result |
|-------|--------|
| `npm run typecheck`, `npm run lint`, `npm run build` | clean |
| `npm test` | 257 tests in 15 files, all passing |
| `npm run test:e2e` | 35 tests, all passing, 38.4 minutes |

`tests/e2e/phase3.spec.ts`, against the planted app, which now has two accounts:

1. **The target's own count, not Qaphela's word.** In a Standard scan as two identities the app
   received three writes, all sign-ins: one per identity, and one more after it was made to forget
   user B's session in mid-crawl. No sign-out, no deletion, although the pages link to both.
2. **Something only a signed-in user can see.** A private address on `/account/settings` was found,
   marked as seen by user A. The signed-out steps did not find it.
3. **No credential in the database.** A full dump holds neither password, no session value the app
   issued, and not the secret planted in the HAR file.
4. **https.** A Recon scan signed in over TLS with the same limits. By hand, a Standard scan over
   https ran every tool with no failed step.
5. A wrong password is sent once, and the page says what was wrong.

### What is not proven, and what it cannot do

*As it stood when 3A was built. Several of these were closed with 3B, see below.*

- **Only the planted app has been scanned signed in.** No real application yet, and no Deep scan with
  an identity. That Deep stays read-only while signed in rests on the proxy's rule and unit tests.
- **The import was tested with files written for the tests**, not with an export from a real browser
  or from Burp.
- **The guard reads addresses, not intentions.** A link that changes something under an innocent name
  is opened. This is why only dedicated test accounts are accepted.
- **Single-page apps that keep a token in browser storage** are only partly covered: their API calls
  carry the session, but their scripts do not know they are signed in, so some screens never appear.
- **No sign-in with a second factor, a CAPTCHA, or through another host** (single sign-on). Use a
  cookie or a token for those; neither can be renewed during a scan.
- **WebSockets are not passed through**, and the proxy speaks HTTP/1.1 to the target.
- Redaction goes by names and known shapes. A secret under an ordinary name in a page body can be
  stored in a recorded request.

---

## Signing in to accounts that are harder to sign in to (built 2026-12-15, with 3B)

- **Two-factor codes** (`scanner-images/egress-proxy/otp.ts`, RFC 6238). The person saves the test
  account's setup key, encrypted like the password and never shown again. Qaphela makes the codes. The
  code can go in the same form, in a second form, or in a second JSON request that brings back what the
  first one answered. A server takes each code once, so a refused code is tried once more with the next
  one, and no further.
- **By hand, in a browser window** (`lib/identities/browser.ts`). For a CAPTCHA, single sign-on or a
  passkey. The worker opens the installed Chrome or Edge with a new profile, the person signs in, and
  presses **I am signed in**. What is kept is what that browser sends to the target. What it sends to
  the sign-on provider is never read. The profile is deleted, also after a crash. No port is opened.
  **Qaphela does not solve a CAPTCHA and does not hide that the window is automated.**
- **The guard reads links too.** An address behind the words "Delete order" is refused while signed
  in, however innocent the address looks. It reads the text, the title, the label and the picture's
  alternative text, in the proxy, before the crawler sees the page.

## 3B. Reading what is not yours (built 2026-12-15)

**The engine** (`lib/engine/access.ts`, `access-parts.ts`, `access-findings.ts`). It asks for the same
thing as each identity and as a visitor, and compares. Only GET, only records of the test accounts,
and one that does not exist. No list of numbers is ever walked through.

- **Proof is a private text**: something made up, put in one test account's own records. A finding is
  verified when that text reaches somebody else, twice, and a request for something that does not
  exist does not show it. A `200` alone is never a finding.
- **Objects** (CWE-639, high), **functions** (CWE-285, high), **fields** (CWE-213, medium).
- **Identifiers** in the path, the query and a header: numbers, UUIDs, hex and readable names. That one
  is easy to guess is written down as making it worse, not as the weakness.
- **Inconsistencies:** a record refused on one route, version or format and given on another, and a
  page the interface hides from a role that the server still answers.
- **A record without a private text.** When two accounts get the same record and a visitor does not, it
  can belong to one of them at most. That is asked in the table, first in the list. If a person says it
  is not shared, the next scan reports it as medium and not verified.
- **Evidence** holds the private text. Every other value is masked and not stored.

**The access table** (`/targets/[id]/access`, tables `access_rules` and `access_routes`, migration
0004). Routes down, readers across, what happened, and what a person decided. A decision is audited and
the next scan goes by it.

**The route inventory** (`lib/engine/routes.ts`) reads the Next.js `app` and `pages` trees from the
project's folder. A route that nothing links to and whose name says it does something (`cron`, `send`)
is listed and not opened. Laravel: see "3F: Laravel" below.

**The order of a scan changed.** Crawl, then sign in and compare, then the tools that send thousands of
requests. Those tools get only what a visitor reached.

### What real scans taught us

Each of these passed the unit tests at first, and was found by running a scan and reading the result.

- *The planted app, first run:* the second account's crawl was started from the first one's addresses,
  so its leaks looked like ordinary links. The recorder kept only one request per address. Random
  tokens counted as words when two pages were compared.
- *A finding named one person's record and showed another's as evidence.* Its text came from the first
  observation in a scan and its evidence from the last. This touched every tool. Both now follow one
  rule.
- *Juice Shop, Standard:* an imported address was tried only as the first account that reached it. And
  any customer can open any basket there, which the table showed as a plain "Allowed". A basket holds no
  private text, which is why the question above was added.
- *Juice Shop, Deep:* after 12,605 requests from one tool, a sign-in took more than 40 seconds, and the
  whole signed-in half was lost. Hence the new order.
- *Eight ordinary public addresses* asked for a decision beside the one that mattered, because they
  were in the recording. What the browser crawl comes to by itself now counts as linked.
- The identity form remembered the choices made for the account before.

### Juice Shop v20.5.0, signed in as two customers

One account has two-factor codes. The recording came from Chrome, driven by Playwright.

| | Standard | Deep |
|---|---|---|
| Time | about 7 minutes | 22 minutes |
| Failed steps | none | none (the first try failed, see above) |
| Findings | 15: 4 medium, 4 low, 7 info | 17: 1 high, 4 medium, 4 low, 8 info |
| Access control, proven | none | none |
| Access control, asked | `/rest/basket/{id}` | `/rest/basket/{id}` |

The basket is a known flaw and was **asked, not proven**. Addresses are checked properly there, and
nothing was said about them. The high finding is the known SQL injection in the product search, not
verified: that is Phase 5. **Missed:** what no link and no recording led to, such as the user list at
`/api/Users`. With the source or a fuller recording it would be in the table.

### How it was proven

On a production build with the worker running, Windows 11, Docker Desktop.

| Check | Result |
|-------|--------|
| `npm run typecheck`, `npm run lint`, `npm run build` | clean |
| `npm test` | 308 tests in 18 files, all passing |
| `npm run test:e2e` | 44 tests, all passing on the same build, in two runs (see below) |

The full end-to-end run passed 33 tests. Two failed on mistakes in the tests themselves (a project
looked up by part of its name, a wrong count) and kept 9 more from running. The tests were corrected,
the product was not changed, and both Phase 3 files were run again in full: 13 of 13. The two Juice
Shop tests run only on request and passed on this build with Standard. The Deep scan in the table ran
one build earlier, before the last change to which addresses count as linked.

`tests/fixtures/access-app.mjs` is one app in two copies. In the vulnerable copy all seven planted
reads with a private text are proven, and the two without one are asked. **In the fixed copy nothing is
reported.** The app's own counters show that no stranger's record was asked for, no job was started and
nothing was written. `tests/e2e/phase3-sign-in.spec.ts` signs in with two-factor codes, then through
single sign-on in a real Chrome window. `tests/e2e/juice-shop.spec.ts` repeats the table above when
`JUICE_PROFILE` is set.

### What is not proven, and what it cannot do

- **No real CAPTCHA and no real sign-on provider** has been tried. The test's provider is a stand-in.
  Some, such as Google, may refuse an automated window. A session made by hand cannot be renewed.
- **No Burp export and no file saved from Chrome's own tools.** Burp is not installed here.
- **crAPI has not been run yet** (Phase 3D).
- **Without a private text a leak cannot be proven**, only asked about.
- **Identifiers in a request body, and reads made with POST, are not compared.**
- **Reading only.** Whether a record can be changed is Phase 3D.
- **The guard reads the page as it was sent.** A button that a script builds, or a link in another
  language, is not recognised. Use dedicated test accounts.
- **Single-page apps that keep a token in browser storage** are only partly covered: their API calls
  carry the session, but their scripts do not know they are signed in. A recording helps.

## 3C. Headers, origins and sessions (built 2026-12-16)

Built in two steps: the proxy fix first, on 2026-12-15, then the checks and a harder proxy.

### First step: the gap

The proxy checked the method, path and Host header of each request. A request can name them a second
time, and many frameworks and reverse proxies believe the second one. Shown on the old proxy with a
local target: a POST with `X-HTTP-Method-Override: DELETE`, a GET with `X-Original-URL: /admin`
outside the scope, a signed-in GET with `X-Original-URL: /logout`, and an `X-Forwarded-Host` naming
another site all reached the target.

### First step: what was built

- **One policy** (`scanner-images/egress-proxy/routing.ts`, proxy 0.6.0): an explicit list of method,
  path and host headers, and of method fields in the query and the body. What they name must pass the
  rules the request line passes. It applies on every profile, to plain and TLS requests, to the
  proxy's own session requests and to sign-in.
- **Bodies are read before they are sent.** One over 1 MiB, or compressed, is refused, because it
  cannot be checked.
- **Forwarded hosts are stricter than Host:** a registered host, and its registered port if one is
  given. A name under `.invalid` does not pass, because a cache could keep the answer.
- **An identity cannot use such a header** to carry its credential.
- **A backslash counts as a separator** when the proxy looks for `..` in a path.
- The scan page and the step log say how many requests were refused for this.

### First step: what was tested

| Check | Result |
|-------|--------|
| New tests on the old proxy | 48 of 65 failed; the 17 that passed were legitimate traffic |
| `npm test` | 375 tests in 19 files, all passing |
| `npm run typecheck`, `npm run lint`, `npm run build` | clean |
| `npm run test:e2e` | 44 passed, 2 skipped (Juice Shop, run only on request) |
| Nine nuclei templates through both proxy images | 33 requests reached the target before, 30 after |

### First step: what it cost

- **Four nuclei templates left the Deep list** (10,426 to 10,422), because they ask for PUT or PATCH
  through an override: `CVE-2022-0968`, `CVE-2024-4439`, `CVE-2026-88804`, `wp-footnote-xss`.
  Standard stays at 2,038.
- **Twelve templates send `X-Forwarded-Host`**, six of them on Standard. Where they name another site
  the request is refused, so cache poisoning through that header is not tested until 3C has its own
  checks with a cache key. In the end-to-end scans that are still stored, 21 requests were refused,
  all for this reason.
- It left four limits: names that are not listed, calls inside calls, `X-Forwarded-For` and
  `X-Forwarded-Proto`, and the testssl relay. The second step narrows all four.

### Second step: the four limits

| Limit | Now | What remains |
|-------|-----|--------------|
| An application's own override | Names shaped like an override are caught, and a person can enter the application's own on the target form | An oddly named one that nobody enters |
| Calls inside calls | GraphQL mutations and stored operations are refused. Each call in a batch must pass the rules for method, path and site | A batch format the proxy does not know |
| `X-Forwarded-For`, `X-Forwarded-Proto` | A public address that could be somebody's, and a false scheme or port, are refused. Loopback, private and example addresses pass | Nothing known |
| The testssl relay | Open only during the testssl step, to the first container that connects, for TLS only, up to 256 KB | What is inside that TLS cannot be read |

### Second step: the checks

- **Headers** (`lib/engine/header-checks.ts`). What answers miss: CSP, framing, nosniff, HSTS, cookie
  flags. Filed under ZAP's own names, so both tools give one finding. Then which request headers the
  server believes: Host and the forwarded headers, rewrite headers, Referer, `X-Forwarded-For`, and
  CORS with credentials. Each has a control and must show the same thing twice. Recon does only the
  first part and sends no test header.
- **Cache safety.** The proxy itself adds a fresh cache key to every such request, so no check can
  leave it out. Where a cache ignores the query, the tests that could leave a page behind are not run,
  and the log says so.
- **Sessions** (`scanner-images/egress-proxy/session-check.ts`), on Standard and Deep. Made-up, wrongly
  signed, unsigned and expired tokens, the token's lifetime, whether the identifier changes at sign-in,
  and whether signing out ends the session on the server. It runs inside the proxy, so no session
  leaves it. It signs in once more and signs out once, of that session only.

### Second step: how it was proven

| Check | Result |
|-------|--------|
| Vulnerable copy, Standard scan | every planted flaw found, no page left in the cache for a visitor |
| Fixed copy, Standard scan | nothing from either new step |
| Secrets | no password, session or token in a full dump of the database |
| testssl.sh through the new relay | 170 checks, no refusal |
| New routing tests on the first step's policy | 41 of 122 failed; all pass now |
| `npm test` | 450 tests in 20 files, all passing |
| `npm run typecheck`, `npm run lint`, `npm run build` | clean |
| End to end | 49 passed and 2 skipped (Juice Shop, run only on request), over two runs |

The full end-to-end run had 40 passes and one failure: Phase 1 expected 3 findings from a Recon scan,
which now also reports five missing headers and cookie flags. They are real. The test was corrected,
nothing else was changed, and its file then passed whole, with the 8 tests that had not run.

An earlier full run was thrown away: two old workers were still taking jobs from the queue.

### Second step: what it cost

Every nuclei template's requests were read against the old and the new policy, without sending them.
Standard loses nothing. On Deep, 13 more templates have a request refused: six GraphQL
(`CVE-2019-9879`, `CVE-2019-9881`, `CVE-2025-24786`, `CVE-2026-34976`, `CVE-2026-75650`,
`graphql-array-batching`), one batch with a PUT (`CVE-2022-24112`), three with a public client address
(`CVE-2023-26802`, `CVE-2024-35584`, `CVE-2026-0692`), one with a false scheme (`CVE-2025-64525`) and
two whose inner call names another site (`CVE-2026-25123`, `CVE-2026-63030`).

### What is not proven, and what it cannot do

- **A rightly signed token that has ended** cannot be made without the server's key. A server that
  checks the signature and ignores the end is not caught.
- **Signing out** is tested only for a form or JSON sign-in with a sign-out address.
- **CORS stays "unverified".** The header is shown twice, but whether a browser sends the cookie
  depends on SameSite, which is not tested.
- **A cache is recognised by what it says in its headers.** A silent one that also ignores the query
  would not be noticed beforehand.
- The checks were proven on our own app and have not been run on Juice Shop.

### After it: one worker at a time (built 2026-12-16)

Testing 3C showed that a worker left over from before an update took new scans and failed them. Also, a
worker that started marked the running scan of another live worker as failed and removed its containers.

- **A worker holds a lock in Postgres** (`lib/scan/worker-lease.ts`), which is freed when it dies. One
  started later asks it to step down. It takes no new job, finishes its scan and ends. Only then does
  the new one clear leftovers and take jobs.
- **No scan is lost to an update.** One queued before the worker started is planned again by that
  worker. One queued later with other steps means the worker is behind: it puts the scan back in the
  queue, says so, and ends with code 1.
- **Proven with real processes** (`tests/e2e/worker.spec.ts`), in a database of its own: a handover
  during a scan, a worker that missed an update, one killed mid-scan, three started together, and a
  cut database connection.

What it does not do:

- A worker from before this change does not know the lock. Stop it by hand, once.
- A worker notices that it is behind by the list of steps. Where an update changes a step and not the
  list, it goes on with the old code until a new worker is started.
- Nothing starts a worker by itself. Until one is started, the scan stays queued, and its page says so.

## 3D, slice 1: the safeguards for changing what is not yours (built 2026-12-16, reviewed)

**No scan changes anything yet.** This slice is what has to hold before one may: the setting, the
recipes, the proxy's ledger and the clean-up. The step that makes records and lets another identity try
to change them is slice 2, and so is account recovery. No roadmap item of 3D is finished by this slice
alone.

### What was built

- **The disposable setting.** Off by default, with its own box on the target form. Deep does not turn it
  on. Only for `localhost`, loopback and private network addresses. The server checks it, a new address
  needs a new tick, and turning it on or off has its own line in the audit log.
- **Write recipes** (`/targets/[id]/writes`). How one kind of record is made, read back, changed and
  deleted. Proposed from imported traffic or an OpenAPI file in JSON, and used only after a person
  checked it and ticked a box. A new address, a new scope or turning the setting off takes every
  confirmation away.
- **The "never" list** (`scanner-images/egress-proxy/recipes.ts`). Accounts, roles, permissions,
  passwords, payments, messages and settings, by address and by field name. They cannot be confirmed and
  are listed as "Needs manual testing". The form, the server, the worker and the proxy use this one file.
- **The ledger** (`scanner-images/egress-proxy/ledger.ts`). The only way a change leaves the proxy:
  while the write step is open, exactly as confirmed, at most 60 per scan, and only to a record whose
  creation this proxy saw and read back. The owner reads the record again before every change. One delete
  per record is kept back for cleaning up.
- **Scanners get nothing from it.** Their ports refuse writes as before, the write step open or not. Only
  the worker's own channel reaches the ledger.
- **Asked three times.** When the scan is queued, again by the worker against the target as it is then,
  and by the proxy for itself. If anything changed in between, the proxy is started without a ledger and
  the scan's log says why.
- **Records are written down before they are made** (`lib/writes/canaries.ts`). They are removed when a
  scan ends, fails or is cancelled, and by the next worker after a crash. That worker's proxy can only
  delete, and only after reading the random marker back. The scan page lists what was removed and what
  was left.

### How it was proven

- **Real sockets** (`tests/unit/write-proxy.test.ts`), against an application that does whatever it is
  asked, so a refusal is proven by what did not arrive: a target that is not disposable, unknown ids, the
  cap (also with ten requests at once), override headers and fields, protected fields, scanner ports, a
  record whose id went to somebody else, and a server that gives one record for two creates.
- **19 safeguards were broken on purpose**, one at a time. A test failed each time.
- **A real proxy container, database and worker** (`tests/e2e/phase3d.spec.ts`): the setting and the
  recipes in the browser, a whole scan that changes nothing, a setting turned off while the scan waits,
  and a crash after which the next worker removed its own record and left a person's alone.

Found by these tests and fixed: a payment address without a delete was listed as "needs changes", as if
completing it would help. The "never" rules are now judged first.

### What is not proven, and what it cannot do

- **An address that replaces a record instead of making one** cannot be recognised before the first
  create. A person's confirmation is what guards against it. When two creates give the same record, the
  proxy stops using the recipe and touches none of its records again.
- **What an address or a field means is judged by its name**, in English. A payment at `/x1` is not
  recognised. Here too a person's confirmation is the guard.
- **A create whose answer is lost** is listed with its marker, for a person to look up.
- **Not supported:** names other than `localhost` (they can resolve elsewhere tomorrow), YAML, lists and
  objects as fields, form tokens, GraphQL, a query string in a recipe, a record that is only readable as
  HTML, and a change at an address that is not under the one where the record is read.
- A record left behind because the target was down is tried again only when a worker starts.

## 3D, slice 2: write tests, body ids and account recovery (built 2026-12-16, reviewed)

**A scan of a disposable target now changes things: its own records, and the password of one throwaway
account.** Both only after a person confirmed how.

### What was built

- **The write tests** (`lib/engine/write-tests.ts`). One identity makes a record with a random marker.
  Everybody else, signed out included, tries to read it, change it and delete it. The proof is what the
  owner reads back afterwards, never the status: the planted app answers 403 and changes the record all
  the same, and 200 without doing anything.
- **The owner goes first.** If the owner's own change or delete does not work, a form token may be
  missing, and the result is "not known", not "held". A finding needs the same thing to happen twice.
- **Not reported:** what an administrator can do with a user's record is listed for a person to judge.
  Two identities that are, or may be, one account are not compared.
- **Ids in a body** (open since 3B). A recipe can name its record in a field of the body, for the read,
  the update and the delete, and can have up to five more reads by POST, such as a search. Each address
  has to be directly under the one that creates the record. The proxy compares the body letter by letter,
  so only the scan's own id goes out. Reads by POST have a limit of their own, 200 per scan.
- **Reading is tested only when a person said that nobody but the owner may read such a record.**
- **Account recovery** (`scanner-images/egress-proxy/recovery-check.ts`). Seven checks: a made-up token,
  a used one, an older one, sessions that stay open, a link that can be led elsewhere, a token in the
  answer, and whether the answer tells which accounts exist. A reset counts only when the new password
  signs in. At most 20 requests. Tokens, messages and passwords never leave the proxy.
- **It cannot reach a person.** The account's address has to be at a reserved name (`example.com`,
  `.test` and the like). The mailbox is a Mailpit on this computer or a private network, which is only
  read. An account the scan signs in with is refused.
- **On the scan page:** "Write tests", "Test records" and "Account recovery", each row with a word and a
  sentence, and how many records were made, removed and left.

### How it was proven

- **Two copies of one app** (`tests/fixtures/write-app.mjs`), with the real worker, proxy container,
  browser and a real Mailpit (`tests/e2e/phase3d-writes.spec.ts`). Vulnerable copy: all 7 planted write
  and read flaws (one of them also signed out) and all 7 recovery flaws found, and nothing else from these two steps. Fixed copy: no
  finding from them, in two scans.
- **Only its own records.** Every change and every read by POST in the proxy log names a record of that
  scan. The app's own count of changes to, and POST reads of, anybody else's record is 0.
- **No secret kept.** Every password, session token and reset token the app ever accepted was looked for
  in every table that belongs to the project. So was the text of a stranger's record. None was found.
- **Cancelled in the middle** of a write test: all records removed. **A recipe without a delete:** the
  record is listed as "Left behind".
- **26 safeguards were broken on purpose**, one at a time. A test failed each time.

Found by these tests and fixed: a code followed by a full stop was not read out of a message; a link with
a broken escape would have stopped the recovery check; and a record that somebody else's attempt altered
into something other than what was sent was called "held".

### What is not proven, and what it cannot do

*As it stood when slice 2 was built. Most of it was closed with slice 3, see below.*

- **60 changes are about 5 recipes with three identities.** The rest is marked "Not tested" and goes first
  in the next scan. The eight recipes of the planted app needed two scans.
- **Not run against crAPI**, which the roadmap names as a known-answer target for Phase 3. Juice Shop was
  not run with write tests either. Both copies of the app were written here, so they hold only the flaws
  we thought of.
- **Ids in a body:** only directly under the create address, so not `/api/updateNote`. A read by POST
  that answers 200 for a record that is gone cannot show a delete, and such records may be listed as left.
- **Functions for administrators that are sent by POST** stay on the "never" list, for testing by hand.
- **One owner per recipe.** A check that is missing only for another owner's records is not seen.
- **Recovery:** Mailpit only. Not tried: guessing codes, how many tries are allowed, how long a token
  lives, whether a token works for another account, security questions, text messages, and accounts with
  two-factor codes.
- The limits of slice 1 stand: form tokens, GraphQL, lists as fields and records readable only as HTML
  are not supported.

## 3D, slice 3: local names, and the limits of slice 2 (built 2026-12-16, reviewed)

### What was built

- **Local names** (`lib/scan/local-names.ts`, roadmap 4A). A target such as `https://shop.test` can be
  scanned when this computer's **hosts file** gives the name to 127.0.0.1 or ::1. DNS is never asked:
  whoever owns a public name decides what DNS answers. The file is read when a scan starts and the answer
  holds for that scan. A name that the file sends anywhere else is refused with a sentence that says so.
  Such a target cannot be marked disposable.
- **Visitors are guarded too.** Addresses that sound like a change are now refused for requests that are
  not signed in, as they already were for signed-in ones, and more words count (suspend, resend, refund,
  approve and others). The reason is below.
- **Every recipe has a share of its own:** 30 changes and 60 reads by POST for each, at most 300 and 600
  in a scan. One recipe can no longer use up what another needs.
- **Ids in a body at other addresses.** `/api/createMemo`, `/api/updateMemo` and `/api/memo/{id}` count as
  one kind of record. All addresses of a recipe have to be of one kind, and an address with a word such as
  "all", "bulk" or "purge" is never sent a change.
- **GraphQL** (`scanner-images/egress-proxy/graphql.ts`). One operation with one field at its root and
  every value in a variable. The ledger reads the document and holds it to the same rules. A mutation from
  a scanner is refused as before.
- **Form tokens.** A recipe can name the page that has the token, and where it goes. The proxy fetches a
  fresh one before each request, as the one who sends it. When there is none, nothing is sent.
- **Recovery, three more checks:** whether one account's token works for another account, whether it still
  works after a time that a person enters, and whether 10 wrong codes in a row are met with a limit. Two
  throwaway accounts, at most 45 requests.

### A mistake of ours, found on a real application

The first scan of a payment application on this computer ran on the Recon profile, not signed in. It sent
plain GET requests to six addresses that the crawler had found in scripts, such as
`/rpp-transaction/delete-items` and `/organisation/cancel-suspend`. All six answered with the sign-in page
and nothing shows that anything changed. **But "only reads" rested on the method alone**, and an
application that changes something on a GET without a sign-in would have been changed. The guard now holds
for visitors as well. The second scan refused five of them, listed them, and had the same 14 findings. The
sixth, `/user/fetch-did`, reads by its name and is still opened.

### How it was proven

- **Two copies of one app, again** (`tests/e2e/phase3d-writes.spec.ts`), with records named by verbs, a
  GraphQL type and a form with a token. Vulnerable copy: all 12 planted write and read flaws and all 9
  recovery flaws, and nothing else from these two steps. Fixed copy: no finding from them.
- **One scan is enough now:** 10 recipes, 90 attempts and 265 requests through the ledger. 28 records made
  and 28 removed. No request named a record that the scan had not made.
- **Local names:** the same payment application, under its own name, over https.
- **crAPI**, see the next section.
- **Safeguards were broken on purpose**, one at a time. 40 of 42 were caught by a test. The other two are
  second layers: with them gone, the check behind them still refuses.

- **The whole suite:** 584 unit tests, and 69 end-to-end tests, not in one run. The full run had 58 pass
  and 3 fail, which held back 8 more. Two failures were real: the probes refused by the wider guard filled
  the scan page and pushed it wider than a phone. The third was an old number in a test. All three files
  passed after the fix. The 3 crAPI tests ran apart, before that fix to the scan page. The 2 Juice Shop tests
  were not run this time.

### crAPI: an application that nobody here wrote

OWASP crAPI, in local containers without a way out (`scanner-images/dev-targets/crapi`), scanned signed in
as two customers on the Standard profile (`tests/e2e/crapi.spec.ts`, run with `CRAPI=1`). Its authors list
18 challenges. **5 were proven.**

| Challenge | Result |
|---|---|
| 1. Another user's vehicle | **Found.** Where it is, read by another customer |
| 2. Another user's mechanic report | **Found** |
| 3. Reset another user's password | **Found:** ten wrong codes in a row, and the right one of 4 figures still worked |
| 4. An address that leaks other users' data | Missed. The forum shows the writer's e-mail and vehicle id. The access table marks it as holding others' records, and no finding says so |
| 5, 10. An internal property of a video | Missed. Videos are sent as files, which are not supported |
| 6. Flooding through "contact mechanic" | Not tested, on purpose (Rule 7) |
| 7. Delete another user's video | Missed. The address for administrators is linked nowhere and nothing guesses it |
| 8, 9. A free item, a higher balance | Missed. Setting fields that a form does not offer is not tested, and payments are on the "never" list |
| 11. Make the server call another site | Missed. It takes a POST, which this profile does not send |
| 12, 13. NoSQL and SQL injection in coupons | Missed. The same |
| 14. An address without a sign-in check | **Found:** an order, read by a visitor |
| 15. Forge a token | **Found:** a token with a wrong signature was accepted |
| 16 to 18. The chatbot | Not run. It needs a paid AI service |

Also found, and not on the list: a `.env` file with the database password that anybody can read, sessions
that stay open after a reset, and an answer that tells which accounts exist. The findings that were a
surprise (`.env` and the token) were checked by hand and are real.

How much help it had:

- **The addresses came from a recording** of what each customer's browser would ask for. The scan did not
  join the vehicle id in the forum to the vehicle by itself. That is Phase 5.
- **A person named the old reset address** (`/v2/`). crAPI's own page uses `/v3/`, which does have a limit.
  There the check says "held", as it should.
- **No write test ran.** Orders have no text to mark, posts cannot be changed or deleted, videos are files,
  and a message to a mechanic is on the "never" list. Write tests are proven on our own app only.

**It found a flaw in our own check.** crAPI answers a wrong code with a server error, and the recovery check
gave up on that: 5 of 10 checks said "not known", among them the one for challenge 3. The proof was always
whether the new password signs in, so an error no longer ends a check. "Held" after an error is said only
when a valid token is seen to work afterwards. Five safeguards of this were broken on purpose, and all five
were caught.

### What it still cannot do

- **What crAPI showed**, see above: addresses nobody links to, fields that a form does not offer, injection
  in a POST while signed in, and a list that shows too much about others without a private text in it.
- **The wider guard costs some probes.** On the Deep scan of the planted app it held back about 50 of
  nuclei's requests, such as one that resets a WordPress site, and a few that try many parameter names at
  once. The scan page says how many. The target's own addresses are still listed by name.
- **The guard goes by names, in English, and not by intentions.** A GET that changes something under an
  innocent name is opened. What a link says ("Delete") is read only while signed in. Use the avoid list.
  *Narrowed since, see "3F, first item" below.*
- **GraphQL:** no values inside the document, fragments, aliases or directives, no stored queries, and no
  record that is made by GraphQL and read another way. A person has to shorten such a document first.
- **Bodies:** no files (multipart), and no objects or lists as fields outside GraphQL. No ids in a query
  string. *Closed since, see "3F: the last limits" below.*
- **Recovery:** 10 wrong codes show that there is no early limit, not that there is none. A lifetime can be
  tested up to 60 minutes. *Both widened since, see the same section.* Not tried: security questions, text messages, accounts with two-factor codes,
  and a mailbox other than Mailpit.
- **One owner per recipe**, and functions for administrators that are sent by POST, stay as they were.
- **A record that is only readable as HTML** cannot be a recipe.

## 3F, first item: the guard (built 2026-12-16, reviewed)

The guard refuses a GET that would change something. Until now it went by English words in an address, and
by what a link says only while signed in.

- **The source is read** when the project has a source folder with a Next.js app. Before the first request
  Qaphela reads every route and follows what it calls on a GET, into other files of the folder. A write to a
  database, a PUT, PATCH or DELETE to another system, or a message that is sent makes it a route that nobody
  opens, signed in or not. The scan page lists these routes with the reason and the file. The access table
  shows them as not opened.
- **What a link says counts for visitors too.** "Cancel", "Reset", "Log out" and "Reset password" do not,
  because a visitor changes nothing with them.
- **Words from other languages:** German, Dutch, Afrikaans, French, Spanish, Portuguese, Italian and
  Russian, and a few in Chinese, Japanese and Arabic. With or without accents, and encoded or not.
- **The scan page says what it could not know.** Without source: the risk is narrowed and not ruled out.
  With source: how many routes were read, which files were not, and that this too rules nothing out.

### What it still cannot do

- **Only Next.js.** For Laravel and every other framework the scan says that its source was not read.
- **It is a reader and no compiler.** It does not see a change made in a package, in middleware, in a
  layout, through a rewrite, or more than five calls deep. A function in a package goes by its name.
- **Two writes are let through on purpose:** a new line in a log, and an update of a session. Many
  applications do both on every visit, and without this nothing of them could be scanned.
- **The word lists are not complete**, and other languages are not in them.
- **A button that a script builds** is still not read.
- **It can refuse too much.** A route that counts its views in an ordinary table is not opened and so not
  scanned. The scan page lists it, so that a person can test it by hand.

## 3G: optional roles (built and approved 2026-12-16)

- **A scan needs no identity.** That was so already. A test now states it for every profile.
- **The role is optional.** A role that a person gives is the baseline and stands above any evidence.
- **Without a role, Qaphela looks at what the application says:** the answer of the signed-in check, up to
  four addresses about the account itself, the token, and links to administration pages that a visitor does
  not get. Only the field that names the role leaves the token. The token stays in the proxy.
- **That decides how careful it is, and is never a finding.** An account that looks ordinary is judged like
  one. An account that looks like an administrator, or of which nothing is known, and that reads somebody
  else's private text is "Needs a decision". The scan step says how many of those wait.
- **One thing needs no role:** an account that is refused a record at one address and given the same one at
  another. No role explains that, so it is a finding.
- **The access table has a panel "The accounts":** role, evidence, what was reached, what opened for this
  account only, and a question where the role is not set or does not fit.

### What it still cannot do

- **A page (HTML) that shows a role is not read for it.** Only data and tokens are.
- **An opaque or encrypted token says nothing**, and a role with a name of its own ("partner") is not placed.
- **What the application says can be wrong.** If it calls an administrator "user" and no role is set, what
  that account reads by right is reported. Setting the role settles it.
- **It is no map of permissions.** It shows what opened in this scan.

## 3F: the limits of the guard (built 2026-12-16, reviewed)

- **Code that routes share is read:** layouts and templates around a page, `_app` and `_document`, and
  middleware (`proxy.ts` in Next.js 16). A matcher that is not understood counts as "everywhere".
- **Rewrites:** an address that leads to a refused route is refused too. Where one leads to another system,
  or cannot be understood, the scan page says so.
- **No limit of five calls.** Code is followed to the end, up to 5000 functions for one route. Where that is
  not enough, the scan page names the route. Packages that live in the repository itself are read.
- **Every write of a route is listed,** with its table, and not only the first one found.
- **The writes that are let through are listed** on the scan page and in the log, with where they happen.
- **A person can allow a refused route, layout or middleware** from the scan page, with a reason. It is for one
  target, it is in the audit log, and it is taken back on the page of the target.
  - It holds for the writes that the person saw. If the source does anything else there, it is refused again.
  - It can never be given for something that deletes, pays, sends a message, changes another system, or that
    cannot be told. The worker checks that again, whatever is stored.
  - It lifts only what the source says. An address or a link whose name says "delete" stays shut.
  - It is removed when the target moves to another address.
- **Sign-in libraries** (Auth.js, Better Auth): what their settings do when somebody signs in or registers does
  not count for every page that asks who is signed in.
- New table `guard_allowances`, migration `0009`.

### What it still cannot do

- **Installed packages are not read.** Only the name of what is called in them is known. *Closed since, see "3F: the
  last limits" below.*
- **Middleware that writes for some addresses only** is taken to write for all that its matcher covers.
- **Where middleware rewrites an address by itself,** the new address is not known.
- **A write that is harmless but removes something,** such as clearing old tokens, cannot be allowed. That route
  is for a test by hand.
- **Laravel and other frameworks** were not read when this was built. Laravel: see the next section.

## 3F: Laravel (built 2026-12-16, reviewed)

The route list of a Laravel app, and the same guard check on it. Everything behind it is shared with Next.js:
the proxy, the allowances, the scan page and the access table. The source is read as text and never run.

- **The route list** (`lib/engine/laravel-routes.ts`) starts where the app loads its route files:
  `bootstrap/app.php`, or the service providers of an older app. It knows groups, prefixes, resources,
  controllers as text or class, route files loaded by name or by a pattern, and prefixes from a config file.
- **The guard check** (`lib/engine/laravel-changes.ts`) starts at what answers a GET, the constructor, the
  middleware before it (global, by group, by short name, in a controller) and the service providers. It follows
  services, interfaces, parents, traits, facades, models, jobs, listeners, form requests, resources, Livewire
  pages and Blade templates.
- **The first route that fits wins,** as in Laravel. A route only makes an exception for another when it is sure
  to be there and sure to fit. One with `where`, with a domain or under an `if` never does.
- **The same page behind `/index.php`** is refused too, and below a folder when the target's address has one.
- **A write that more than 10 routes come to is listed once,** by its file. So it is one decision for a person.
- **Signing out in middleware** is let be, because it is for an account that may not go on. In a route it counts.
- **What was not understood is listed** on the scan page: route definitions, route files that nothing was seen
  to load, routes whose code is in a package, and packages that can add routes of their own.

Tried on five public apps, read only: BookStack, snipe-it, Monica, koel and Pixelfed. All 2,831 routes that are
written out in their route files were found, compared by how each address ends. On Monica, 7 of 422 GET routes
are refused.

### What it still cannot do

- **Laravel's own list was not asked.** `artisan route:list` runs the app, so it needs a container and a go-ahead.
- **Installed packages are not read,** *(closed since, see "3F: the last limits" below)* and routes that they add are not
  in the list. Known ones are named.
- **What happens behind a model is not seen:** model events and observers, view composers and `Route::bind`.
- **A variable whose type is not written** goes by the name of the method, and only where few classes have it.
- **A POST to another system does not count,** as with Next.js, because many only read that way.
- **Volt and Folio pages** are only read as templates, or not at all.
- **Other frameworks,** such as Symfony, Django and Rails, are not read. The scan page says so. *(Yii 2 is read
  since 2026-12-18, see "3F: Yii" below.)*

## 3F: nuclei's probes that the guard held back (built 2026-12-17, reviewed)

All addresses of the 10,422 templates of Deep were put through the guard, and both profiles were run in full
against a server that writes down what arrives, on a network without a way out.

- **What was held back:** 85 addresses in 76 templates. Most rightly so: they delete, reset a site, or send a
  text message to a real number.
- **False alarms, now let through** by their exact address, for a visitor only: the `readme.txt` of a WordPress
  plugin, one request with odd parameters for the front page, two that read a file, and the statistics page of a
  job called PurgeJob. The rule: harmless on any application, and not only on the product it is meant for.
- **Probes cut in half:** 39 templates had a part refused and a part sent. One put a cron job into FreePBX, and
  the guard then refused the request that takes it out. So 68 templates with a refused part are now left out
  whole. `lib/runners/nuclei-left-out.ts` lists them, and `npm run nuclei:left-out` writes that list again. A test
  fails when the image or the guard's words change without it. The step says how many were left out.
- **Templates that never ran, without a word:**
  - 251 were dropped, because nuclei would not read its own helper files. Among them were 237 version checks of
    WordPress plugins and the check for CVE-2021-43798 (Grafana).
  - About 60 raw templates were never sent. nuclei waited for a body after the proxy's answer to `CONNECT`, and
    for a target without a port in its address it made an empty one. The proxy now gives a length, and these
    templates get a short run of their own with the port in writing.
- **On Deep the guard now refuses 5 requests** where it was 48. All five ask for the front page with many odd
  parameters, one of them called `delete`, `remove`, `cancel` or `reset`. They stay refused.

### What it still cannot do

- **Deep sends probes that write.** About 200 templates upload a file or make an account where the flaw is there.
  This was so before. It waits for a decision (ROADMAP, 3F), and so do 14 raw templates with a POST.
- **The 68 that are left out are not checked by nuclei,** among them CVE-2018-1000861 (Jenkins) and CVE-2025-10035
  (GoAnywhere) on Standard. The scan's log names them.
- **Templates that need a sign-in or an outside listener** are still not sent, as nuclei has neither here.

## 3F, step 5: templates that make something new (built and approved 2026-12-17)

Steps 1 to 4 (the quarantine, the classes, the ledger and verified containment) are described in `ROADMAP.md`, 3F.

A nuclei template that a person reviewed as additive can now run, on a container whose containment was checked,
after a yes for that one scan. **None is reviewed as additive yet, so on a real target this runs nothing.**

- **The step** (`lib/scan/tools/change-templates.ts`) is the last of the scan and runs one template at a time. Before
  each, the containment is checked again, and nothing on the target may be unresolved.
- **The change port** in the proxy (0.18.0) is open for one approved template at a time. Each of its requests is in the
  ledger before it is sent, a GET as well, and none is sent twice.
- **The yes** is bound to the hash of each template and to the words that were shown. The container checks the hash of the
  file once more before nuclei starts.
- **What is left** is never removed by Qaphela. After a match, one entry asks a person to look for it and remove it.
- New column `template` in `change_attempts`, migration `0012`.

### nuclei could miss the file that it had just written

In about one run of a hundred, `raisecom-rce` wrote its file and nuclei reported no match. Nobody was then asked to
remove the file.

- **Why:** nuclei 3.11.1 puts a random text for `{{randstr}}` into the template before it reads the variables. When that
  text happens to hold a name that nuclei knows, such as `DN`, it takes the variables for ones that have to be worked out
  again for each request. So it wrote `/tmp/fjwot.txt` and then asked for `/tmp/btjpl.txt`.
- **Shown:** with `DN` in the text, 0 of 5 runs matched. With another text 5 of 5 did, and with `DN` and a fixed file name 5 of 5.
- **Now:** Qaphela chooses the file name, once for each run, in the form that the template gives it. That concerns
  `raisecom-rce` and CVE-2026-39808. The files and their hashes are unchanged. An end-to-end test looks through all
  twenty templates in quarantine for others of that form, and runs the case that always failed.

### How it was proven

`tests/e2e/phase3f-templates.spec.ts`, 10 tests with the real nuclei, the real proxy and a target that was checked for
real: both templates on a flawed and on a repaired copy of `tests/fixtures/flawed-app.mjs`, no yes, a review taken back, an
application on this computer, a lost answer, a way out that opens between two templates, and a changed file.

### What it still cannot do

- **The ordinary nuclei step** can miss a finding for the same reason, in a reviewed template of that form. Not looked into.
- **A way out that opens while a template runs** stops the next template, and not the one that is running.
- **"No match" is not proof** that nothing was made. The step says so.
- **`phase3f-nuclei.spec.ts`, Deep, failed since step 3** (proxy 0.16.0). *Repaired with step 6, see below.*

## 3F, step 6: templates that change or delete what is there (built and approved 2026-12-17)

A nuclei template that a person reviewed as state-modifying can run, on a container whose containment was checked, after a
yes for that one scan. **None is reviewed as that yet, so on a real target this runs nothing.** No new proxy image and no migration.

- **The choice:** `selectChanges()` takes both classes and asks `templatePolicy()` for a contained target. One without a word
  on what it changes is not chosen.
- **The confirmation** shows these apart and first, with what each changes or deletes, and says that Qaphela does not revert it.
- **The step, the change port and the ledger** are those of step 5. The ledger's entry now holds the class, so that a person is
  asked to put something back and not to remove something.
- **Found by the end-to-end test:** after a lost answer the next template was stopped, but the one that lost it still sent its
  second request. Now the ledger refuses every later request of that template, additive ones included.
- **The Deep test of `phase3f-nuclei.spec.ts`** shows both rules now: without a ledger no POST arrives, and with one every
  probe does, each POST after its entry.

### How it was proven

- `tests/e2e/phase3f-templates.spec.ts`, with the real nuclei and proxy: `topsec-topacm-rce` overwrites
  `config_application.txt` on the flawed copy of `flawed-app.mjs`, and not on the repaired one. Nothing is sent without a yes, after a
  yes to it as additive, or on a public, private, local or UAT address. A lost answer and a way out that opens stop the step.
- 21 safeguards were broken on purpose, one at a time. A unit test failed each time.

### What it still cannot do

- **Qaphela keeps no copy** of what is overwritten or deleted, and cannot say what was there before.
- **The limits of step 5** hold here too. One that did change something and reported no match is not put before a person.
- **UAT has no setting yet** (step 7). So the tests show the policy's answer for it, and that a remote address is refused.

## 3F: the last limits (built and approved 2026-12-17)

Three items of 3F that waited for nothing else. Egress proxy 0.19.0, no migration.

**Installed packages** (`lib/engine/source-changes.ts`, `laravel-changes.ts`, `lib/scan/source-routes.ts`)

- From a call in the app the code of the package is followed, also compiled code, and a write in it is said as
  "... in the package shop/kit". Nothing is read outside the package's own folder in the repository.
- Frameworks, database clients, mail, payment and sign-in libraries still go by the names of what is called in them.
- Inside a package a name alone proves nothing, so only clear writes count there. A name in the app's own code counts as before.
- The scan page says how many packages were followed, and names those where something could not be.

**Write tests** (`recipes.ts` and `ledger.ts` in the proxy)

- **Uploads:** the request that makes the record can send one small file of our own, a text, a PNG or a PDF.
- **Objects and lists** in a JSON body, up to five levels and 50 fields. Every name inside is held to the same list of
  what is never sent. A change cannot name another id, a list of ids, "all" or an empty filter.
- **Ids in the query string,** such as `/api/notes?id={id}`. A change may say nothing else there but an action word.

**Account recovery** (`recovery-check.ts`)

- **Wrong codes:** 10 to 100, as a person sets it. It stops at the first limit. The right code is never among them.
- **Lifetime:** up to a week. Up to 60 minutes the scan waits, as before. Beyond that it leaves an unused token in the test
  mailbox as its last act, and the first scan after the lifetime tries it before it asks for anything. Qaphela keeps only
  a hash of the message's id and the time, never the token. Each of the two scans needs its own yes.

### How it was proven

- `npm run check`: 854 unit tests. `tests/e2e/phase3d-writes.spec.ts`: every planted flaw of the vulnerable copy, with the five
  new ones, and nothing on the fixed copy.
- 43 safeguards were broken on purpose, one at a time. 41 were caught. The other two: the right code is kept out of the
  wrong ones in two places, so breaking one changes nothing. And the limit on the number of requests of a recovery check
  is above what any check can reach, so no test reaches it.
- **The lifetime over two scans and more than 10 wrong codes** are proven in unit tests only, against the real proxy code
  and the planted app with a clock that is moved.
- **Real apps, read only:** in five Next.js apps with 479 routes no route was refused because of a package alone. BookStack: 26 of
  257 routes refused, the same as without packages. Monica: 15 of 730, and 13 without. The two more are false alarms, see below.

### What it still cannot do

- **In PHP only packages that the app itself asks for are read,** not the packages of those. `create()` on a class that
  was not read counts as a write, also where it only makes an object. That is so for two routes of Monica, behind
  `laravel/passkeys`. A person can allow such a route.
- **Routes that a Laravel package adds by itself** are still not in the list.
- **The content of an uploaded file is not compared,** and no update can send one.
- **A list in a body** holds one object at most.
- **A lifetime over an hour needs a second scan,** with the message still in the mailbox and no other reset asked for since.
- **100 wrong codes show that there is no limit up to 100,** not that there is none.

## 3E: the second sign-in step (built 2026-12-17, approved 2026-12-18)

For an identity with two-factor codes, on Standard and Deep, as the last part of its session step
(`scanner-images/egress-proxy/second-step.ts`). Egress proxy 0.20.0, no migration, nothing new to fill in.

- **Can it be skipped?** Qaphela sends the password and no code. What that gives, a cookie or a token, is tried at up to
  five addresses where the access step saw the account's private text, and at the signed-in check when a text is set for
  it. It counts when the text is there twice, the full sign-in gets it and a visitor does not. A page that asks for the code
  never counts. Finding: high.
- **Does a code work twice?** The same code again, in a new session, while it is still valid. Finding: medium.
- **Does an older code work after a newer one?** The code of the time step before, never used until then. Finding: low. Where a
  code also works twice, that is the one finding, because the fix is the same.
- **Controls:** a fresh code has to sign in before the questions and after them. Where the last one fails, a refusal is called
  unknown, because the account may be locked. An answer of 429 or an error is never taken for a refusal.
- **An administrator's account that signs in with a password alone** gets a sentence in the access table that asks a person
  to decide. It is no finding.

### How it was proven

- 17 new unit tests, and 15 safeguards broken on purpose, one at a time. A unit test failed each time.
- `tests/e2e/phase3e-second-step.spec.ts`, two whole Standard scans of `tests/fixtures/sign-in-app.mjs`: the careless copy gives
  the two findings, the careful one nothing. No password, key or session is in what was stored.

### What it still cannot do

- **Only authenticator codes.** Codes by text message or mail, passkeys and "remember this device" are not tested.
- **It takes one to two minutes** for each such identity, and two codes that are meant to be refused. An application that locks
  an account after two wrong codes can lock the test account. The step then says so.
- **Guessing codes is not tried,** so whether there is a limit on wrong ones is not known.
- **Without a private text and without a text for the signed-in check** it is not told whether the step can be skipped.
- **An identity that signs in by hand,** with a copied cookie or with a header is not judged: how it signed in is not known.

## 3F: Yii (built 2026-12-18, waiting for review)

A Yii 2 project with a source folder gets what a Laravel project gets: its pages, and which of them change
something when they are only opened. The source is read as text and never run. Egress proxy 0.21.0, no migration.
The project form has "Yii" as a stack.

- **The pages** (`lib/engine/yii-routes.ts`). Yii has no list of routes. A page is a method `action...` of a
  controller, and its name follows from the module, the folder, the controller and the method. The reader knows
  modules in the configuration, in another module and in a file of their own, `controllerMap`, `actions()`, default
  actions and default routes, REST controllers, and several applications in one folder (`frontend`, `backend`).
- **A parameter names the page.** Without pretty addresses every page is `/index.php?r=order/view`, so the path
  says nothing. The proxy's guard now reads that parameter too, as PHP would: the last one counts, a space before
  the name and what follows a null byte do not. A page is guarded by its plain name, behind `/index.php/`, and by
  every address that a URL rule gives it. The parameter can have another name in the configuration.
- **URL rules:** patterns with parameters, methods before the pattern, defaults, endings such as `.html`, groups,
  REST rules, rules from another file, and `enableStrictParsing`. A rule that is not understood is listed.
- **A page that only takes a POST is not refused:** `VerbFilter`, and `verbs()` of a REST controller. Only where it is
  sure. A filter under a condition, one that is taken away again, or a list that is not written out does not count.
- **A form that one action shows and saves** changes nothing on a GET: `if ($model->load($request->post()) && $model->save())`,
  `isPost`, `$_POST`, and a return or an error at the start for everything that is no POST. A method of the app's own
  that ends a GET with an error is known too. Where the app has its own `load()`, that one is not trusted.
- **The guard check** (`lib/engine/yii-changes.ts`) shares its reader with Laravel and adds Yii's own ways: records
  (`updateAll`, `updateAttributes`, `deleteAll`, `link`), commands (`createCommand()->update()`), components by their
  name in the configuration, mail, jobs, rights, views, widgets and layouts. Before the page it reads the controller,
  its filters, its modules, and what starts with the app (`bootstrap`, `on beforeRequest`, `as ...`).
- **Elsewhere in Qaphela** such a page is a page of its own: in the site map, the header step and the access table.

### How it was proven

- 26 new unit tests, and 35 safeguards broken on purpose, one at a time. A unit test failed for 34. The other one
  showed a case that no test had, `isPost && $a || $x`. The test was added, and then it failed too.
- `tests/e2e/phase3f-yii.spec.ts`, a whole Standard scan of `tests/fixtures/yii-app.mjs` through the interface, with the
  worker and Docker: every page that only reads was opened, and none of the four that change something, however its
  address was written. The count is the app's own.
- Read only, on five public apps: the basic and the advanced template, yii2-starter-kit, HumHub and Craft CMS.
  - yii2-starter-kit: 94 pages take a GET, 10 are refused. All of them do change something.
  - HumHub: 303 pages, and all are refused, rightly. Two things that start with every request save something: the
    revision of the system, and a time zone that is not valid. Without those two, 45 pages change something themselves.
  - A second, cruder look at every page that was not refused: all but one stand behind a POST. The one is
    `tour/hide-panel` of HumHub, which saves a setting through an object whose type is not written anywhere.

### What it still cannot do

- **Yii 2 only.** Yii 1.1 and Yii 3 are built differently, and are not read.
- **No app was run,** so the list was not compared with what a running Yii says.
- **A variable whose type is not written** goes by the name of the method, as with Laravel. See HumHub above.
- **Modules of installed packages** (gii, debug, a user module) are named on the scan page. Their pages are not listed
  or guarded.
- **A module that gets its name while the app runs** is listed with `{module}` for it, and guarded under any name.
- **Events and behaviors of records** (`beforeSave`, `afterFind`, `EVENT_...`) are not followed. Themes are not read.
- **Which application of a folder runs on the target is not known,** so the pages of all are listed and guarded.
- **Records of a page that nothing links to are not filled in** where a parameter names the page. Such a page that
  needs an id is listed as not tested.
- **Two findings of one kind on two such pages are one finding,** because the identity of a finding leaves the
  query out, and changing that would lose every stored finding. It needs a plan of its own.
- **A header that changes the method** (`X-Http-Method-Override`) could turn a GET into a POST for Yii. The proxy
  already refuses such headers.

## Where Phase 3 ends (2026-12-18)

Every item of Phase 3 in ROADMAP.md is built or decided against. Nothing of it is carried into Phase 4.

### What was decided at the end

- **Rule 7 has a second exception.** A reviewed template may change something on a contained target, after a yes for
  that one scan. Qaphela does not undo what such a template changed. Nowhere else: not on a public target, not on a
  private one, not on localhost, not on UAT.
- **No test changes a UAT system.** Step 7 of 3F, a warning that would have opened UAT for write tests, is decided
  against and not built. `templatePolicy()` refuses UAT, and no screen suggests otherwise.
- **The first group of nuclei templates is approved,** by a person: `2026-12-17-fixed-address`, 3,938 templates that
  only read, 1,273 of them on Standard. Since then the nuclei step runs on a real target.
- **Yii 2 is read as Laravel is.** Other frameworks are not read, and the scan page says so.

### Nuclei templates that are not approved

They do not run, and the scan page says how many of the profile did not. Reading them is work for a person, as it
comes, and no open item of this phase.

- 251 that put a fixed value in the query, proposed as only reading.
- 281 that look for a text of their own in the answer, proposed as only reading.
- 198 that read a file, proposed as only reading.
- 5,600 to be read one by one, 660 of them on Standard.
- 14 that send a raw POST, and 20 in quarantine.
- None is reviewed as making something new, or as changing or deleting what is there. Those two steps are built and
  proven with templates of the tests, and run nothing on a real target until a person approves one.

### What was run on the final code

- `npm run check`: types, lint, 897 unit tests in 44 files, and the build. All pass.
- Every end-to-end spec, with the worker and Docker, one after the other: 129 tests, all pass.
  - Phase 0, 1, 2 and the worker: 7, 11, 10 and 5.
  - 3A to 3E: `phase3` 7, `phase3-sign-in` 3, `phase3b` 7, `phase3c` 5, `phase3d` 10, `phase3d-writes` 5, `phase3e` 3.
  - 3F: `containment` 8, `ledger` 12, `templates` 16, `reviewed` 4, `quarantine` 3, `nuclei` 4, `laravel` 1, `yii` 1.
  - OWASP Juice Shop, signed in as two accounts, on Standard and on Deep: 2 and 2. Standard ran the 1,273 approved
    templates in 1,202 requests, Deep the 3,938 in 2,903.
  - OWASP crAPI, in containers without a way out: 3.
- Two tests failed on the first run, and both were the tests.
  - The ledger test counted an OPTIONS request as a change. The proxy treats OPTIONS as reading, as GET and HEAD.
    An approved template sent one, which no scan did before. The test now uses the proxy's own list.
  - The worker test read the worker's last line at the moment the scan was done, and the line comes a moment later.
    It now waits for the line.

### Every limit that is left

Each part above lists its own under "What it still cannot do". These are the ones that matter most for what comes next.

- **Source is read for Next.js, Laravel and Yii 2.** For any other framework the guard knows only what a person
  lists, and what the proxy holds back by method.
- **Source is read as text and never run.** A variable whose type is not written goes by the name of its method.
- **An app that saves something on every request** (HumHub does, twice) has every page refused, until a person
  allows that place on the scan page.
- **Pages that a parameter names** (`?r=order/view`): two findings of one kind on two such pages are one finding. The
  identity of a finding leaves the query out, and changing it would lose every stored finding. It needs a plan.
- **Changing what is not yours** is tested on contained or disposable targets only, with recipes a person confirmed.
- **What a reviewed template changed is not undone** by Qaphela. The ledger says what was sent.
- **The second sign-in step** is tested for codes from an app (TOTP). Codes by SMS or mail, and passkeys, are not.
- **Roles are optional.** Without them, a difference between two accounts is "Needs a decision" and no finding.
- **No other tool confirms a finding yet.** That is the verification stage of Phase 5.
