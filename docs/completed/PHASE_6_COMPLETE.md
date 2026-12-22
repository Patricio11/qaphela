# Phase 6 complete: checks that know the framework, and the payment checks

Completed 2026-12-21, on the branch `phase-6`. Phase 6 (ROADMAP.md) has two halves. The first knows what a target
is built on and brings the checks for Next.js and for Laravel. The second, 6B, asks whether somebody can pay less,
pay once for two things, or be marked as paid without paying.

This page says where the phase ends: what each half came to, what was run on the final code, and every limit that
is left. The record of each part as it was built, with what was decided and how it was proven, stays in
`docs/completed/PHASE_6_PROGRESS.md`.

## What the phase came to

### The framework packs (built and approved 2026-12-20)

- **A stack detector** (`lib/engine/stack.ts`) picks the packs from what the source and the running target show,
  says every sign it went by, and the page of a scan shows which packs ran and what they reported.
- **The Next.js pack:** five source rules, one live check for a development server, and middleware that does not
  cover a route, as a step that compares the route inventory with the matcher (`lib/engine/middleware-gap.ts`).
- **The Laravel pack:** six source rules, five live checks, and the same comparison of routes and middleware
  (`lib/engine/laravel-gap.ts`), one step into a function that a route calls.
- **A planted case for every rule,** with the safe way beside it, and a test that fails for a rule without one.

### 6B, the payment checks (built and approved 2026-12-20 and 2026-12-21)

- **Reading only, for any target:** the scripts of each payment page, which of them another party can change
  unseen, and what changed since the scan before (`lib/engine/payment-page.ts`, the step `payment-pages`).
- **The ground for everything that changes something:** our own stand-in provider (`scanner-images/pay-standin`),
  which charges no card and notes every call, and one payment app in a vulnerable and a fixed copy
  (`tests/fixtures/pay-app.mjs`) with eleven planted cases.
- **What stands in front of the checks:** settings that a person confirms, two secrets in the vault, a target
  that is a checked container with the stand-in beside it, and a yes for the one scan.
- **The honest payment, first:** the positive control. Nothing else is judged where it does not go through.
- **Five checks that look for a weakness,** in the same step (`payment-flow`), all inside the proxy:

  | Check | Cases | Findings |
  |-------|-------|----------|
  | The provider's message | no signature, a wrong secret, a changed body, an old one, the same one twice | signature not verified (critical), believed after its window (high), acted on twice (high) |
  | The amount | the request's own amount, its own currency, zero or less, a message for another amount than was owed | the price is the request's to say (critical), what was paid is not compared (high) |
  | The return page | opened with "success" before anything was paid | a page that reports state sets it (high) |
  | Twice at once | one voucher and one refund, four requests together | each credited more than once (high) |
  | Whose order | a second identity reads, cancels and refunds the buyer's order | read (high), cancel (high), refund (critical), as access control |

- **The proof is never a status code.** It is what the buyer reads back of the order and the balance, and what
  the stand-in's own record holds.

## What was run on the final code (2026-12-21)

- **Unit:** `npm run check`, typecheck, lint, 83 files with 1,693 tests, and the build. Two tests that this
  phase does not touch each failed once in a full run and passed when run again: a port that another test took
  (`egress-proxy.test.ts`) and a browser that took over a minute (`sign-in.test.ts`).
- **With the worker and real containers,** the image `qaphela/egress-proxy:0.25.0`:
  - `phase6b-payment-checks`, 2 passed. A pair with a route out was refused: the step was skipped, and neither
    the shop nor the stand-in saw one request of it. On a network that leads nowhere one scan found all eleven
    planted cases on the vulnerable copy, each verified.
  - `phase6b-payment-settings`, 3 passed. On the fixed copy the same scan held in all fourteen cases it could
    try and reported no finding.
  - `phase6b-standin`, 3 passed. `phase6b-payment-pages`, 2 passed. `phase0`, 7 passed.

## How this meets "Done when", and where it does not

- **Every planted case is found on the vulnerable copy and none on the fixed one:** yes, in one scan each.
- **The checks are refused for a target that has a route out:** yes.
- **A capture of the target's network shows that nothing but the stand-in was ever called:** not as a capture.
  What was read is what Docker says (the shop is on one network, it is internal, only the shop and the stand-in
  are on it, and an address outside does not answer from inside the shop) and three records that agree: the
  proxy's log of every request of the scan, the stand-in's record of every call it got, and the shop's own
  count. A capture of packets needs the TShark image that Phase 8 plans.

## After the close: three things that were left, done on 2026-12-21

- **A payment finding is tested again alone.** `payment-flow` is among the steps that change the target
  (`CHANGES_THE_TARGET`, `lib/engine/retest.ts`), so a retest runs it only on a disposable target, with a yes
  for that one retest that is bound to the containment and to the settings, and the worker asks all of it again.
  It runs whole, as every step does: the honest payment first and then every case, signed in as everybody,
  because its findings name no identity. The page says so before it is started. A retest whose honest payment
  did not go through, or where the case of the finding could not be judged, says "not looked" and never "not
  seen" (`lib/engine/payment-looked.ts`).
- **The payment findings name each other.** A table that a person wrote (`lib/engine/fixed-together.ts`) joins
  the findings that are faults of one piece of code: the four of the handler of the provider's message, the
  refund that is taken twice with the refund that a stranger takes, and the three of whose order it is. It is a
  link of its own kind (`fixed_together`), and not "the same weakness": each finding stays in the list with its
  own proof, none goes behind another, no severity moves, and it is no attack path. The page of a finding has
  the panel "Repaired together with", which says what both are in and what to do there. Two findings are joined
  only when the same scan saw both last, so a repaired one is not named.
- **`npm run images:build` runs through.** `.gitattributes` keeps `*.awk` and `*.sh` with Unix line ends on
  every computer, and `classify.awk` was checked out again. All images were built on 2026-12-21.

## After the close: what a penetration test report added (built 2026-12-21, not yet approved)

A penetration test of a payment system, reported in 2026, was read from its first page to its last, and held
against what a scan of Qaphela would have said of the same system. The report itself is confidential and is
not in the repository (`docs/research/*.pdf` is in `.gitignore`). No name, address, account or value of it is
in any code, fixture or document here: the fixtures are made up, and say only where the idea came from.

Two things came out of it. The first is the larger one.

### Actions of a Yii 2 application that no filter stands before

The gravest finding of the report was an address that answered a stranger with the data of customers. Qaphela
compared routes with what runs before them for Next.js and for Laravel, and not for Yii 2. Now it does
(`lib/engine/yii-gap.ts`, the step `routes`, the rule `routes:yii-action-without-access-check`).

- **What is read.** For every action of every controller: the filters of its `behaviors()`, with those of the
  classes it extends where `parent::behaviors()` is called, the filters of its module, and the filters that the
  configuration hangs on the application or on a module (`'as access' => [...]`). A filter counts when it
  checks the caller: `AccessControl`, the authenticators (`HttpBearerAuth`, `HttpBasicAuth`, `QueryParamAuth`,
  `CompositeAuth`), or a class whose name says so. Its `only`, `except` and `optional` are read, and so are the
  rules of an `AccessControl`: a rule that allows `?` or names no role lets a guest in, and that action is not
  reported by this rule, because somebody wrote it down on purpose. A `beforeAction` that checks the caller and
  refuses counts as a filter. The actions that `yii\rest\ActiveController` brings with it are read too.
- **When it reports.** An action is reported only when no filter that checks the caller stands before it, its
  own code checks nobody (one step into a method of its own that it calls is read), it verifies no signature,
  its name is not one that is open by design (sign-in, sign-up, password reset, a webhook, a health check), and
  one of three things is true: it changes something (medium confidence), it reads one record by a value from
  the address (low), or it is in a module whose other controllers all have a filter while this one names none
  (low). An application where nothing has a filter gets no finding and a sentence that says so. The actions of
  one REST controller are one finding.
- **What it is not.** It reads source and sends nothing. It does not show that the action answers a stranger:
  that is what the check of what a visitor reaches does, on the running target. It follows one step, not a
  chain of calls, and a filter added while the application runs is not seen. A list (`only`, `except`) that is
  not written as plain text counts as covering everything, so the rule stays silent there and misses.
- **Proven.** `tests/fixtures/yii-gap-repo.mjs` plants seven such actions, each with a safe twin beside it.
  `tests/unit/yii-gap.test.ts` (20 tests) wants exactly the seven with their lines. In a scan on real containers
  (`tests/e2e/pentest-report-checks.spec.ts`) the step `routes` reports exactly the seven.
- **Run on real source (2026-12-21).** The source of a local copy of a payment system, a Yii 2 application of
  238 controllers, was read in about three minutes. The first run reported 22 actions, and reading them showed
  three mistakes of the rule, now repaired and each with a test: what `yii\rest\ActiveController` brings along
  was counted for a controller whose `actions()` replaces the list of its parent (eight of the 22), an address
  that was retired and only refuses was reported, and a message whose signature is worked out by a helper of the
  application was not known as signed. After that: 2,051 actions, 1,931 with a filter before them, 120 without,
  13 reported. The 13 are for a person to judge. Most are pages that a payer opens without an account, which is
  meant, but some change money or delete a file by what the caller sends, and those are worth the reading. One
  is still wrong: a base class for REST controllers that names no model. Nothing was sent to the application
  for this: the rule reads source.

### After the first run: asked live, and what stands where no filter can (2026-12-21, not yet approved)

Built after the limits above were written down. Unit tests only: `tests/unit/route-visitor.test.ts` (18) and
`tests/unit/notify-gap.test.ts` (13). Neither has run in a scan on containers yet.

- **A finding of the source, asked of the running target** (`lib/runners/route-visitor.ts`, the step
  `route-visitor` on Standard and Deep, the rule `route-visitor:opens-without-sign-in`). For every route that
  the rules of Yii 2, Laravel or a Next.js middleware report, and for a page of Yii that prints the variables
  of the server: one GET as a visitor. A redirect, 401 or 403 means that a check stands where the rule did not
  see it, and that is said in the log. A 2xx is held against two controls: an address beside it that does not
  exist, and up to three pages of the same application that a check does stand before by the same reading.
  Refused there and open here is a finding with `verified`, high confidence, Medium. Open here with no control
  that refused is the same finding at medium confidence and not verified. The same page as an address that
  does not exist, the same page as the guarded one, a page that asks for a password, nothing in the answer, a
  404 or an error is no finding. The finding names the same CWE as the finding of the source, so the two are
  joined by the route inventory and the one that was seen stands in front.
- **What it never does.** It sends only GET, and the step fails if the proxy let anything else through. It does
  not ask for a route whose code writes, that takes no GET, whose name says that it does something, or that the
  source reader found to change something when it is opened. It guesses no identifier: a route that names a
  record is asked only at an address that the crawl of this scan reached, as anybody. It keeps nothing of an
  answer but status, type and length. It asks for 40 routes at most. A route that a person allowed a visitor in
  the access table is not asked for.
- **A message of another system without a proof** (`lib/engine/notify-gap.ts`, in the step `routes`, the rule
  `routes:notification-without-proof`). The comparisons of filters leave out addresses that are named for a
  webhook, a callback or a notification, because no sign-in can stand there. This reads those: where the
  handler writes, in its own code or in the class that it hands the message to, and nothing on the way is
  known as a proof of the sender, it is reported, High with low confidence. A proof is anything of: a
  signature or keyed hash, a decryption, a secret or key that is compared or looked up, the address of the
  sender held against a list, HTTP Basic, a question back to the provider, or a field or header named for one
  of these. For Yii the call is followed into the class that the action names and a few steps on inside it, so
  a function that would prove the message and that nothing calls does not count. Also for Laravel, in the
  handler alone.
- **Two smaller reads of the same handlers.** `routes:proof-compared-loosely`: the signature is compared with
  `==`, `!=` or a comparison of texts and `hash_equals` stands nowhere (Low). `routes:debug-output-open`: the
  code prints `$_SERVER`, `$_ENV` or `phpinfo()` (Medium).
- **A fourth mistake of the Yii rule, repaired.** A `beforeAction` that named the user and threw counted as a
  check before every action of every controller that inherits it. In the payment system it is a base
  controller that stops banned addresses and keeps a read-only administrator from saving, and a visitor walks
  through it. So the open lists of its controllers were never read. It now counts only where it sends away a
  caller who is not signed in (`refusesGuests`). With it: a method that many controllers inherit is one
  finding, named by the controller that writes it, and a check under the name of a current user or of a role
  (`currentUser`, `isAdmin()`) is known as a check in the code of an action.
- **Run on the same real source.** 2,051 actions, 1,607 with a filter before them, 444 without, 40 reported by
  the comparison of filters (13 before the repair, and 185 before one method was one finding). Of the 40, 8
  only read and would be asked for live where the crawl saw an address of them, and 32 are held. The new rules
  report 16: 8 messages without a proof, 5 loose comparisons, 3 pages that print the server. Of the 8, five are
  handlers with no proof at all, two have a function for the signature that nothing calls, and one is probably
  wrong: it asks the provider back by a name that the rule does not know. Nothing was sent to the application.
- **What it is not.** All of it is text. A proof in a filter class that is not known as one, in a web server
  in front, or deeper than the rule follows is not seen. The rule is silent where a proof stands that does not
  gate the write, that is weak, or that is skipped in a test mode. Addresses that a URL rule renames are judged
  by the name of the action, not of the address. Whole controllers with request forgery protection off, a
  payload logged whole, and an amount taken from the message are not read yet.

### Five small checks, all of them reads

- **The name and the password as HTTP Basic** (`session:basic`, in the proxy's session check,
  `scanner-images/egress-proxy/session-check.ts`). After the identity signed in the usual way, its signed-in
  check is asked for with no cookie and with the name and the password as a Basic header, twice. If that opens
  it and no credentials at all do not, the password goes with every request and a second step is passed by.
  Medium, or high where the identity has a second step. The header is built and used inside the proxy and is
  in no log and no finding. Only the signed-in check of the identity is tried, no other address.
- **A token in the address that opens a page alone** (`headers:token-in-url`, `lib/engine/header-checks.ts`).
  Where a page that was reached signed in has a parameter that looks like a token, a visitor asks for it with
  the token, without it, and with a made-up one. Reported only when the token opens the page, twice, and the
  other two do not. The token is never written: the finding shows its length.
- **A redirect from https to http** (`headers:redirect-to-http`). A redirect that the crawl saw on an https
  target and that points to the same host over http. It is asked once more and not followed, and the finding
  says whether the answer also carries HSTS.
- **A name of the inner network in a response header** (`headers:internal-name`). A header whose name says it
  names a server, or any header that carries an inner address or a host name ending in `.local`, `.internal`
  and the like. Low. Not judged by address when the target is itself on a local address.
- **A log that was left behind** (`config:log-file`, `lib/runners/config.ts`). Ten fixed names (`debug.log`,
  `error.log`, `geckodriver.log`, `runtime/logs/app.log` and others) are asked for. An answer counts only when
  most of its first lines begin as lines of a log do, so a site that answers every address with its front page
  gets nothing. The lines are counted and none is kept. Many servers send a log as bytes
  (`application/octet-stream`), which the proxy hands on without its text. For an address that ends in `.log` or
  `_log` the proxy now reads the text all the same. The first scan on containers found that: the unit test asked
  the fixture directly and had passed.

**Proven.** In unit tests for each (`tests/unit/header-checks.test.ts`, `config-checks.test.ts`), on a
vulnerable and a fixed copy. In scans on real containers (`tests/e2e/pentest-report-checks.spec.ts`): the weak
copy of `tests/fixtures/header-app.mjs` gets the server's name, the token and the Basic sign-in, its fixed copy
gets none of them, and the careless copy of `tests/fixtures/config-app.mjs` gets the log. A dump of the
database after the scans holds no password, no Basic header and no line of the log, and nothing that the new
checks wrote holds the token. The proxy's
image is `qaphela/egress-proxy:0.27.0`.

**A long list of routes (2026-12-22).** A real source had 1,975 routes that change something on a GET, more
than the settings of the proxy hold, so the proxy refused every address and the scan found nothing. The list
now goes to the proxy by a command (`source-changes`) once it listens; until it has come the proxy opens no
address, and the scan stops if the proxy counts fewer routes than were sent. A list in the settings stays as
it was for a short one. Only beyond 4 MB is a scan refused (`tests/unit/egress-proxy.test.ts`,
`tests/unit/laravel-source.test.ts`).

**The redirect on containers (2026-12-21).** `tests/e2e/pentest-redirect.spec.ts` starts two small sites that
speak https with a certificate made by the test: the one whose old address sends the visitor on over http gets
the finding at that address, the one that stays on https gets none. The test needs `openssl` and is skipped
where there is none.

**A scan of the local copy of the payment system (2026-12-21).** Standard, signed out, by its address alone
and with no source folder. It showed one more thing to repair: the log that the report named is there, but it
is empty, so there were no lines to judge and the check said nothing. An empty log is now a finding of its own
(`config:log-file-empty`, Info): the server says that the file holds nothing (`content-length: 0`) and refuses
a made-up name ending in `.log` beside it. The next scan reported it, and the file is in the web folder of the
source. The other four checks had nothing to find there signed out: the redirect of that copy stays on https,
no response header names a server, and the Basic and the token checks need an identity, and the project has
none yet.

**Where the proof ends.** The Basic check tries one address. The token check looks at four pages at most in
one scan. The checks that need somebody signed in have not been run on a real application.

**Found while proving it, and not repaired.** A token that stands in a link of a page is kept wherever the
scan keeps the address as it saw it: the list of addresses, the recorded answers, the log of the steps and a
finding of ZAP. The first run of the test read it there. The proxy strikes the secrets of a session it made,
and a token in a link is none of them. The new check writes only its length, but the rest of the scan does not
know that it is a secret. To strike it everywhere, the scan would have to treat a token that a check proved to
open a page as a secret from then on, and clean what was already written. That is a change of its own.

### What of the report was left for later

- **An action that the Yii rule reports is not asked for on the running target.** The rule reads source, and
  the check of what a visitor reaches takes its addresses from the crawl, which does not find an address that
  no page links to. Asking for the reported actions that only read, as a visitor, would turn "no filter in the
  source" into "answers a stranger", which is what the report's gravest finding was.

- **Identifiers that are easy to guess**, as a fact that an attack path can use.
- **Scripts from another site without a hash**, on pages that are not payment pages.
- The report called a fix proven where the answer was an error status. Qaphela already refuses that: a retest
  says "not looked" when it could not ask the same question again.

## What is left

- **The payment findings are joined to no finding of another step,** and to no attack path. A stranger who
  reads an order and a message that is not verified are not yet said to lead to each other: no check saw one
  used for the other.
- **The comparison of two scans** still reads a payment case that could not be judged as "the step ran". Only
  the retest reads the facts of the run.
- **The stand-in speaks a protocol of its own.** An application that is built for one real provider cannot be
  pointed at it without work.
- **"More decimals" is not a case** of the amount check.
- **A scan leaves what it made:** orders, one or two paid test payments, a refund, a top-up and vouchers. That
  is why the target has to be disposable. Nothing undoes them.
- **A case that held is not told to the ledger as "no effect seen".** Its change stays at "response received".
