# TO START EVERY SESSION

Paste this file at the top of every build session. It is the always-on context and the rules that
do not bend. Read it with:

- `ROADMAP.md` - what to build, in what order, and how each phase is proven done.
- `DESIGN.md` - how the dashboard looks and behaves, screen by screen.

---

## 1. What we are building

**Qaphela** is a web application security scanner with a dashboard. You give it a target (a URL,
and optionally the source code of the same app), it runs a battery of established security tools
against it, and it hands back one clean, de-duplicated, explained list of findings: the weak
spots, the open doors, the misconfigurations, ranked by how much they matter, each with the
evidence and a fix.

It does two kinds of scanning and joins them up:

1. **Dynamic (DAST), the running app.** It crawls the live site, maps every page, form and API
   route, and probes them the way a scanner does: injection, cross-site scripting, broken
   access control, security headers, TLS, known-CVE fingerprints, exposed files.
2. **Static (SAST), the source.** When you point it at the repo too, it reads the code and the
   dependencies for the same classes of bug at the source, plus leaked secrets, dangerous
   configuration and framework-specific mistakes.

The point of doing both is that each catches what the other misses, and together they let Qaphela
say not just "this endpoint looks injectable" but "this endpoint is injectable *and here is the
line of code that does it*".

> **Name:** *Qaphela* is a working name (isiZulu, roughly "be watchful, take care"). Check the
> meaning with a first-language speaker, and check trademark and domain, before it goes anywhere
> public. It is used everywhere in these docs so a rename is one find-and-replace.

**Who it is for:** you, first. The whole of Part A is built and proven against your own projects
(Next.js and Postgres to start, then PHP and Laravel), running locally in Docker. Part B turns it
into a service other people could use with accounts and scheduling.

**What it is not:** it is not an attack tool for other people's systems, it is not a botnet, it is
not a stress or denial-of-service tool, and it does not break into anything. It finds weaknesses
and reports them. Every intrusive action is scoped to a target you registered and can be switched
off. (See Rule 1 and Rule 7.)

**Our edge is three things:**

- **One tool, both sides.** DAST and SAST findings for the same app, correlated, in one list.
- **Framework-aware.** It knows what a Next.js app and a Laravel app each get wrong, not just
  generic web checks.
- **Explained, not dumped.** Raw scanner output is noise. Qaphela de-duplicates across tools,
  ranks by real severity, and writes each finding in plain words with a reproduction and a fix.

---

## 2. People who use it

In Part A there is one user: you, on your own machine, no sign-in. The roles below arrive in Part
B when it becomes a service. Build the data model with `user_id` and `project_id` on the right
tables from the first migration (same discipline as a multi-tenant app), but do not build the
login screen until Phase 11.

| Role | Who they are | What they do here |
|------|--------------|-------------------|
| **Owner** | You, or whoever runs the instance | Everything: projects, targets, scans, settings, keys |
| **Engineer** | A developer on a project | Register targets, run scans, triage and fix findings |
| **Viewer** | A lead or a reviewer | Read-only: scans, findings, reports |

---

## 3. Current state

*Update this block every time a phase ships.*

- **Phase 0 (Foundations) shipped 2026-12-15.** The skeleton, the data model, the worker, the
  sandboxed Docker runner, the egress proxy, the shell and the self-test.
  See `docs/completed/PHASE_0_COMPLETE.md`.
- **Phase 1 (Projects, targets, the scan runner) shipped 2026-12-15.** Projects, the target
  registry with its scope rules, scans with live steps and cancel, httpx through the whole pipe,
  findings stored once per fingerprint, redaction of logs and evidence.
  See `docs/completed/PHASE_1_COMPLETE.md`.
- **Phase 2 (Recon and the DAST core) shipped 2026-12-15.** Three profiles (Recon, Standard, Deep
  behind a confirmation). The katana crawl and the site map, ZAP passive and active, nuclei with
  its templates baked in and sorted by request method, testssl.sh through a scoped TCP relay,
  schemathesis (GET only), the out-of-band SSRF probe. The egress proxy now also enforces a rate
  ceiling, idle timeouts and the request methods a profile may send. The Findings explorer, the
  finding page with the status control, the site map panel. Known-answer targets: the planted app
  (`tests/fixtures/planted-app.mjs`) and Juice Shop (`scanner-images/dev-targets`).
  See `docs/completed/PHASE_2_COMPLETE.md`.
- **Phase 3A (The foundation for signed-in scans) built 2026-12-15.** The egress proxy looks inside
  TLS and checks Host headers. Scan identities in an encrypted vault, sign-in by form, JSON, header
  or cookie, a crawl and a passive ZAP pass as each identity, recorded requests, HAR and Burp
  import. Signed in, a scan only reads, on every profile. See `docs/completed/PHASE_3_COMPLETE.md`.
- **Phase 3B (Who can read what is not theirs) built 2026-12-15.** The access control engine, with a
  private text in a test account's records as proof, the access table with a person's decisions, and
  the Next.js route inventory. Two-factor sign-in, and sign-in by hand in a browser window for a
  CAPTCHA or single sign-on. A scan now signs in before it runs the heavy tools. Juice Shop scanned
  signed in, Standard and Deep. Known-answer app: `tests/fixtures/access-app.mjs`, a vulnerable and a
  fixed copy. See `docs/completed/PHASE_3_COMPLETE.md`.
- **Phase 3C (Headers, origins and sessions) built 2026-12-16.** The egress proxy also checks a second
  method, path or site named in a header, the query or the body, and calls inside a call
  (`scanner-images/egress-proxy/routing.ts`). Two steps of our own: `headers` (what answers miss, and
  which request headers the server believes, each with a control and a cache key) and `session`
  (cookie flags, made-up tokens, the identifier at sign-in, signing out). Known-answer app:
  `tests/fixtures/header-app.mjs`, a vulnerable and a fixed copy. See
  `docs/completed/PHASE_3_COMPLETE.md`.
- **One scan worker is active at a time** (`lib/scan/worker-lease.ts`). Start a new one after an
  update: the old one finishes its scan and ends. A worker that meets a scan planned by a newer
  version puts it back in the queue and ends. Workers from before 2026-12-16 do not know this and
  have to be stopped by hand, once.
- **Phase 3D (Changing what is not yours) built 2026-12-16, Phase 3 not complete.**
  On a target marked disposable, write tests with records the scan makes itself, through a ledger in the
  proxy (`ledger.ts`, `recipes.ts`, `graphql.ts`), and account recovery with throwaway accounts and a
  local mailbox. Known-answer apps: `tests/fixtures/write-app.mjs`, a vulnerable and a fixed copy, and
  crAPI (`scanner-images/dev-targets/crapi`). See `docs/completed/PHASE_3_COMPLETE.md`.
- **Every change is written down before it is sent** (Phase 3F, step 3): `hold.ts` in the proxy, `lib/writes/changes.ts`
  in the worker, tables `change_attempts` and `change_events`. Whoever starts a proxy gives
  it a ledger (`changes`), or it sends only GET, HEAD and OPTIONS, and no sign-in. `/changes` lists what needs a person.
- **Nothing is changed without verified containment and a yes for that scan** (Phase 3F, step 4): `lib/containment/`.
  `rules.ts` judges, `verify.ts` asks Docker and tries from inside, `approval.ts` binds the yes. This holds for the write tests
  and the account recovery too, so they do not run on an application at `localhost`. In a test, only `runScan` can be given a
  stand-in for the check (`tests/e2e/contained.ts`). The worker cannot.
- **Templates that make something new have a step of their own** (Phase 3F, step 5, built and approved 2026-12-17):
  `lib/scan/tools/change-templates.ts`, and a port in the proxy that is open for one approved template at a time. None is
  reviewed as additive (`nuclei-reviewed.json` holds only templates that read), so it runs nothing yet. A test makes its reviews in memory.
  Templates that change or delete what is there (step 6, built and approved 2026-12-17) run in the same step under the same
  controls. `ChangeTemplate.class` tells the two apart, in the confirmation, the ledger and what a person is asked to do.
  With a new nuclei image, look again at `ROLLED_HERE` in `lib/runners/nuclei.ts`: an end-to-end test fails when it does not fit.
- **The write tests and the recovery check cover more** (Phase 3F, built and approved 2026-12-17): file uploads,
  objects and lists in a JSON body and ids in the query string (`recipes.ts`), up to 100 wrong codes, and a token lifetime
  up to a week over two scans (`recovery-check.ts`, `leftToken()` in `lib/writes/recovery.ts`). Egress proxy 0.19.0.
- **The second sign-in step** (Phase 3E, built 2026-12-17, approved 2026-12-18): `second-step.ts` in the proxy, run in the session
  step for an identity with two-factor codes. It waits for new codes, so it takes a minute or two. Known-answer app:
  `tests/fixtures/sign-in-app.mjs`, with `weak` for the careless copy. Egress proxy 0.20.0.
- **Local names:** a name that this computer's hosts file gives to 127.0.0.1 can be a target.
- **A GET can change something.** The proxy's guard refuses addresses that sound like it, signed in or
  not (`guard.ts`, `identity.ts`): by the words of an address and of a link, in English and eleven other
  languages, and for a Next.js, Laravel or Yii 2 project with a source folder by what its GET routes do
  (`lib/engine/source-changes.ts`, `laravel-changes.ts`, `yii-changes.ts`), installed packages included. Packages in `BY_NAME` and
  `PHP_BY_NAME` (`lib/scan/source-routes.ts`) go by the names of what is called. Without source a harmless name can be narrowed, not ruled out.
- **A Yii 2 app names its pages in a parameter** (`/index.php?r=order/view`, Phase 3F, built 2026-12-18, waiting for
  review). The guard reads it (`query` and `unless` of a `SourceChange`, `guard.ts`), and so do the site map, the header
  step and the access table (`pageTemplate()` and `routeParam()` in `lib/engine/fingerprint.ts`). **The identity of a
  finding does not hold it:** `routeTemplate()` is unchanged, because a change there would lose every stored finding.
  So two findings of one kind on two such pages are still one finding. Known-answer app: `tests/fixtures/yii-app.mjs`.
  Egress proxy 0.21.0.
- **Phase 5, how a page shows the text of a record** (built 2026-12-19, approved 2026-12-20). A write recipe can name a
  page (`view`). The write step makes one more record with a harmless mark for a browser in its text
  (`renderText()` in `recipes.ts`), and its owner loads the page in the pinned Chromium (`lib/engine/render-check.ts`).
  A browser for ZAP's rule 40014 was weighed and left out: ROADMAP.md, Phase 5.
- **Phase 5, send less** (built 2026-12-19, approved 2026-12-20). On Standard, a nuclei template about one of five
  products runs only where httpx or the crawl saw a sign of that product (`lib/runners/nuclei-technology.ts`, a table
  a person wrote, and `lib/runners/nuclei-families.ts`, written by `npm run nuclei:families` after a new nuclei
  image). Every scan has a request budget (`lib/scan/budget.ts`): the proxy refuses what is over it, and signing in and
  the removal of test records are never counted. Egress proxy 0.23.0 and migration 0021: run `npm run db:migrate` and
  `npm run images:build`, and start the worker again.
- **Phase 5, impact on the finding page** (built 2026-12-20, approved 2026-12-20). A person labels the routes of a
  target that matter (Payments, Personal data, Admin) on the page of the target. A finding says whether it is at such
  a route or leads to one through attack paths (`lib/engine/impact.ts`, pure, and `lib/targets/labels.ts`). The same
  file holds the words for "How it was found", "How it could be abused", "How to reproduce it safely" and "How to
  check the fix". A new tool needs a line in `HOW` there, and a new category a line in `ABUSE`. No label moves a
  severity. Migration 0022: run `npm run db:migrate`.
- **Phase 5, five parts built 2026-12-20, approved 2026-12-20:** the specification of an API out of a page that shows
  one, the gaps of the normalisers, attack paths through a script and a session, a second method for SQL injection,
  and a retest of what `schemathesis` and the out-of-band probe reported. `docs/completed/PHASE_5_COMPLETE.md` has a
  section for each. `sqlmap` and `dalfox` were weighed and left out, and that was approved: do not add them.
- **Phase 5, three more parts built 2026-12-20, approved 2026-12-20:** three more kinds of thing in attack paths
  (being signed in, the source, an address), the tests of a link by the verification stage, and the labels in
  the list of findings. And a run on the real targets, with what it showed: "Run on the real targets" in
  `docs/completed/PHASE_5_COMPLETE.md`. Two things to know from it. The second method for SQL injection cannot
  verify a parameter inside `LIKE '%...%'`, which is how most searches are written: a known limit, not built,
  and listed under "Left for later" at the end of Phase 5 in `ROADMAP.md`.
  And the local copy of Callpay has a second target on Standard, signed out, which found nothing above medium
  and no path: the next step there is reading with two test merchants.
- **Phase 5, a retest of the steps that change the target** (built 2026-12-20, under the approval of that day to
  close the phase with it). A finding that `writes`, `recovery` or `change-templates` reported can be tested
  again alone (`CHANGES_THE_TARGET` in `lib/engine/retest.ts`). Such a retest is a scan that changes the target
  in everything that matters: it is queued only with a person's yes for that one retest
  (`createRetest` in `lib/scan/retest.ts`, with the same `approve` as a scan), and the worker checks the yes and
  the containment again by the code that a scan runs through. Rules to keep when changing it:
  - No yes, no retest. There is no half that only reads, and the server refuses for itself, whatever the page sent.
  - The yes is bound to everything a scan of the target would change, not only to the step that runs. The dialog
    shows only the tests of the step that runs, and only those are put into the configuration of the retest.
  - `planFor` hands a recipe, the recovery check or a template only to a step that the retest names.
  - A retest that reads carries no approval and is not marked as disposable, whatever was sent with it.
- **nuclei's templates: one group is approved** (2026-12-17, by Patricio): 3,938 templates that ask for a fixed address
  and only read, 1,273 of them on Standard. Everything else still does not run: see "What is not reviewed" in
  `docs/completed/PHASE_3_COMPLETE.md`. A new nuclei image ends every approval whose file changed.
- **Phase 3 is complete** (2026-12-18). What stays a limit is in `docs/completed/PHASE_3_COMPLETE.md`. Two things were
  decided against, and are not open: tests that change a UAT system (step 7 of 3F), and reading frameworks other than
  Next.js, Laravel and Yii 2.
- **Phase 4A is built** (`docs/completed/PHASE_4_COMPLETE.md`). Built and approved 2026-12-18: known
  vulnerabilities in the packages of the source, with Trivy and OSV-Scanner, and CISA's catalogue of known exploited
  vulnerabilities, for ZAP's alerts too, and the list of the packages of the source (SBOM) with syft, stored with the
  scan, whether the source imports a package that has a known vulnerability, and secrets, with gitleaks, in the source
  with its history and in the scripts the target sends to a browser, and our own checks of how the target is set up
  (`lib/runners/config.ts`), and what a visitor who is not signed in is handed (`lib/runners/exposure.ts`). Every
  item of 4A is built and approved, and `main` holds it. What to know before changing it:
  - A finding in CISA's catalogue is listed first, and since Phase 5 it is rated at least High
    (`lib/engine/risk.ts`). A
    scan that cannot fetch or read the catalogue marks nothing and takes no mark away (`lib/engine/kev.ts`).
  - A normaliser that knows the CVE numbers of what it reports puts them in `cves`. The scan does the looking up.
  - **A config check counts an answer only by its form,** never by a status of 200 alone: many applications answer
    every address with their front page. Of a `.env` only the names are kept. Of a `.git` folder `HEAD` is fetched, and
    `config` only when `HEAD` is not handed out, and nothing of `config` is kept. A stored answer that has the form of a file of settings loses every value (`cleanBody`).
  - **The exposure step never guesses an address and never changes an identifier.** It asks once for what the crawl
    reached as a visitor. That something is public is no finding: it takes a credential or several values, and then
    the decision for "Signed out" in the access table says whether it is meant to be. Without one the confidence is
    low.
  - **No scan keeps a personal or financial value that the target handed out** (`lib/engine/sensitive.ts`). Three
    places take them out, and a whole scan proves each: a stored answer (`cleanAnswer`), every finding
    (`maskAnswer` and `maskSeen`, in the one `store` of `run-scan.ts`), and every line a tool prints
    (`createStepLogger`). The values a scan saw are held in memory for that scan only. A new place that stores
    text of the target has to go through one of these.
  - **gitleaks is always run with `--redact=100`, and a report with a value in it is refused whole**
    (`parseGitleaks`). Qaphela never has a secret's value, so it cannot store, log or try one. Do not add a hash of
    the value for identity: a finding is one rule in one file by one commit and line, and a commit does not change.
  - **A stored answer of the target is masked by the form of a key too** (`redactSecrets`): a script can hold a
    secret key under any name. Publishable keys (`pk_`) are left alone on purpose.
  - **"Not imported" is about names, and never hides or lowers a severity** (`lib/engine/imports.ts`). A package can
    run as a part of another one. Such a finding is listed after the others of its severity. Where it cannot be told
    (another ecosystem, no file of the language, a Composer package without a namespace) nothing is said: never
    "not imported".
  - **The SBOM is cleaned before it is stored** (`parseSbom` in `lib/runners/syft.ts`): a lockfile can name a private
    registry with a token in its address. What the download gives is what was stored, never what syft printed.
    Nothing reads a stored list yet: checking an old scan against new advisories is not built.
  - **A fetch that fails must not write a new day.** The day a database was fetched is what a scan says about its
    advisories. OSV-Scanner ends with 127 when it cannot fetch and leaves the older database: only an exit of 0 or 1
    writes the note (`osvFetchScript`). This was wrong once, and only a run without a network showed it.
  - The scan of the source has **no network**. The databases of advisories are in the Docker volume `qaphela-vuln-db`
    and are fetched once a day by another container (`lib/scan/vuln-db.ts`). That one is the only container that
    reaches the internet past a scan's proxy, and it is given nothing of the project. Keep the two apart.
  - A tool's report is never written to the step's log, only what the tool says about itself.
  - Both tools must name an advisory the same way, or one finding becomes two (`advisoryOf` and `ecosystemOf` in
    `lib/engine/normalisers/deps.ts`).
  - Trivy 0.69.4 to 0.69.6 were published by an attacker in March 2026 (GHSA-69fq-xp46-6x23). The image is pinned
    by digest, as every image is. Read the release's own page before changing it.
- **Phase 5 is closed** (2026-12-20, branch `phase-5`, `docs/completed/PHASE_5_COMPLETE.md`). Every item is built
  and ticked. What was moved out of it is listed under "Left for later" at the end of Phase 5 in `ROADMAP.md`.
  4B was built on the branch `phase-4b` (`docs/completed/PHASE_4_COMPLETE.md`).
- **Phase 6 is built and in `main` (2026-12-21), every item ticked** (`docs/completed/PHASE_6_COMPLETE.md` says where it
  ends and what is left, `docs/completed/PHASE_6_PROGRESS.md` records each part). Built and approved
  2026-12-20: the stack detector (`lib/engine/stack.ts`) and the source rules of the Next.js and Laravel packs
  (`scanner-images/opengrep/packs`). Built and approved 2026-12-20: the live checks of both packs
  (`lib/runners/framework.ts`, run by the step `config`). Built and approved 2026-12-20: middleware that
  does not cover a route (`lib/engine/middleware-gap.ts`, the step `routes`). Built and approved
  2026-12-20: the same comparison for Laravel (`lib/engine/laravel-gap.ts`), one step into a function that a
  route calls, and the conditions of a middleware. Built 2026-12-20, approved 2026-12-21: the part of 6B that
  only reads, the scripts of a payment page (`lib/engine/payment-page.ts`, the step `payment-pages`). Built
  and approved 2026-12-21: the stand-in provider (`scanner-images/pay-standin`) and the two copies of
  a payment app (`tests/fixtures/pay-app.mjs`). Built and approved 2026-12-21: the settings of the payment
  checks, their two secrets in the vault, where they may run, and the yes for one scan
  (`scanner-images/egress-proxy/payment-rules.ts`, `lib/writes/payment.ts`). Built and approved 2026-12-21: the honest payment that goes
  first (`scanner-images/egress-proxy/payment-check.ts`, the step `payment-flow`), the positive control.
  Built and approved 2026-12-21: the five payment checks that follow it in the same step, for the provider's
  message, the amount, the return page, twice at once and whose order it is (findings in
  `lib/engine/payment-callbacks.ts`, `payment-amount.ts`, `payment-return.ts`, `payment-race.ts`,
  `payment-whose.ts`). One scan finds all eleven planted cases of `tests/fixtures/pay-app.mjs` and none on its
  fixed copy (`tests/e2e/phase6b-payment-checks.spec.ts`). The proxy's image is `qaphela/egress-proxy:0.28.0`.
  Built 2026-12-22, approved 2026-12-25: a long list of the routes of the source that change something reaches the
  proxy by a command after it listens, not in its settings, which hold only about 80 KB (`placeChanges` in
  `lib/engine/source-changes.ts`, the command `source-changes` in `scanner-images/egress-proxy/proxy.ts`). Until
  the list has come the proxy opens no address, and the scan stops if the proxy counts fewer routes than were sent.
  Built 2026-12-21, approved 2026-12-25, after a penetration test report of a payment system was read (the report
  is confidential, is ignored by git, and nothing of it may be copied into code, fixtures or documents): the
  step `routes` also compares the actions of a Yii 2 application with the filters before each
  (`lib/engine/yii-gap.ts`, the rule `routes:yii-action-without-access-check`, read through `yiiGuarded` in
  `lib/engine/yii-changes.ts`), and five small reads: the password as HTTP Basic (`session:basic`, inside the
  proxy), a token in the address that opens a page alone (`headers:token-in-url`), a redirect from https to
  http (`headers:redirect-to-http`, `tests/e2e/pentest-redirect.spec.ts`, needs `openssl`), an inner name in a
  response header (`headers:internal-name`) and a log left behind (`config:log-file`, and `config:log-file-empty`
  for one with nothing in it). Fixtures:
  `tests/fixtures/yii-gap-repo.mjs`, and the options `pentest` of `header-app.mjs` and `log` of
  `config-app.mjs`. Proof on containers: `tests/e2e/pentest-report-checks.spec.ts`. Built 2026-12-21 after
  that, approved 2026-12-25 and with unit tests only: the step `route-visitor` asks the running target, as a
  visitor and with two controls, for the routes that the source rules report and that only read
  (`lib/runners/route-visitor.ts`, the rule `route-visitor:opens-without-sign-in`); and the step `routes` also
  reads, for the handlers that nothing stands before, what must stand in its place (`lib/engine/notify-gap.ts`:
  `routes:notification-without-proof`, `routes:proof-compared-loosely`, `routes:debug-output-open`). In the Yii
  rule a `beforeAction` now counts only where it sends away a caller who is not signed in (`refusesGuests`),
  and a method that many controllers inherit is one finding. The Yii rule was run on the
  source of the local payment system on 2026-12-21 (40 of 2,051 actions reported after that repair, and 16
  findings of the three new rules, for a person to judge), and
  the project "Callpay (local)" was scanned by its address, signed out. It has no identity and no source folder
  yet, so nothing that needs a sign-in has run there. `docs/completed/PHASE_6_COMPLETE.md` has the bounds of each.
  Built 2026-12-22 on the branch `pentest-limits`, approved 2026-12-25: a GET that is no sign-out and ends
  the session is a finding of the session step (`session:get-terminates-session`,
  `getsThatEnd` in `scanner-images/egress-proxy/session-check.ts`). Signed in, a scan does not open an address
  that by its name sets a language or a preference (`setsPreference` in `guard.ts`), nor one after which
  the session was found ended: the session check opens each once, with a sign-in of its own. The proxy's
  image is `qaphela/egress-proxy:0.32.0`. "6C, a GET that ends the session" in
  `docs/completed/PHASE_6_PROGRESS.md` has the rules and the bounds.
  Built 2026-12-23 on the branch `pentest-limits`, approved 2026-12-25: record-level ownership without a
  profile text, and sequential identifiers. A real detail endpoint (a payout, a transaction, an order)
  returns record fields without repeating the owner's email or organisation name, so a marker never
  reaches it and the record comparison ran zero checks on it. The engine now works the owner out from the
  scan (`inferStructuralOwners`, `ownersFromLists`, `ownersFromCrawl`, `confirmStructural`,
  `compareStructural` in `lib/engine/access.ts`): an identifier a list named for one account and no other
  and no visitor, or a parameterised detail only one account's pages linked that the owner is given and a
  visitor refused. A route whose two accounts' own records read almost the same once numbers are set
  aside is a shared or generic sub-resource (`skipStructural`), and nothing is claimed; an id a real
  detail route was already found for in the crawl is left to the crawl and marker comparisons, not
  fabricated as a child of the list route. These object findings are medium confidence and not
  marker-verified; no value of the record is stored, only field names and a masked shape (`shapeOf`,
  `listedIds`, `recordsLookAlike` in `access-parts.ts`). Where the records of two test
  identities are numbered one step apart, the one is asked for the record of the other (`sequentialIds`,
  `adjacentRead`), read-only, and so is a visitor: only identifiers known to belong to a test identity,
  never a range and never id-1 or id+1 on a guess; a reader counts only when given the kind of record the
  owner is given, and not where a person allowed it; a successful
  adjacent cross-account read is a low amplifier (`access:sequential-id`, CWE-639), not a standalone high
  issue. Proof: `tests/unit/access-records.test.ts`, `tests/fixtures/record-app.mjs`,
  `tests/e2e/phase3b-records.spec.ts`. No proxy image change: the new work is in the engine, not the proxy.
  Built 2026-12-23 on the branch `pentest-limits`, approved 2026-12-24, with unit tests
  (`tests/unit/access-sensitive.test.ts`) and proof on containers
  (`tests/e2e/pentest-sensitive-routes.spec.ts`, the two copies of `tests/fixtures/sensitive-app.mjs`):
  two more checks, both without a proxy image change. (1) What the
  real-world floor holds back is a finding. After every step the scan reads the proxy's log
  (`heldByFloor` in `lib/scan/held.ts`, called in `run-scan.ts`) and stores `access:sensitive-route-held`,
  for information, for each method and route that was refused with `REAL_WORLD_REASON` and that the site map holds
  as a form or a call with that method: without the query and the body, which hold a scanner's payload.
  A scanner also tries a POST where no form is; that is counted in the step's log and never reported, so
  do not take the site map out of `heldByFloor`. The access comparison reports `access:sensitive-route`
  (high, medium confidence) where a route named by `REACHES_WORLD` gives a visitor, or an ordinary account
  where only higher accounts are led there, the page of a reader who is led there (`exposes` in
  `lib/engine/access.ts`), and one `access:sensitive-route-gated` for information that lists the routes
  that turned a visitor away. Texts: `lib/engine/access-sensitive.ts`. A held finding is never more than
  information: nothing was sent, so nothing is known. (2) Lists filtered by a tenant parameter
  (`tenantLists`, `tenantParam`, `access:tenant-list`): a value belongs to the one account whose crawl
  alone named it, the others ask for the same address, and a reader counts by identifiers of the owner's
  list that are in neither its own list nor the control, or by wording where there are none. Only values
  that a crawl named are asked for. No identifier and no value of a list is stored. A new rule of the
  tool `access` whose way of finding is not the comparison needs its own sentence in `HOW`
  (`lib/engine/impact.ts`).
  Run on the agent portal of the local payment system on 2026-12-24 (three Standard scans, two merchants
  signed in), approved 2026-12-24: nothing open, no list read across tenants, no false positive, and two
  repairs of the access table. The brackets of a parameter name that a page encoded twice (`%255B`) are one
  address (`add` in `lib/engine/access.ts`). A Yii URL rule whose parameter takes one of a few words,
  `<controller:(a|b|c)>/<action>`, is spelled out into its addresses, at most 12 (`SPELLED_OUT`,
  `addressesOf` in `lib/engine/yii-routes.ts`): left as a parameter, every `/word/index` was read as that
  rule's and its first word as a record. Not shown by the run: the role comparison (both accounts are
  elevated) and a held request (Standard sends no POST). The tenant lists were compared in both
  directions (corrected 2026-12-25: this said they were not). The item
  in `ROADMAP.md` under 6C has the numbers and what is still open.
  Built and run there on 2026-12-24, approved 2026-12-24: an address that the crawler read out of a script
  with its escapes (`?a=1\u0026b=2`) is read as the address the page meant, where the output of katana is
  read and where the access step is given what a crawler reached (`asWritten` in `lib/runners/address.ts`).
  katana still sends the misread address to the target.
  Built 2026-12-24 and run there 2026-12-25, approved 2026-12-25: the log of the access step names each list
  filtered by a tenant that it compared, by its route and the account whose tenant the value is, never the
  value (`tenantNoted` in `lib/engine/access.ts`).
  Built and run there on 2026-12-25, approved 2026-12-25: the access table holds 1,000 routes (`MAX_ROUTES`),
  since at 300 it left out the routes of the source that no link leads to, and the requests of the step
  are the limit that counts. The step takes about twice as long on a large application.
  Said by the owner on 2026-12-25: Qaphela is to scan any kind of system (a payment gateway, a shop, a CRM,
  a social network), so a check is not to rest on the words or the framework of the payment system alone.
  And: it is not only a scanner. The whole way belongs to it, to find, prove, explain, report, hand over and
  test again, and a run reports everything, also what it could not test.
  Built and run there on 2026-12-25, approved 2026-12-25: `access:sensitive-route-unlinked`, a sensitive route
  of the source that no page links to and that opens for a visitor, where another route of its section turns
  the visitor away. Medium, confidence low, for a person to decide. A route that another system calls and an
  answer that is no page are left out. Silent on the agent portal; proven to find by unit tests only.
  Built 2026-12-25 in one stretch of work, approved 2026-12-25:
  - **6C.** The same for Laravel and Next.js as for Yii (a form that one handler shows and saves, the caller's
    own session, a write that many routes share, and the way from a route to its write, shown where a route is
    refused); the three things seen on 2026-12-22 (the sign-in test, the answer of the proxy that named files
    of the source, the reading of a source kept while nothing that was read has changed,
    `lib/scan/source-kept.ts`); and `payment-pages:script-not-pinned-elsewhere`, a script of another party
    without a hash on a page that is no payment page, one finding for each party. Open in 6C: the second
    reading for Laravel and Next.js, and a measurement on a real source of those two.
  - **6C, level 3, built 2026-12-25 on the owner's word of that day, approved 2026-12-26.** The write tests and
    the payment checks on a target that a person declared a test system outside Docker (Rule 7, fourth
    exception). The panel "A test system outside Docker" on the page of a target, the dialog of a scan that
    says "Not checked", `uncontained` on the approval, the snapshot and the plan, and `outside` in what the
    proxy is told (image `0.37.0`, migration `0029_uncontained`). Proven by unit tests of every gate with and
    without the declaration (`tests/unit/level3.test.ts`, and the level 3 cases in `payment-baseline` and
    `report`). **Not proven: a scan that changed a real system outside Docker.** No such scan was run.
  - **Phase 9, first part.** The report of a scan at `/scans/<id>/report`, with a print view, and the exports
    JSON, SARIF 2.1.0, CSV and the list of what was not tested at `/api/scans/<id>/export`. One object
    (`ScanReport`, `lib/report/`) is what all of them are written from, so they cannot disagree. **What was not
    tested stands before the findings** and is made only from what the scan kept (`lib/report/not-tested.ts`).
    A line leaves its list `NEVER` in the commit that builds the check for it. Not built: the stored PDF, the
    report of a target over time, the compliance mapping, the incident record.
  - **Phase 7, first part.** The AI layer for one finding: explain, how to see it again, a draft of a fix and
    a suggested severity (`lib/ai/`). Off until a person saves a key and switches it on. The model gets the
    stored words of one finding and its evidence, cleaned a second time, and no tool. Every sentence has to
    name the evidence it rests on, or the whole answer is refused. It is stored in `findings.ai` only and
    changes nothing of the finding. Claude by its official SDK, and since 2026-12-28 OpenAI by its own (`lib/ai/openai.ts`, approved 2026-12-28). The default model is the least expensive of the provider, on the owner's word of that day.
    **No request was ever sent to a provider: it is proven with a stand-in model.** Not built: grouping, the
    judgement of a SAST finding, proposing a test, OpenAI.
  - **Phase 8, first part.** The step `network` on Standard and Deep: the proxy itself opens one connection to
    each port of a list on the host of the target (`scanner-images/egress-proxy/ports.ts`, image `0.36.0`),
    reads what the service says and sends one line that only reads to Redis, Memcached, Elasticsearch and the
    Docker API on their usual ports. Findings of category `network` (`lib/engine/normalisers/network.ts`).
    naabu was not used: its version detection uses the probe file of nmap, whose licence is why nmap is on
    hold. Proven in the real image against planted services, and by a whole scan of the agent portal on
    2026-12-28. **Repaired that day, approved 2026-12-28** (image `0.38.0`): for a target on this computer every
    open port is asked again on the computer's network address, so a service on the loopback address only is
    low or information and says so, and no longer high. Not built: nuclei network
    templates, a service with a known CVE, the traffic of a disposable target, UDP, and 8B.
  - **2026-12-28, approved 2026-12-28: Phase 7 closed and the image check of Phase 8.** `trivy image` for the images
    a project names (step `trivy-image`, migration `0030`). The AI sorts a target's findings and proposes groups
    (`lib/ai/review.ts`, migration `0031`, link kind `grouped`), proposes a check and drafts a diff. See
    `docs/completed/PHASE_7_COMPLETE.md`. **Open in Phase 8:** nuclei network templates (each needs a person's
    review), a service with a known CVE (needs a source of advisories), naabu (the proxy does its work), the
    traffic of a disposable target (TShark), and 8B (needs a throwaway cloud account).
  - **2026-12-28, approved 2026-12-29: nine faults of that commit and of the port check repaired**, each with a test.
    What puts one finding behind another is decided in `db/behind.ts` alone. A step that sends nothing says what it
    looked at with `env.looked`. Details under Phases 7 and 8 of the roadmap. No migration; egress proxy image `0.39.0`.
  - **2026-12-29, approved: the traffic of a disposable target.** The step `traffic` tells what the container
    of a target itself sends: a database or a sign-in without encryption, and names it looks up outside its networks.
    `lib/scan/traffic.ts`, `lib/engine/normalisers/traffic.ts`, image `qaphela/capture:0.1.0` (`npm run images:build`).
    It is the only container with a capability (NET_RAW), given by `startCapture` alone, and only where every network
    of the target is internal. No value leaves that container: change `facts.ts` with that in mind. While Qaphela's
    own probes run inside the target (`stillContained`), the capture is held. No migration.
  - **2026-12-29, decided by the owner:** naabu is dropped, and a service with a known CVE is skipped for now.
    **Open in Phase 8:** 8B (needs a throwaway cloud account).
  - **2026-12-29, approved: 13 more services are asked one question by the port check**, from the list the owner
    accepted (`docs/NUCLEI_NETWORK_TEMPLATES.md`). Questions and readers: `scanner-images/egress-proxy/hellos.ts`, image
    `0.40.0`. What an open one means: `KNOWN` in `lib/engine/normalisers/network.ts`. A new question needs a person's
    review, a planted service and a safe twin (`scanner-images/dev-targets/services.compose.yml`), and never carries a
    password. Try it on the real product: a stand-in would have hidden that a JVM hangs up after 200 ms. No migration.
  - **2026-12-29, approved: the accuracy scorecard.** `npm run accuracy` scans 23 known-answer targets (about
    25 minutes, `-- --only shop,headers` for some) and fails when a planted mistake is no longer found, when there is
    a new false alarm, or when a step failed. Run it after a change to a check, a normaliser or a scanner image.
    `-- --accept` takes the last run as the accepted one and writes `docs/ACCURACY.md`. A new check gets its planted
    mistake and its safe twin in `tests/accuracy/known-answers.ts`. Look at the target before anything is added to
    `background` or `asked`: an answer copied from a scan can only agree with it. The scans run in the process of the
    command, so do not start the worker meanwhile. Its projects are named `Accuracy: ...` and are made anew each time.
  - **2026-12-30, approved: Juice Shop is measured.** `npm run accuracy -- --only juice,juice-code` (about 90
    minutes, only when named). 4 of 44 weaknesses found from outside and 9 of 68 with the source. The key is
    `tests/accuracy/juice-shop.ts`: written before the first scan, so do not change it to fit a result, and tell it
    openly when an answer in it proves wrong. What is reported beside it is judged in `juice-judged.ts`. What to
    repair first stands in ROADMAP.md, Phase 10.
  To know: on this computer something inside WSL listens on 127.0.0.1:6379, so a scan of any target on
  `localhost` will name that port, and report it high if it answers PING as Redis without a password. That
  would be a true finding about this computer and not about the target's code, and since 2026-12-28 it is
  rated low where the port listens on this computer only. `next dev` writes an `AGENTS.md` with long dashes into
  the folder, which fails `tests/unit/no-em-dash.test.ts`: delete it, do not commit it.
  To know about the payment checks: a scan pays the test card once, or twice where a refund and a second
  identity are both set. The webhook secret never leaves the proxy. Every change is in the ledger under its own
  op, the return page (a GET) included. A change to `scanner-images/egress-proxy` needs a new tag in
  `lib/docker/images.ts` and a rebuilt image, or a scan runs the old code. A payment finding is tested again
  alone with a yes for that one retest, and the step then runs whole (`payment-flow` in `CHANGES_THE_TARGET`,
  `lib/engine/payment-looked.ts` for a case that was not judged). Payment findings of one piece of code name
  each other on their pages (`lib/engine/fixed-together.ts`, the link `fixed_together`): none goes behind
  another. The phase's "nothing but the stand-in was called" is read from Docker and three records, not from a
  capture.
  To know before changing it:
  - A live check is one GET of a fixed address, counts only by the form of its answer, and keeps nothing of
    what it read but a count. It gets all three copies of `tests/fixtures/framework-app.mjs`.
  - The packs of a scan come from `packsFor` in `lib/scan/stack.ts`, once for the scan.
  - A new rule of a pack goes into its file, into `PACK_RULES` in `lib/runners/opengrep.ts`, and gets a planted
    mistake with a safe twin in `tests/fixtures/pack-repo.mjs`. Then build the image and raise its `r` number.
  - A rule of a pack names `rated`, and `confidence: low` where it only sees that something is missing.
  - No rule may show a secret as its evidence.
- **Phase 4 is closed: 4B, all three parts, built and approved 2026-12-20.** Opengrep with our own rules
  (`scanner-images/opengrep`, step `opengrep`), and the correlation through the route inventory
  (`lib/engine/correlate.ts`, links of the kind `correlates`), and the known-answer target
  (`tests/fixtures/vulnerable-repo.mjs`, `tests/e2e/phase4b-known-answers.spec.ts`) with the routes of the
  source against the routes tested on the scan page (`lib/engine/route-coverage.ts`). To know before changing it:
  - The known-answer target is written out by its fixture and is never checked in as a folder. A new rule or
    a new planted answer goes into its lists, and the one scan must still find each.
  - A route counts as tested when the proxy let a request through to it, and by nothing a tool says.
  - The image is ours: run `npm run images:build` after a change to a rule, and raise the `r` number of its tag.
  - Every rule names a category of ours, a CWE, a fix and a severity, and has a planted mistake with a safe twin
    in `tests/fixtures/sast-repo.mjs`. A test fails otherwise. No rule of a third party without its licence
    checked and recorded in the Dockerfile.
  - A source finding is never called verified, and never says that the code can be used.
  - A pair is joined by the route's file and the same CWE, and by nothing else. The confidence of a pair is
    worked out when it is read and is stored nowhere.
  Built and approved: one weakness that several tools reported is shown once (2026-12-18), and the first part of
  the verification stage, both parts of attack paths, risk scoring, and the comparison of a scan with the
  scans before it with the Dashboard and its limits (places, scans that did not finish, a scan of one's
  own choice), and the retest of one finding (2026-12-19). The table at the head
  of Phase 5 in `ROADMAP.md` says what each item holds.
  What to know before changing it:
  - **Two findings are the same weakness only when a line of the table says so** (`LINES` in
    `lib/engine/same-weakness.ts`). Nothing is worked out from titles. A new rule of a tool is joined to nothing
    until a person adds it to a line.
  - **Where one fingerprint can do it, use one fingerprint:** our own header checks take ZAP's rule family, so both
    are one finding. The table is for the rest, where the tools name another place.
  - The links are rows in `finding_links` with the kind "duplicates", and are **worked out again from every finding
    of the target after each scan** (`lib/scan/same-weakness.ts`). Do not add to them by hand.
  - A finding that stands behind another is **left out of the list and of every count** (`standsBehind` in
    `db/queries.ts`), and never out of the database. A new list or count of findings has to use it too.
  - A finding never stands behind one that the last scan did not see any more.
  - **The verification stage has three answers, and "could not tell" is never "refuted"** (`lib/engine/verify.ts`).
    No answer, a fault of the server, a page that the browser did not show or a script that waits for a click
    leave a finding "not verified".
  - **A refuted finding stays in the list with its severity and its words.** The stage adds an observation of its
    own and changes the verdict, nothing else. A person decides what a refuted finding is.
  - **Which rule is tested how is a table that a person wrote** (`LINES` there). A file is judged by its form,
    never by a status of 200 or by the scanner's word in it. Nothing of the file is kept.
  - **The browser's script is never the scanner's.** The `alert(...)` in it is changed into a mark, the product of
    two numbers made for that one page. A script without such a call is not sent at all. A page is loaded in a
    browser on Deep only, as a visitor, in a container that has no way out but the proxy. The page is never
    written to a log.
  - **Two findings are joined in an attack path only when a check saw one give exactly what the other needs**
    (`lib/engine/paths.ts`): the same kind of thing with the same value, both declared by the checks themselves
    in `facts` on their observations. Nothing is joined because it is on the same target, of the same category
    or at an address that looks alike. No AI decides a link.
  - **Proven, supported, unproven are kept apart.** Proven: one scan saw a reader handed the thing and the same
    reader use it (what a visitor is handed, everybody has). Supported: both findings are verified, the join is
    not. Being in a path never changes a finding's severity, and a path is rated by its proven links only.
  - **A link whose finding a later scan did not see again is unproven,** whatever it was before (`gone` in
    `lib/scan/paths.ts`: a later scan finished the step of the same tool after the scan that saw the finding
    last). A scan that did not run that tool says nothing about the finding, and the link keeps its state.
  - **A severity is rated in one place** (`rate` in `lib/engine/risk.ts`, called where a finding is stored,
    `lib/scan/persist.ts`). What the tool said is kept in `base_severity` and `base_severity_reasons`, and the
    rating starts from it every time, so reasons never pile up. Anything that reads a stored finding back to
    report on it again must take the base, as the verification step does.
  - **Four things move a severity, and the owner decided each** (2026-12-19): a CVSS 3.x vector raises and never
    lowers, EPSS of 0.5 or more raises one step, a CVE in CISA's catalogue makes at least High, refuted makes
    Info. Verified, who reached it and an attack path are shown and move nothing. Do not add a fifth, or change
    a number, without asking.
  - **A finding that rests only on a version number is a lead** (`restsOn: "version"` on the draft, set by the
    normaliser that already rates it lower for that). What is known of its CVEs is shown and raises nothing.
    A new normaliser that reports the CVEs of a version it only read must set it too.
  - **A stored null for `epss` or `known_exploited` also means "never looked up".** Nothing is said of a list
    that was not asked.
  - **A finding can both need and give.** A record that opened and hands out the identifier of the next one
    declares both, and that is all that makes a path of three steps. The engine has no rule for chains.
  - **An identifier that was handed out is compared and never tried.** The access check looks for it in answers
    it already has, and only for identifiers that are hard to guess. It asks for nothing with it.
  - The links are rows in `finding_links` with the kind "leads_to", worked out again after each scan
    (`lib/scan/paths.ts`). Every query on `finding_links` has to name the kind it means.
  - **The comparison never says "fixed" or "resolved", and changes no status** (`lib/engine/diff.ts`, pure, and
    `lib/scan/diff.ts`). A scan that did not see a finding says "not seen again" only when it looked: every
    step that reported the finding ran to its end, signed in as the same people, and it or the crawl asked
    at the place of the finding where that is known of both scans. `CRAWL` names the steps of the crawl, and
    `HANDED_THE_CRAWL` the steps that work from it: only for those does the crawl count. A unit test fails
    when a step reads the crawl and is not named. Otherwise "not looked for". A new way for a scan to look
    less (a step that can be switched off, a narrower scope) has to be weighed in `whyNotLooked`, or the
    comparison will call things gone that were not looked for.
  - **A step is judged by who it ran as, not by the name of its tool.** `scan_steps.identity` holds the label
    of the identity a step runs as (migration 0023). A finding that ZAP saw signed in as alice was looked for
    only when ZAP as alice ran to its end, whatever the visitor's ZAP did, and a sign-in step that failed
    means nothing was looked for as that person, also by a step for everybody such as `access`
    (`stepMissing` and `ranAs` in `lib/engine/diff.ts`). The attack paths ask the same of each later run
    (`lib/scan/paths.ts`). A new step that runs once for each identity must be planned with its `identity`
    in `planFor`, or it is judged as a step for everybody. Steps stored before the migration have no
    reader and are judged by the tool alone, as before.
  - **Where a step asked is kept after the step** (`keepPlaces` in `lib/scan/run-scan.ts`, the tables
    `scan_step_places` and `scan_steps.places`): host, port and path of every request the proxy let
    through, once each, without the query. An empty `places` means "not known", never "asked nowhere".
    A step that sends requests past the proxy's list of that turn would be read as not having asked.
  - The comparison is worked out when a page asks for it, from `observations` and `scan_steps`. Nothing of
    it is stored. The Dashboard works it out for the last finished scan of every target.
  - **A scan keeps its counts by severity when it ends** (`summary.seen`, `lib/scan/counts.ts`), after its
    findings were rated and joined. The trend reads those and never works them out again. Do not fill them
    in for old scans: a scan without them is counted as of today and marked, which is the truth.
  - **A retest is a run of the kind "retest" in the table `scans`** (`lib/engine/retest.ts`, pure, and
    `lib/scan/retest.ts`). Every query that means "the scans of a target" has to say `kind = "scan"`, or a
    retest shows up as a scan: in a comparison, a trend, a count or as the last scan of a target. A query
    that means "is something running on this target" has to leave the kind out.
  - **A step is in `RETESTED_ALONE` only when a retest runs it whole, the way a scan of the profile runs it,
    and it changes nothing that needs an approval.** A step that would be run narrowly for a retest (one rule
    of ZAP, one template of nuclei) would end "done" without having looked for its other findings, and
    everything that reads "this step ran and did not see it" would be wrong. So ZAP on Deep runs its active
    scan in a retest too, and the page says so before the button. A retest runs all the steps that reported
    the finding, or it does not start.
  - **A retest signs in only as the people it names** (`scans.config.retest.signIn`): the people who saw the
    finding, or everybody for `COMPARES_PEOPLE` (access, session). `RUNS_WITH` names a step that has to run
    in front of another (trivy for osv-scanner, access for session): a new step that reads what an earlier
    step left in `ScanState` has to be named there, or a retest of it sees less than the scan did. A retest
    of steps in `READS_THE_SOURCE` alone has no crawl and sends nothing.
  - **The address of the finding is handed to a retest's crawl like an imported one** (`state.imported`), so
    the access step counts it as reached by nobody and still does its own asking as everybody.
  - **`schemathesis` and `oob` are retested alone too** (2026-12-20). The out-of-band probe is on Deep only, so a
    finding of it on a target that is no longer Deep has no button. Still not retested: the steps that change the
    target, which need a person's approval for one scan.
  - **`zapCategory` is closed** (`lib/engine/normalisers/zap.ts`). The fingerprint of a finding hashes its
    category, so a new line there orphans every stored finding of that kind. To show a kind of ZAP's findings
    under a better category, add the CWE to `SHOWN_AS`, which the fingerprint never reads. The same holds for
    testssl: `checkOf` is for titles and fix text, the rule id and the fingerprint keep the full id.
  - **A finding of a scanner stands in an attack path only by the table in `lib/engine/path-facts.ts`**
    (`declaredBy`, applied in `lib/scan/persist.ts` when a draft brings no facts of its own). A link through a
    script is proven only by `shown` on an observation: what a check saw being used, in one scan. A link into a
    session is at most supported. Only the names of cookies are kept, never a value.
  - **Six kinds of thing join a path** (`FACT_KINDS`): identifier, script, session, role, source, address. A link
    through a session or a role is never proven: no scan carries a session somewhere by itself. For a source or
    an address, "supported" also means that the join was seen and the next finding has no second method, and
    "proven" needs that finding verified too (`judgeSeen` in `lib/engine/paths.ts`). A path is rated by proven
    links alone, so nothing unverified ever rates a path.
  - **The tests of a link only read** (`lib/engine/link-tests.ts`, run by the verify step). A new one needs a
    control where its sign is weak: the proxy keeps the text of an answer only when the answer is text, so of a
    binary file only the status and the type arrive. A test stores an observation of its own rule and sets no
    verification (`linkDraft`). `whatWouldProve` has a sentence for every kind: a new kind needs one.
  - **An address is given only by the verification stage,** after it read the file in that scan, and only
    where the crawl of a visitor did not reach it. `declaredBy` gives none.
  - **The marks of labels in a list are worked out when the list is shown** (`marksOfProject`). Nothing of them
    is stored, and no label moves a severity or an order.
  - **A check that proved a finding signed in keeps its "verified"** when a visitor's check saw the finding
    first in the same scan (`seenSignedOut` in `lib/scan/persist.ts`). The words stay those of the first check.
  - **The second method for SQL injection sends two constants and reads nothing** (`sqlAsks`, `judgeSql` in
    `lib/engine/verify.ts`): Deep only, as a visitor, GET only, never "refuted". Do not add a condition that
    reads a table, waits, or joins. Its value comes from the crawl (`crawledValue`).
  - **The specification of an API can come out of a page** (`lib/engine/api-docs.ts`): read as text, JSON only,
    links in scope only, the base on the registered origin only. It reaches schemathesis as a read-only file.
  - A retest says what it says by `whyNotLooked`, the same function as the comparison. Its plan, its seed and
    its steps are in `scans.config.retest`. It needs and records the images of its own steps only.
- **`QAPHELA_SECRET_KEY`** must be in `.env` before an identity can be saved (`.env.example` says how
  to make one). Lose it and the saved credentials have to be entered again; nothing else is lost.
- **The dashboard's own headers** (added after Phase 2, from its own scan): `proxy.ts` sets the
  Content-Security-Policy with a nonce per request, `next.config.ts` sets the other security
  headers. A new inline script or style element must carry the nonce (read `x-nonce` from
  `headers()`), or the browser blocks it. Style attributes are allowed.
- **To run it:** `npm run db:up`, `npm run db:migrate`, `npm run images:build` (the proxy, nuclei
  with its templates, the out-of-band listener), pull the other images from the Integrations
  screen (since Phase 4A also Trivy and OSV-Scanner: a Standard or Deep scan does not start without them), then `npm run dev` (the dashboard, port 4310) and `npm run worker` in a second terminal.
- **Screenshots** from the end-to-end tests are written to `screenshots/phase-N/`. The folder is
  in `.gitignore`: they are proof on this machine, not part of the repository.

When a phase ships, write a short entry here with the date and a link to its
`docs/completed/PHASE_N_COMPLETE.md`, exactly as the roadmap's "How we work" section says.

---

## 4. Technical stack

The scanner **orchestrator and dashboard** are one Next.js app. The **scanners themselves** run as
Docker containers that the orchestrator starts and talks to. You are on Windows, so everything
below assumes **Docker Desktop with the WSL2 backend**; the Linux tools run in containers and your
Windows host stays clean.

- **Framework:** Next.js (latest stable, App Router, no `src`), React Server Components and Server
  Actions. TypeScript, strict, `noUncheckedIndexedAccess`.
- **Styling:** Tailwind CSS v4, tokens in `app/globals.css` via `@theme`, both themes. Radix
  primitives for dialogs, menus, popovers. (`DESIGN.md`.)
- **Database:** Postgres with Drizzle ORM, local Postgres in Docker from Phase 0. One real
  database from day one, no mock provider.
- **Jobs:** `pg-boss` (a queue that lives in Postgres, no Redis). A scan is a job; each tool inside
  a scan is a step with its own progress. The web app only enqueues. **The worker is its own Node
  process** (`npm run worker`, code in `worker/`, sharing `lib/`), so a long scan is not killed by
  a dashboard restart or a hot reload.
- **Running the scanners:** the worker drives Docker through the Docker Engine API (the
  `dockerode` library). Each tool has an image pinned **by digest** (a tag can be moved, a digest
  cannot). Two patterns:
  - **One-shot tools** (nuclei, opengrep, trivy, httpx, katana, gitleaks, testssl): run the image
    against the target or a read-only mount of the repo, capture JSON on stdout or a mounted
    output file, parse it.
  - **Service tools** (the egress proxy, the out-of-band listener): run as a long-lived container
    for the length of the scan. Started per scan, stopped after. OWASP ZAP was planned as one and
    is run one-shot instead, under its Automation Framework: a plan in, a report out.
- **The sandbox:** scanners parse hostile content, so every scanner container runs non-root, with
  a read-only root filesystem, all capabilities dropped, no new privileges, and memory, CPU and
  process caps. Repos are mounted read-only. Every container and network carries a scan label, and
  a cleanup that removes everything with that label always runs, even when the scan fails.
- **The egress proxy:** each scan gets its own internal Docker network with no route out. The only
  exit is our proxy container, which allows exactly the registered hosts and ports, logs every
  request it allowed or refused, and maps `localhost` to the Docker host. This is where Rule 1 is
  enforced; the scope function only decides what the allowlist is. It is also where Rules 2 and 7
  are backed up: a ceiling on requests per second whatever a tool was told, and an allowlist of
  request methods per profile (GET, HEAD, OPTIONS; POST as well on Deep; never PUT, DELETE or
  PATCH). A known override header or field that names another method, path or site is held to the
  same rules (`routing.ts`: add a new one there, nowhere else). It opens TLS with a certificate authority made for that scan, whose key never leaves the
  container's memory, so https is held to the same rules as http; a tool that checks certificates
  is given the authority's certificate. It also holds the signed-in sessions: each identity has its
  own port on the proxy, and no tool is ever given a credential. Raw-TCP tools (testssl.sh) go
  through a relay whose one destination is fixed when the proxy starts.
- **The scanner set (Part A)** (the full table with reasons is appendix A of the roadmap):
  - *Recon and mapping:* `httpx` (live-host and tech fingerprint), `katana` (crawler).
  - *DAST:* `OWASP ZAP` (passive plus active, spider and AJAX spider, OpenAPI import), `nuclei`
    (template-based CVE and misconfiguration checks), `testssl.sh` (TLS), `schemathesis` (API
    testing from an OpenAPI spec), our own out-of-band listener and access control engine.
  - *SAST and supply chain:* Opengrep with our own rules (JS, TS and PHP), `trivy` and
    `osv-scanner` (dependencies and config), `syft` (the SBOM), `gitleaks` (secrets).
  - *Network:* our own port check in the egress proxy, on the target's host only. `naabu` was dropped, and
    `nmap` is on hold for its licence (roadmap Phase 8).
  - *Verifiers only:* a headless browser and our own conditions (`lib/engine/verify.ts`). `dalfox` and `sqlmap` were
    weighed and left out in Phase 5.
  - *Config checks (our own code):* security headers, cookie flags, CORS, exposed `.git` and
    `.env`, directory listing, debug endpoints.
- **The engine:** `lib/engine/` holds the normalisers, the fingerprint, the correlation and the
  risk scoring as pure TypeScript: tool output in, observations and findings out. No database, no
  network, no `Date.now()`. It takes parsed tool results and a clock and returns findings. This is
  what makes results testable against fixtures.
- **The data model:** a *finding* is the persistent issue (one per target and fingerprint), an
  *observation* is one tool reporting it in one scan, and every status change is a history row.
  The shapes are in the roadmap.
- **AI:** off by default, pluggable (Claude or OpenAI, one at a time, model named), keys in the
  Integrations screen, encrypted at rest. It only triages, explains and suggests fixes, and it is
  never allowed to invent a finding (Rule 5).
- **Charts:** a small chart for severity-over-time and the per-scan breakdown. A light library is
  fine here (Recharts), or hand-written SVG; decide in `DESIGN.md`.
- **Tests:** Vitest for the engine, the normalisers and the correlation, with a fixture library of
  real tool output. Playwright for the dashboard flows. A deliberately vulnerable app
  (OWASP Juice Shop and a small DVWA-style PHP app, both in Docker) is the known-answer target the
  way Londa's planted players are: the scan must find the planted bugs.
- **Time:** one injectable clock (`lib/clock.ts`). Timestamps stored in UTC, shown in the
  browser's zone.
- **No em-dash, anywhere.** Not in copy, comments, docs or commit messages. Use a hyphen, a comma
  or a full stop. A unit test fails the build on a single one. (Carried over from your house
  style; keep it, it keeps the writing clean.)

If you would rather write the engine in Python, only `lib/engine/` and the tool runners change.
The rest holds.

### 4.1 Why Docker is not optional here

Every scanner is pinned to an image tag, so a scan is reproducible: the same target and the same
image set give the same findings. It also means the orchestrator never shells out to a tool that
has to be installed on Windows (many of these do not run natively on Windows at all). And it is
the same mechanism that lets Part B run the scanners on a server with nothing else installed.

---

## 5. Rules that do not bend

1. **Scope is explicit.** Qaphela only ever touches a target that is in the registry. It never
   follows a link, redirect or form to a host that was not registered, and it never scans a URL a
   user merely typed into a box without it being saved as a target first. The crawler is bounded
   to the registered host and paths. It is enforced at the network: scanner containers sit on an
   internal network whose only exit is the egress proxy, and the proxy allows only the registered
   hosts and ports. One function (`lib/scope/`) decides the allowlist, and a test tries to make a
   scan reach off-scope and asserts from the proxy log that it could not. **Ownership proof is a switch of
   the platform admin, off by default** (built 2026-12-22, Settings). While it is off, registering a
   target is the authorisation, as while the platform is built and tested. When it is on, a target is
   scanned only after it is proven to be the person's own, by a text file under `/.well-known/` or a
   TXT record of its name, and the proof is asked for again before every scan and retest
   (`lib/ownership/`). One proof serves every level of testing. It is never asked of this computer
   itself (localhost, or a name that its hosts file gives it) nor of a named Docker container.

2. **Safe by default.** Every target has a scan profile. The default profile is non-destructive:
   it reads, probes and fingerprints, but runs no check that could change or delete data, and no
   check that floods the target. Intrusive active checks (ZAP active scan, nuclei's intrusive
   templates, any fuzzing) are opt-in per target, rate-limited, and labelled in the interface as
   intrusive. Nothing destructive ever runs (see Rule 7).

3. **Every finding explains itself.** A finding is never a bare severity. It carries: where (URL or
   file and line), what (the behaviour or the code), the evidence (the request and response, or
   the code snippet, or the package and version), which tool found it and at what confidence, and
   how to fix it. No black box. If a finding cannot show its evidence, it is not shown.

4. **A person decides, and nothing is changed.** Qaphela reports. It never edits the target, never
   edits your code, never deletes data, never files a ticket or sends a message on its own. A
   suggested fix is a suggestion a person reads and applies. Every scan is started by a named user
   and recorded.

5. **AI is narrow and grounded.** The AI layer may (a) group and de-duplicate findings, (b)
   re-rank severity with context, (c) explain a finding in plain words, (d) draft a fix, and (e)
   propose a test for a deterministic verifier to run. It is
   **never given the power to create a finding that no tool produced**, and every AI sentence links
   back to the raw tool evidence it rests on. Its output is marked "AI" until a person has read it.
   It is never shown as fact on its own.

6. **Honest findings.** Confidence is always shown. False positives are expected: every finding can
   be marked false positive or accepted risk, with a note, and that decision sticks across future
   scans. Severity is the tool's plus our rubric, never inflated to look impressive. Counts are
   real counts.

7. **Nothing destructive, ever.** No check that writes, changes or deletes target data as its
   method, with the exceptions at the end of this rule. No denial-of-service, no stress or load testing, no password brute-force against a live
   login except as an explicit, rate-limited, opt-in check on a target the user confirmed is
   theirs, and never in the default profile. If a check's only way to prove a bug is to cause harm,
   it is reported as "needs manual testing", not run.

   **One exception, agreed 2026-12-15: write tests on a disposable target** (roadmap Phase 3D,
   built 2026-12-16). A disposable target holds only test data and can be reset. The person says so in a
   separate, audited confirmation, off by default, which Deep does not switch on. There, a check may
   change or delete **only a record Qaphela itself created in that scan**. It never changes a role, a
   permission or a password of an existing account, never makes a payment, never messages a person,
   and never touches a record it did not create. The proxy enforces this, not only the check.

   **Second exception, agreed 2026-12-18: reviewed templates on a contained target** (roadmap Phase 3F,
   steps 5 and 6). On a container whose containment Qaphela checked, a template that a person reviewed
   may add, change or delete something, after a yes for that one scan. Qaphela does not undo it.
   Nowhere else: not on a public or private address, not on this computer without verified containment,
   and not on a system that somebody calls staging or UAT.

   **Third exception, agreed 2026-12-22: attack requests as a signed-in identity** (roadmap 6C,
   level 2). Signed in, a scan only reads. On the Deep profile, where a person said yes for that one
   target in a separate, audited confirmation, off by default, the scan also sends the forms it finds
   and the attack requests of ZAP as its identities, a POST too, on any target and not only on a
   container. Records are made and changed by that, and Qaphela does not undo it: the confirmation says
   so. The proxy enforces what stays shut: an address that by its name signs out, deletes, cancels,
   refunds, pays, moves money, sends a message, or changes a password, a role, a permission or a second
   step; PUT, DELETE and PATCH; everything outside the scope. Every such request is written down before
   it is sent. Whether the target is the person's own is asked where the platform asks it (Rule 1).

   **Fourth exception, decided 2026-12-22 and built 2026-12-25: changes on a test system outside Docker**
   (roadmap 6C, level 3). It takes back one sentence of the second exception for two kinds of test only.
   Where a person declared a target a test system that holds only test data and can be reset, in a
   separate, audited confirmation, off by default (`uncontainedAt` on the target,
   `lib/targets/uncontained.ts`), the **write tests** and the **payment checks** may run although the
   target is no container that Qaphela checked: a system called staging or UAT, on a public or a private
   address or on this computer. Every scan still asks for a yes of its own, and that yes ends when the
   declaration, the recipes or the payment settings change. The target has to be proven the person's
   own before anything is changed there, whatever the platform asks of a scan that only reads; only
   this computer itself needs no proof. **What is lost is said on the page, in the dialog, in the log
   and in the report: Qaphela cannot check that nothing leaves that system.** What still holds, and is
   enforced by the proxy and not only by the check: a write test touches only a record that this scan
   made, on the registered address; the stand-in provider is on this computer or a private network
   address, never a name with a dot or a public address; the card is a published test card and is sent
   to the stand-in and to nothing else; and no forged message or other payment check is sent before an
   honest payment went through the stand-in, so a system that is set to a real provider fails that
   first payment and the checks stop. The recovery check and the reviewed templates stay where they
   were: in a checked container only. A target that is a container keeps every rule of a container,
   whatever was declared.

   **What a person may allow on a visit, widened 2026-12-23.** A page whose source writes when it is
   opened stays shut until a person allows that write for the place, with a reason, in the audit log.
   A new or changed row could be allowed; now a program that the app starts can be too (`mayAllow` in
   `lib/engine/source-changes.ts`), because the record pages of a real app were held shut by a script
   minifier. What the program does cannot be read from the source: the person reads it. What removes,
   pays, sends a message or changes another system still cannot be allowed. The owner's direction of
   that day: a person who proved that the target is theirs should not have to add rules all the time,
   so where a guard keeps pages from being read, loosen the guard before adding a list.

   **A per-target switch to fire destructive requests, added 2026-12-23.** With attack requests allowed and
   the switch on (`activeDeepAt` on the target, `activeDeep` in `ProxyConfig`), a Deep scan fires its requests
   at routes that delete a record or change a role, a permission or a password of the test accounts. A hard
   floor holds regardless of any switch or list: nothing whose name says it moves money, reaches a person or
   changes another system is sent (`realWorldActive`/`REACHES_WORLD` in `guard.ts`); the exposure is reported
   instead. The destructive set opened by the switch is a named allow-list (`OWN_DESTRUCTIVE`, `OWN_POWER`,
   `openableChange`), so an unknown or foreign destructive word stays shut. The proxy image is
   `qaphela/egress-proxy:0.34.0`.

8. **Reproducible.** Every scan records the tool images and digests, the profile, the exact
   target, the start and end time, and the config. Re-running records a new scan and diffs it
   against the last, so you see what is new, what is gone and what remains.

9. **Secrets stay safe.** Credentials for authenticated scans, and the AI and integration keys, are
   encrypted at rest, never written to logs, never returned in an API response after saving, and
   never placed in a finding's evidence. A test fails the build if a tracked file ever holds a key.

10. **Audit what matters.** Who started or cancelled a scan, against which target, when; who changed
    a target's scope or profile; who changed a finding's status; key changes and tests. Each writes
    a row.

When a clever feature conflicts with Rule 1, 2, 4 or 7, the rule wins every time.

---

## 6. How we work

- **One phase at a time.** Name a phase from `ROADMAP.md`. Build it, respecting every rule above,
  pulling screen detail from `DESIGN.md`.
- **Proven, not claimed.** A phase is done when its "Done when" line is demonstrated on a
  production build (`npm run build && npm run start`) with screenshots, and the tests are green.
  For scanning phases, "proven" means the known-answer vulnerable app was scanned and the planted
  bugs were found, with the numbers written in the phase document.
- **When a phase ships:**
  1. Write `docs/completed/PHASE_N_COMPLETE.md` (what shipped, how it was proven, the find rates
     and any false-positive counts).
  2. Tick the phase in `ROADMAP.md` with the date.
  3. Update section 3 of this file.
  4. Commit as `Phase N complete`.
- **Migrations** are additive, re-runnable, and land with their journal entry in the same commit.
- **Pin every image.** A scanner image is pinned by digest and recorded. Never `latest`, never a
  bare tag.
- **Never ship a decorative control.** A switch that scans nothing, a chart of invented findings:
  none of these. If it is not wired, it says "Not built yet".
- **Say what you could not prove.** If a tool could not run on this machine, or a check is stubbed,
  write that down in the phase document instead of implying it passed.
- **Ask before inventing a security fact.** CVE details, severity scores presented as CVSS, and
  "this is an industry standard" claims come from the tool output or a cited source, not a guess.

---

## 7. What good looks like

You point Qaphela at `localhost:3000` (your Next.js app) and its repo folder, pick the standard
profile, and press Scan. A minute or two later you have one list: the three things that actually
matter are at the top, each one saying where it is, showing you the request that proves it and the
line of code behind it, and telling you how to fix it. The forty lines of noise every raw scanner
produces are grouped, de-duplicated and pushed down. You fix two of the three, scan again, and the
diff shows them gone and nothing new introduced.

It should feel like a careful colleague who ran every tool for you, read all the output, threw away
the junk, and handed you the short list that is worth your afternoon.

*Qaphela (working name) · web application security scanner · Next.js · Postgres · Drizzle · Docker*
