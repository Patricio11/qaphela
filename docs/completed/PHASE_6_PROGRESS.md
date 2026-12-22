# Phase 6 in progress: checks that know the framework

Phase 6 (ROADMAP.md) adds the checks that know what a target is built on, for Next.js and Laravel first. This page
records each part as it is built.

## The stack detector and the source rules of both packs (built and approved 2026-12-20)

### What was decided

- **A pack is a set of checks for one framework, and it runs only where a sign of that framework was seen.**
  The signs are few and plain. Of the source: a `package.json` that names `next`, a `next.config` file, a
  `composer.json` that names `laravel/framework`, or `artisan` beside `bootstrap/app.php`. Of the running
  target: what httpx names, the header `x-powered-by: Next.js`, links under `/_next/`, the cookie
  `laravel_session`.
- **One sign is enough, and every sign is said.** A pack that does not fit costs a moment and finds nothing. A
  pack that was left out finds nothing either, and nobody sees that. Where only the running target showed
  the sign, the scan says that the source folder may be another application.
- **The source rules of a pack read one file.** They cannot see a check in the middleware or in a function
  that is called. A rule that reports that something is missing, or that does not know where a value comes
  from, says so in its words and has low confidence. No rule can make itself more than medium sure.
- **A key in the source is not a rule of a pack.** The roadmap names "default or published `APP_KEY`". A
  rule would show the key as its evidence, and a secret's value never leaves a container. The step that
  looks for secrets has it, without the value.
- **Where two rules would report one line, one does.** The Laravel rule for raw queries leaves a line with a
  value of a request to the general rule, which follows the value and says more.
- **In a retest of a source finding, every pack runs.** Such a retest does not look at the running target,
  and a rule that found something must be able to find it again.

### What was built

- `lib/engine/stack.ts`, pure: the detector. It returns the packs and the sentences of why.
- `scanner-images/opengrep/packs/nextjs.yaml`, five rules: a secret under a `NEXT_PUBLIC_` name, HTML put
  into a page without a cleaner, a fetch of an address from the request in a route handler or server
  action, a server action that writes without a check of the caller, a route handler that writes without
  one.
- `scanner-images/opengrep/packs/laravel.yaml`, six rules: a model with an empty `$guarded`, a whole request
  handed to a model, a raw query joined from a variable, a Blade template that shows a value unescaped, the
  CSRF check switched off for a group of addresses, debug mode on where nothing is set.
- The image `qaphela/opengrep:2.1.0-r2` holds the packs. The step names the file of each picked pack to
  Opengrep (`lib/runners/opengrep.ts`, `lib/scan/tools/sast.ts`).
- A scan keeps which packs ran, why, with how many rules, and how many places they reported
  (`summary.packs`). The scan page shows it under "Framework checks". No migration.
- A finding of a pack says on its page that its rule is one of a pack, and why it has its severity, in the
  words of the rule (`metadata.rated`).
- **A repair of a general rule that the new planted cases showed.** The PHP rules took the last step of a
  query, `->get()`, for a read of a request, and reported a safe query. They now take `->input()`, `->get()`
  and the like only from what is called a request, and from `request()`.

### How it was proven

- `tests/fixtures/pack-repo.mjs`: a folder in the form of each framework, every mistake once and the safe
  way beside it, and one line for the general rules.
- `tests/unit/packs.test.ts`: the detector, the command, every rule against the real reports of Opengrep
  2.1.0, and what a finding says.
- `tests/e2e/phase6-packs.spec.ts`, with the worker, through the interface, 3 passed:
  - a Next.js source behind a target that says nothing of itself: the pack was picked by the source alone,
    its 5 planted mistakes were found and nothing else, and the scan page says which pack ran and why;
  - a retest of a finding of the pack read the source alone, and said "looked for and not seen" after the
    repair;
  - a Laravel source behind a target that answers like Next.js: both packs ran, each with its signs. The
    Laravel pack found its 6 planted mistakes, the general rule found the one line with a value of a
    request, and the Next.js pack found nothing.
- Run again on the new image: `phase4b-opengrep.spec.ts` (2 passed) and `phase4b-known-answers.spec.ts`
  (1 passed).

### What it still cannot do

- **The live checks are the next section.**
- **"Middleware that does not cover a route" is the third section.**
- **A check is known by its name.** A project that calls its own check `ensureMember()` gets the finding
  all the same, with low confidence. The list of names is in the rule.
- **The rules were measured on the planted folders only.** No real Next.js or Laravel application has been
  read with them yet.
- **Only these two frameworks have a pack.**

---

## The live checks of both packs (built and approved 2026-12-20)

### What was decided

- **They are checks of how the target is set up, so they run in that step** (`config`) and report under its
  name. No new step: the plan, the retest and the comparison of scans stay as they are.
- **One read of a fixed address for each check, and the answer counts only by its form.** The health check
  of Ignition, the page of Telescope or Horizon with its own element and scripts, lines of the form that
  Laravel writes into its log, Composer's own list of what is installed, the list of pages that only a
  Next.js development server writes. An application that answers every address with its front page gets no
  finding.
- **Nothing is kept of a log or of a list of packages** but a count.
- **Only for a framework of which the scan saw a sign.** Laravel is also known now by its pair of cookies,
  `XSRF-TOKEN` and a session cookie, since a Laravel application names its session cookie after itself.
- **A tool for development is Info on a local address,** as the error page of 4A is: a development copy
  shows it on purpose. A log or the vendor folder that is handed out is rated as it is, wherever.
- **A server action is not called.** The roadmap names "server actions reachable without auth". That needs
  a POST, and calling an action does what the action does. It is no read, so it is left out. The source
  rule for an action without a check stands in its place.
- **One weakness is shown once.** nuclei has a template for the debug mode of Laravel at the same address.
  Its finding stands behind ours (`lib/engine/same-weakness.ts`).
- **A setting in the source and the same setting on the running target are one pair.** The source rule for
  debug mode on where nothing is set goes behind the live finding of debug mode, by a table that a person
  wrote (`SAME_SETTING` in `lib/engine/correlate.ts`). It does not go behind a finding that is rated lower:
  on a local address the live finding is Info, and what the source says still counts for the next server.

### What was built

- `lib/runners/framework.ts`, pure: six checks. For Laravel: debug mode, Telescope, Horizon, the log of
  the application, the vendor folder. For Next.js: a development server.
- `lib/scan/stack.ts`: the packs of a scan are worked out once, by the first step that asks, so the source
  rules and the live checks run with the same packs. A project without a source folder gets its packs from
  the running target alone.
- A scan keeps, for each pack, how many checks asked the running target and how many found something
  (`summary.packs[].live`), beside what the rules read in the source. The scan page says both.
- `correlateSettings` and the page of a finding, which says of such a pair that the source sets it and the
  running target was seen to run with it.

### How it was proven

- `tests/fixtures/framework-app.mjs`: a server that answers as a careless Laravel or Next.js application
  does, as the same application set up for others, or with its front page for every address.
- `tests/unit/framework-checks.test.ts`, 16 tests: every check on the three copies, the forms, that
  nothing of a log is kept, the pair of the setting, and what the scan says of a pack.
- `tests/e2e/phase6-live.spec.ts`, with the worker, through the interface, 3 passed:
  - a target that answers like a careless Laravel application, in a project without a source folder: the
    pack was picked by its cookies, each of the five checks found its thing with one read, the made-up
    value in the log is in no table, and nuclei's finding of the debug mode stands behind ours;
  - the application was then set up for others, and a retest said "looked for and not seen";
  - a target that answers like Next.js and answers every address with its front page: its check was
    sent, the checks for Laravel were not, and nothing was reported.
- Run again on the final code: `phase6-packs.spec.ts` (3 passed), `phase4a-config.spec.ts` and
  `phase4b-correlate.spec.ts` (all passed).

### What it still cannot do

- **Whether a server action can be called without a session** is not tested, on purpose.
- **The pair of the setting was proven by its test and not by a scan.** Every target of the end-to-end
  tests is on this computer, where the live finding is Info and the pair is not joined.
- **A Laravel application that shows nothing of itself gets no live checks** when the project has no source
  folder: an API without cookies, for one. nuclei's own templates still ask it.
- **Debug mode is known by Ignition alone.** A Laravel application in debug mode without that package is
  seen only by the error page of 4A, when a page fails.
- **Telescope and Horizon are looked for at their usual addresses.** A project that moved them is not seen.
- **Next.js has one live check.** Its debug and telemetry addresses are an application's own, and are not
  guessed.

---

## Middleware that does not cover a route (built and approved 2026-12-20)

### What was decided

- **It is no rule over one file.** It needs the routes of the source and the matcher of the middleware
  together, and the scan has both since Phase 3B. So it is a step of its own, `routes`, which works from the
  inventory that the scan read when it started. No container, nothing run, nothing sent.
- **A route that the middleware leaves out is not a finding by itself.** A sign-in page must be left out. A
  route is reported only when all of this holds: the middleware itself asks who the caller is; its matcher
  does not name the route; the route changes something, or lies beside routes that are covered; no check
  of the caller stands in its file, nor in a layout around a page; and its address is not one that must be
  open (signing in, a message of another system, a health check).
- **"Beside" means the same first folder of the address,** and under `/api` the first two, since every
  handler of an app lies under `/api`.
- **How sure it is.** For a route that changes something, two facts are established: the middleware does not
  run, and the file has no check. That is medium. That a page beside covered pages needs a check is an
  assumption: low. A check in a function that the route calls is not seen, and the finding says so.
- **One handler is shown once.** The rule that reads one file reports the same handler and cannot know the
  middleware. Its finding stands behind this one, by a line of the table of one weakness that is about a
  file of the source and about no server.
- **The identity of the finding is the route and its file,** not its code: it is about where the route
  stands, and stays the same finding when the code is edited.

### What was built

- `lib/engine/middleware-gap.ts`, pure: what counts as asking who the caller is, the comparison, and the
  finding with the lines where the route answers as its evidence.
- `lib/scan/tools/routes.ts`: the step, on Standard and Deep after the source rules. It is retested without
  a crawl, as the other steps that read the source are.
- `lib/engine/same-weakness.ts`: a line can be about a file of the source. A file is never joined to an
  address.
- Its findings are read as the code of a route by the correlation of 4B, so an access finding of the same
  CWE at that route on the running target is joined to it.

### How it was proven

- Planted in the Next.js folder of `tests/fixtures/pack-repo.mjs`: a middleware with a matcher, two routes
  that must be reported, and four that must not be (a layout that checks, a handler that checks, the sign-in
  page, a handler that only reads).
- `tests/unit/middleware-gap.test.ts`, 14 tests, among them the planted folder read the way a scan reads it.
- `tests/e2e/phase6-packs.spec.ts`, with the worker, 3 passed: the scan of the Next.js folder reported the
  two planted routes and no other, the finding of the one-file rule for `/api/orders` stands behind the one
  that knows the middleware, and the page shows the matcher and the lines where the route answers.
- Run again with the new step in every scan: `phase4b-opengrep.spec.ts`, `phase4b-known-answers.spec.ts`
  and `phase5-same-weakness.spec.ts` (6 passed).

### What it still cannot do

- **A check is known by its name,** in the middleware and in the route. The list of names is in the file.
- **A check in a function that the route calls is not seen.**
- **Only Next.js.** Laravel says which middleware a route has in its route files, which the inventory of 3F
  reads for another purpose. That comparison is not built.
- **What the middleware does is not followed.** A middleware that asks who the caller is only on some of its
  addresses counts as checking on all of them.
- **Measured on the planted folder only.**

Four of these five were taken up after this part was approved. See the next part.

## The limits of the middleware check, taken up (built and approved 2026-12-20)

### What was decided

- **A function of the project that a route calls is followed one step, and no further.** Where the file of
  a route, a layout or the middleware imports a function from the project (`./`, `../`, `@/`, `~/`) and
  calls it, the body of that function is read for a call that is known as a check. A function that is
  imported and not called counts for nothing. A package is never followed. Two steps deep is not followed,
  and the finding says so.
- **Where a middleware puts its own check is read from its conditions.** `if (pathname.startsWith("/admin"))`
  with a check under it means: the check holds under `/admin` only. The same written the other way round,
  `if (!pathname.startsWith("/admin")) return NextResponse.next()`, means the same. A condition that is a
  function of the same file, `if (isProtected(pathname))`, stands for the addresses that function names.
  A route that the middleware runs for and does not check is reported like one the matcher leaves out, and
  never more than low sure: the reading of an `if` is an assumption.
- **An address that the middleware lets through by name is open because a person wrote so.** It is not
  counted as covered, and it is not reported.
- **Laravel gets the same comparison, by its own means.** Laravel names the middleware of a route in the
  route files, on a group, or in the controller. So the rule `routes:laravel-route-without-auth` reads
  every route with what stands before its handler, and reports a route that carries no middleware that
  checks the caller (`auth`, `auth:sanctum`, `verified`, `can`, `role`, `signed` and the classes behind
  them), in an app where other routes do. The route must change something, or lie beside routes that are
  guarded. It is not reported when its method, the constructor of its class, or a form request that it takes
  asks who the caller is. A form request whose `authorize()` only returns true asks nothing.
- **One address that one file answers is one finding.** `PUT` and `DELETE` of one resource are not two.
- **A language in front of the address is no folder.** `/[locale]/dashboard` is `/dashboard` for the
  comparison. This came from the measurement on a real application, below.

### What was built

- `lib/engine/middleware-gap.ts`: `asksCaller` and `bodyOf` (the one step into a function), `narrowing`
  and `checkedAt` (the conditions of the middleware). Five names of sign-in libraries were added to the
  list of checks: `getSessionCookie`, `getCookieCache`, `getIronSession`, `getKindeServerSession`, `getAuth`.
- `lib/scan/tools/routes.ts`: `localImports`, and the step now does both comparisons in one run.
- `lib/engine/laravel-gap.ts`, pure: what counts as middleware that checks the caller, what counts as a
  check in a handler, the comparison, and the finding with the lines of the controller method as evidence.
- `lib/engine/laravel-changes.ts`: `readLaravel` hands out every route with its middleware (of the group,
  of the controller, of every request) and where its handler is written.

### How it was proven

- Planted in `tests/fixtures/pack-repo.mjs`. Next.js: a route whose check stands in a function it calls
  (not reported) and a route whose called function checks nothing (reported). Laravel: a route file with
  one group under `auth` and `verified`, three routes that must be reported and six that must not be.
- `tests/unit/middleware-gap.test.ts`, 23 tests, and `tests/unit/laravel-gap.test.ts`, 12 tests.
- `npm run check`: 73 files, 1,568 tests, lint and build.
- **Measured on real applications, read only.** The Next.js comparison was run over the source of four
  Next.js applications on this machine. Nothing was scanned, stored or sent.
  - Two have a middleware that checks nothing (one sets a header, one sets a content policy). The rule
    said so and compared nothing. That is right.
  - One has no middleware. Nothing compared.
  - One, with 152 routes, checks for a session cookie under four folders, by a function of its own file,
    with a language in front of every page. The first run read it as checking nothing, because the call of
    its sign-in library was not known. With the name known it reported 37 routes, 36 of them wrong: every
    page under `/[locale]` was taken to lie beside the dashboard. With the language taken off, it reports
    one route: a handler that answers POST, PUT and DELETE and is open on purpose. A person would mark that
    one as accepted.
  - On none of the four did the step into a called function change the result.
- `tests/e2e/phase6-packs.spec.ts`, with the worker, 3 passed: the scan of the Next.js folder reported the
  three planted routes and not the one whose check stands in a called function, and the scan of the Laravel
  folder reported the three planted routes outside the group and no other, with the controller method on
  the page of the finding.
- Run again with the changed step: `phase6-live`, `phase4b-known-answers`, `phase4b-opengrep`,
  `phase4b-correlate` and `phase5-same-weakness` (10 passed).

### What it still cannot do

- **A check is known by its name.** That holds for both frameworks.
- **A check two steps deep is not seen,** and in Laravel a check in a function that the method calls is
  not followed at all.
- **`only()` and `except()` on the middleware of a controller are not read.** Middleware that a controller
  names for some of its methods counts for all of them, so a route can be missed. It is never wrongly
  reported for that.
- **A matcher that is a regular expression with an exception** (`/((?!api).*)`) is read as every address.
- **A condition of a middleware that is a list** (`protectedPaths.some(...)`) is not read. The middleware
  then counts as checking wherever it runs.
- **The Laravel comparison was measured on the planted folder only.** No Laravel application is on this
  machine.
- **Route files that a package adds** are not in the list, as in 3F.

## 6B, the part that only reads: the scripts of a payment page (built 2026-12-20, approved 2026-12-21)

### What was decided

- **This part needs no payment to be made, so it runs for any target.** It is a step of its own,
  `payment-pages`, on Standard and Deep. It sends reads only, through the proxy, and the step fails loudly
  if anything else left. The other parts of 6B change something and wait for the stand-in provider.
- **What counts as a payment page is read from the page.** A field for a card number or its security code,
  or a script, a frame or a form of a payment provider. The providers are a table of hosts that a person
  wrote. An address that names a payment (`/pay/1001`) counts only with a form on the page, and a finding
  that rests on the address alone is low sure.
- **Every script is listed with who serves it and whether it can be changed unseen.** The target's own, a
  payment provider's, another party's, or written in the page. A script of another party without a hash in
  `integrity` can be changed by whoever serves it, and no browser would notice. That is the finding: Medium
  where a card is typed on the page itself, Low where it is typed in a frame of the provider. A provider's
  own script is not reported: the provider is trusted with the card anyway.
- **What changed since the last scan is a finding of its own, rated Info.** A changed script is what a
  release looks like and what a planted script looks like, and a scan cannot tell which. PCI DSS 11.6.1
  asks that it is noticed and looked at, so a person is told and says which it was.
- **To know that a script changed, the scan keeps a short hash of it, never the script.** Of a script the
  target serves, by one read. Of a script in the page, from the page. A script of another party is not
  asked for: it is outside the scope.
- **A script that carries a token differs on every load.** Each payment page is read twice. A script in
  the page that is not the same both times is listed as such and left out of the comparison.
- **A payment page without encryption is High, and Info on a local address,** as the checks of the setup
  rate a development copy.
- **Many addresses of one route are one page.** `/pay/1001` and `/pay/1002` are listed once.
- **ZAP says a part of this too.** Its rule for a script without a hash stands behind ours where both are
  about the same page, by a line of the table of one weakness.

### What was built

- `lib/engine/payment-page.ts`, pure: the signs of a payment page, the scripts of a page, the comparison
  with the scan before, and the three findings (`script-not-pinned`, `plain-http`, `scripts-changed`).
- `lib/runners/payment.ts`: which pages are read (at most 40, those whose address names a payment first),
  the second read, and the read of each script of the target.
- `lib/scan/tools/payment.ts`: the step. It finds the list of the last scan of the target that kept one.
- The list is kept in the summary of the scan (`payment`) and shown on the scan page under "Payment pages".
- A secret key in a script is found since 4A by the step `gitleaks-scripts`, on every page.

### How it was proven

- Planted in `tests/fixtures/payment-app.mjs`: a checkout with card fields and a loose script, the same
  with the card in a frame and the script pinned, a route that only its address marks, a page that is no
  payment page, and a release that changes one script and adds one.
- `tests/unit/payment-pages.test.ts`, 22 tests. One of them found a mistake in the first version: a field
  named `discard_number` was read as a card field.
- `tests/e2e/phase6b-payment-pages.spec.ts`, with the worker, 2 passed: the first scan listed three payment
  pages and reported exactly the five planted answers, only reads reached the shop, and no request to the
  other party's host was let through. After the release the second scan reported the change on `/checkout`
  and nothing else new.
- `npm run check`: 74 files, 1,590 tests, lint and build.
- Run again with the new step in every scan: `phase6-packs`, `phase6-live`, `phase5-same-weakness` and
  `phase4b-known-answers` (10 passed).

### What it still cannot do

- **The page is not run.** A script that another script adds while the page runs is not in the list. Many
  shops load the provider's script that way. Running the page in the browser image and listing what it
  really loads is the next step for this part.
- **A script of another party is not read,** so a change of what it says is not seen. Only that it is new,
  gone, or pinned.
- **Whether a Content-Security-Policy keeps other scripts out is not weighed here.** The header check
  reports a missing policy for the site.
- **A payment page that the crawl did not reach is not listed,** and of more than 40 pages only the first
  40 are read.
- **The list of providers is short** and leans to the ones used in South Africa and the large ones.
- **Not measured on a real payment page.** Planted pages only.
- **The rest of 6B is not built:** the provider's message, the amount, the return page, twice at once,
  whose payment, the stand-in provider and the two copies of a payment app.

## 6B, the ground for the checks that change something: the stand-in provider and the two copies of a payment app (built and approved 2026-12-21)

### What was decided

- **The stand-in is a product of its own, in an image of its own,** `qaphela/pay-standin`. A person runs it
  beside the application under test, on the same network without a route out. It is one file without a
  dependency, as the egress proxy and the out-of-band listener are.
- **It speaks a small protocol of its own, in the form the large providers use.** A merchant makes a
  payment with a key, a payer opens the provider's page and pays with a card, the provider tells the
  merchant with a message signed as `t=<time>,v1=<HMAC-SHA256 of "time.body">`, and sends the payer back.
  An application has to be set up to call it. It is no copy of the API of a real provider.
- **No real card can be used on it.** Only three published test numbers are taken. Any other number is
  refused, and of a number only the last four digits are kept.
- **It notes every call and every message it sent,** without a body, a key or a card number. That record
  is the second half of every proof of the payment checks: what the application says happened, and what
  the provider saw. The record needs a token that the application under test is never given.
- **It does not start with a default.** Without a key, a secret and a control token of at least 16
  characters each it stops with a message.
- **It refuses what a real provider refuses:** an amount that is no whole number of cents above zero, a
  refund of more than was paid, a second payment of the same payment. So a check that finds such a thing
  found it in the application.
- **The payment app is one app in two copies,** as the app for the write tests is. Each planted case can
  be switched on by itself, so that one check can be measured apart from the others.

### What was built

- `scanner-images/pay-standin/standin.ts` and its Dockerfile, and the image in `lib/docker/images.ts`.
- `tests/fixtures/pay-app.mjs`: a shop with orders, a wallet, vouchers and refunds. Eleven planted cases
  (`PAY_WEAK`): three about the provider's message, two about the amount, the return page, two about two
  requests at once, and three about the order of another account. `contained-pay-app.mjs` runs it in a
  container.

### How it was proven

- `tests/unit/pay-standin.test.ts`, 17 tests, over HTTP in one process: the signature, the provider by
  itself, the honest payment through both copies, and every planted case on both copies. The proof in
  each is what the owner reads back, and the provider's own record.
- `tests/e2e/phase6b-standin.spec.ts`, with real containers, 3 passed: the stand-in from its image and
  the fixed copy of the shop on a network that leads nowhere. An honest payment went through, neither
  container reached an address outside, and Qaphela's own check of containment said yes to the pair.
- `npm run check`: 75 files, 1,607 tests, lint and build.

### What it still cannot do

- **No check uses them yet.** The step that runs the payment checks, its recipe, its confirmation and its
  findings are not built. These two are what that step will be measured on.
- **A real application cannot be pointed at the stand-in without work,** because it speaks its own
  protocol. To test an application that is built for one real provider, the stand-in would have to speak
  that provider's API. That is not built.
- **One merchant account for each stand-in.**
- **The record is kept in memory,** the last 5,000 calls, and is gone when the container stops.

## 6B, everything in front of the payment checks: settings, secrets, where they may run, and the yes for one scan (built and approved 2026-12-21)

### What was decided

- **The checks themselves are not built.** The step `payment-flow` is planned where a person confirmed its
  settings, asks every condition once more, and then says "Not built yet" and sends nothing. It never
  reports that a payment flow was tested.
- **Only the three published test card numbers are taken,** the same list as the stand-in has, and a test
  compares the two. The honest payment needs one that pays. A card number is never the value of a field,
  not even a test number: the card goes to the stand-in's own page and nowhere else.
- **The stand-in is named as a container beside the target.** An address, a name with a dot or this
  computer is refused, because it could be a real provider. A setting called "sandbox" is never asked for.
- **The target has to be a container that is reached by its name,** marked as disposable, with a containment
  that Qaphela checked. This is stricter than for the write tests, which may run on this computer.
- **The stand-in may be named by its Compose service.** The check of the containment now keeps every name
  that a container of the group answers to (`Containment.names`), and which container that is. A name that
  two containers answer to is no name of either. A check from before this knows the names of the containers
  only, so the containment has to be checked once more for a service name to be taken.
- **A stand-in that is not there does not hold back the other tests.** One yes is for everything a scan
  would change. Where the stand-in is not in the group that was checked, the payment checks are left out,
  the dialog says so under "What will not run", and the yes counts for the rest. The worker asks again,
  with its own check and with what Docker says at that moment.
- **The two secrets of the stand-in are in the vault,** each bound to the target, the address of the stand-in
  and what it is for. They are entered in fields of their own, sent once, and never sent back. Left empty on
  an edit they stay as they are, unless the address of the stand-in changed. They are in no setting of a
  scan, no environment variable, no log and no audit entry.
- **Saving the settings or the secrets again ends a yes that was given before,** because the yes is bound to
  the settings and to when they were last saved. A target without payment checks keeps the digest it had.
- **Not in a retest.** The step reports nothing yet, so there is nothing of it to test again.

### What was built

- `scanner-images/egress-proxy/payment-rules.ts` (the settings and what is wrong with them, free of Node),
  `lib/writes/payment-secrets.ts`, `payment-permission.ts`, `payment-input.ts`, `payment.ts`, the table
  `payment_checks` (migration 0024), `lib/scan/tools/payment-flow.ts`.
- In `lib/containment/`: the payment checks in the plan and its digest, `paymentContainmentProblem`,
  `paymentWords`, `notRun` in the offer, and the names of the group in the check.
- The panel "Payment checks" on the page of the write recipes, its dialog
  (`components/targets/payment-check.tsx`) and its two server actions.

### How it was proven

- `tests/unit/payment-flow-gate.test.ts`, 39 tests: the settings, the card numbers, where the checks may
  run, the vault, and what ends a yes.
- `tests/e2e/phase6b-payment-settings.spec.ts`, with the worker and real containers, 3 passed. Through the
  form: a real provider, a card number in a field, short or equal secrets and a missing tick were refused,
  and nothing was saved until all was right. The secrets were stored as ciphertext, opened again for the
  worker, were in nothing else that is stored and not in the page. With the stand-in under a Compose name
  the scan asked for the payment checks, allowed them, sent nothing for them, and the stand-in's own record
  showed no call. With the stand-in removed the checks were left out, with the reason.
- Run again: `phase3f-containment` and `phase6b-standin` (11 passed).

### What it still cannot do

- **No payment check runs.** The provider's message, the amount, the return page, twice at once and whose
  payment are all still to build, and with them the findings and the proof.
- **The proxy does not know the settings yet,** and its image is unchanged.
- **The functions that write to the database are proven through the interface only,** not by a unit test.
- **"What will not run" in the dialog is not covered by a test of its own.** On the test target nothing else
  was confirmed, so there the scan only read, which is the other branch.

## 6B, the honest payment: one order, paid at the stand-in, and proven from both sides (built and approved 2026-12-21)

### What was decided

- **The honest payment runs first and alone.** It is the positive control for every check that follows:
  if an order that is really paid is not marked as paid, no later check can say anything, and the scan
  says so. This slice reports no finding and looks for no weakness.
- **It runs inside the proxy, like the recovery check.** The proxy gets the settings when it starts and
  checks them again itself. The control token arrives on standard input for the one command and is struck
  from the proxy's own log. The webhook secret is not handed over at all, because nothing uses it yet.
- **Three requests change something, and each is in the ledger before it is sent:** making the order,
  asking the shop for a payment, and paying at the stand-in. The row of the payment holds "test card
  ending in" and four digits, never the number.
- **The card goes to one place only:** the payment page of the stand-in, at exactly the origin in the
  settings, on a path of the form `/pay/pay_` and hex digits. A shop that answers with any other address
  ends the check with a note and the card is not sent.
- **The stand-in is reached by the address Docker gave it on the network of the target,** which the worker
  reads when the scan starts. The proxy refuses it unless it is a private address and not the target.
- **Paid is not a status code.** The payment counts only when the buyer reads the order back as paid and
  the stand-in's own record shows the payment as paid, with the amount and currency the shop asked for,
  and a message to the shop that the shop accepted.
- **The return page is never opened.** The stand-in answers the payment with a redirect to it and the
  proxy stops there, so the order can only have been marked by the provider's message.

### What was built

- `scanner-images/egress-proxy/payment-check.ts` (the honest payment and how it is judged), and in
  `payment-rules.ts` what a scan keeps of it (`PaymentFacts`).
- In `proxy.ts`: the settings of the payment checks, the client for the stand-in, the command
  `payment-check` and the reply `payment-facts`. In `hold.ts` the kind `payment` and its three steps.
  The image is `qaphela/egress-proxy:0.24.0`.
- `lib/scan/egress.ts` (`checkPayment`), `lib/scan/tools/payment-flow.ts` (the step, which opens the
  secrets for the one call), `summary.paymentFlow` on the scan, and the words for the three steps in
  `lib/writes/change-words.ts`.

### How it was proven

- `tests/unit/payment-baseline.test.ts`, 16 tests: where the card may go, how the payment is judged, and
  every way the check stops early.
- `tests/e2e/phase6b-payment-settings.spec.ts`, with the worker and real containers, 3 passed. The scan
  made one order and paid it. The stand-in's record showed one paid payment with the card ending 4444 and
  one message the shop answered with 200. The shop showed one paid order and none of its planted cases
  used. The ledger held the three steps, each with its effect seen. The proxy's log named only the shop
  and the stand-in, and no card number was in the ledger or in the logs of the step.

### What it still cannot do

- **It looks for no weakness and reports no finding.** The provider's message, the amount and currency,
  the return page, twice at once and another account's order are all still to build.
- **It leaves one paid order behind** on the target, which is why the target must be disposable. Nothing
  undoes it.
- **A retest does not run it,** because a retest runs again the steps that reported one finding, and this
  step reports none. It comes in with the first payment check that reports a finding. The page of a scan
  has a panel for it since 2026-12-21 (below).
- **Only the stand-in's payment page is known.** A provider with another kind of page is refused in the
  settings already.

## 6B, the honest payment on the page of a scan (built and approved 2026-12-21)

### What was decided

- **A panel of its own, "Payment checks",** after the account recovery, shown when a scan kept the facts
  of the honest payment. It says whether the payment went through, the two halves of the proof, what the
  stand-in's own record shows of the calls, and that no weakness was looked for.
- **One set of words for the step and the panel.** The summary of the step and the panel both take them
  from `paymentFlowWords`, so the two cannot say different things.
- **Of the card, the last four digits only,** as in the facts the proxy hands back.

### What was built

- `lib/scan/payment-flow-sentences.ts` (the words, pure), `components/scans/payment-flow-results.tsx` (the
  panel), and the panel on `app/(app)/scans/[id]/page.tsx`. The step `payment-flow` takes its summary from
  the same words.
- A scan on a disposable target with payment checks and no approval now says "Not approved" under
  Changes, as it already did for the write tests, the recovery check and the templates.

### How it was proven

- `tests/unit/payment-flow-words.test.ts`, 3 tests: the words of a payment that went through and of one
  that did not, and that no more of a card than four digits is in them.
- `tests/e2e/phase6b-payment-settings.spec.ts`, with the worker and real containers, 3 passed. On the page
  of the scan the panel names the stand-in, the card ending 4444 and 150.00 ZAR, both halves of the proof
  and one call each of the application and a payer, and holds no card number.

### What it still cannot do

- **The panel shows only on a scan.** A retest is of one finding, and the honest payment reports none, so
  no retest ran it then. Since 2026-12-21 `payment-flow` is in `CHANGES_THE_TARGET` in
  `lib/engine/retest.ts`, with the approval for one retest that the other steps that change the target need.

## 6B, the provider's message (webhook) check (built and approved 2026-12-21)

### What was decided

- **The first payment check that looks for a weakness.** It runs only after the honest payment has gone
  through, which is its positive control. It forges five provider messages against fresh pending orders:
  with no signature, signed with a secret that is not the provider's, with a valid signature taken over a
  body that was then changed, with a valid signature from outside the tolerance window, and the same valid
  message delivered twice.
- **The decrypted webhook secret stays in the proxy.** The check says only which secret to use (the
  provider's or a wrong one), what to sign over, and how old to make the signature. The secret is never in
  a log, a finding or an environment variable, and it is struck from any refusal the proxy reports. It
  reaches the proxy on standard input, beside the token for the record, and nowhere else.
- **Every forged message is held in the ledger before it is sent,** as a `payment` change of a new op,
  `webhook`, sent as nobody (a webhook is authenticated by its signature, not a session).
- **The proof is never a status code.** A message was believed only where the order turns paid though the
  stand-in took no payment for it and sent no message, read back from both the owner's order and the
  stand-in's own record. Idempotency is judged by the balance read back, doubled by a second settlement.
- **The idempotency case uses a top-up order,** because a top-up settled twice is a doubled balance that
  can be read. A new optional `topup` recipe in the settings describes it; it needs the balance (`wallet`).

### What was built

- `scanner-images/egress-proxy/payment-check.ts`: `checkCallbacks`, the five cases, and the `callback`
  tool on `PaymentTools`. `payment-rules.ts`: the `topup` recipe, `CallbackCheck`, `CallbackResult`, and
  `callbacks` on `PaymentFacts`. `proxy.ts`: the webhook secret on the `payment-check` command, the signing
  with it (held in the proxy), and the forged-message sender. `lib/engine/payment-callbacks.ts`: the three
  findings (signature not verified, believed after its window, acted on twice). The step `payment-flow`
  stores them and says the outcome; the panel and `lib/scan/payment-flow-sentences.ts` show it.

### How it was proven

- `tests/unit/payment-callbacks.test.ts`, 4 tests, over HTTP against both copies of the known-answer shop:
  every case is found on the copy with the checks missing (three findings), none on the fixed copy (no
  finding), the secret is not in the facts, and the idempotency case is skipped without a top-up and a
  balance. `tests/unit/payment-flow-words.test.ts` and `tests/unit/payment-baseline.test.ts` cover the
  words and the proxy's handling of the second secret.
- `npm run check` passed: typecheck, lint, 1670 unit tests, and the build.

### What it still cannot do

- **The e2e specs had not been run on this code** when it was written. They were run on 2026-12-21 with the
  image `qaphela/egress-proxy:0.25.0`, see "6B, closed" below.

### Follow-up, done 2026-12-21

- **The top-up recipe is wired into the settings form,** so the idempotency case runs on a production scan
  once a top-up order is configured. `lib/writes/payment-input.ts` takes the four `topup*` fields, the
  `Payment` schema in the target's write action keeps them, and the form in
  `components/targets/payment-check.tsx` shows the top-up path (with its type, fields and id field) under
  the balance. `tests/unit/payment-flow-gate.test.ts` covers the round-trip and the scope path.

## 6B, the amount check (built and approved 2026-12-21)

### What was decided

- **The second payment check that looks for a weakness.** It runs after the honest payment, so the real
  price the order came to at the stand-in is known, to compare each case against. Four cases: the request
  names its own amount, its own currency, an amount of zero or less that is treated as paid for nothing,
  and a valid signed `payment.paid` message that names an amount which is not what was owed.
- **The proof is never a status code.** For the order-request cases it asks to pay and reads the stand-in's
  own record of the payment the application asked it to make: a payment for the request's amount or
  currency, not the real price, is the weakness, and an order read back as paid with no payment at the
  stand-in is a second. The card is never paid; the cases ask to pay only to see what the application tells
  the provider to charge. The last case forges a valid message and reads the order back against the
  stand-in's record, as the provider's message check does.
- **The order-request cases need the amount or currency field** of the settings, because without it the
  request has no way to name a price. The comparison of what was paid with what was owed needs neither and
  runs always (where the provider's message can be sent).
- **Two findings.** The three cases where the request decides the price become one finding in the order
  request (the server, not the request, must decide the price, CWE-472, critical). The message whose amount
  is not compared with what was owed is a second, in the webhook handler (CWE-840, high).

### What was built

- `scanner-images/egress-proxy/payment-check.ts`: `checkAmount`, the four cases, and the shared
  module-level `paidEvent`. `payment-rules.ts`: `AmountCheck`, `AmountResult`, and `amounts` on
  `PaymentFacts`. `lib/engine/payment-amount.ts`: the two findings. The step `payment-flow` stores them
  and says the outcome; the panel and `lib/scan/payment-flow-sentences.ts` show it (`paymentAmountWords`).
  The check runs inside `checkPayment`, so the proxy needed no change. `PAYMENT_REMAINING` drops the amount.

### How it was proven

- `tests/unit/payment-amount.test.ts`, 4 tests, over HTTP against both copies of the known-answer shop:
  every case is found on the copy with the checks missing (two findings), none on the fixed copy (no
  finding), no secret or card number in the facts, and only the paid-against-owed case runs when the
  settings name no amount or currency field. `tests/unit/payment-flow-words.test.ts` covers the words.
- `npm run check` passed: typecheck, lint, 1676 unit tests, and the build.

### What it still cannot do

- **"More decimals" is not a case of its own.** The known-answer shop floors a fractional amount to the
  integer it would otherwise owe, so a fractional value shows nothing the lower-amount case does not; the
  wording claims only what is tested. A unit-confusion bug (sending 10.00 for 1000 cents) would need a
  fixture that plants it.
- **The e2e specs had not been run on this code** when it was written. They were run on 2026-12-21 with the
  image `qaphela/egress-proxy:0.25.0`, see "6B, closed" below.

## 6B, the return page check (built and approved 2026-12-21)

### What was decided

- **Does opening the return page mark an order as paid?** The provider sends the payer's browser back to a
  return page with a "payment successful" query. That query is the provider's claim, not a payment: a
  careful shop shows the order's real state there and waits for the provider's server-to-server message.
- **The proof is never a status code.** It makes a fresh pending order, asks to pay so the stand-in holds a
  payment, and opens the return page with the provider's own success query, the way a payer's browser would
  arrive. No card is paid and no message is sent. Weak only where the order turns paid though the stand-in
  took no payment for it. Runs only where the settings name the return page.
- **One finding** in the return page handler: a page that reports state must not set it (CWE-345, high).

### What was built

- `scanner-images/egress-proxy/payment-check.ts`: `checkReturn`. `payment-rules.ts`: `ReturnCheck`,
  `ReturnResult`, and `returns` on `PaymentFacts`. `lib/engine/payment-return.ts`: the finding. The step
  stores it and the panel shows it (`paymentReturnWords`). The check runs inside `checkPayment`, so the
  proxy needed no change.

### How it was proven

- `tests/unit/payment-return.test.ts`, 4 tests, over HTTP against both copies: found on the copy that
  believes the address, held on the fixed copy, empty where no return page is named, no secret in the
  facts. `tests/unit/payment-baseline.test.ts` keeps a case with no return page, so the honest payment
  itself is seen not to open it.

## 6B, the twice-at-once check (built and approved 2026-12-21)

### What was decided

- **The same mutating request, a handful of times together.** A voucher checked as unused and then marked
  used in two steps, or an order checked as refundable and then refunded in two steps, with no lock between,
  lets several requests sent at once each pass the check and each credit the wallet. A handful, never a
  flood.
- **The proof is the balance read back.** For the voucher, one redemption on its own learns what a voucher
  is worth, then a fresh voucher is redeemed a handful of times at once: weak where the balance rises by
  more than one redemption. For the refund, the order the honest payment paid is refunded a handful of times
  at once: weak where the balance rises by more than the one refund.
- **The refund race reuses the one paid order,** so the whole suite still pays one card.
- **Two findings,** each at its own endpoint, because the endpoint is where the missing lock is: the redeem
  path and the refund path (both CWE-362, high). The fix is the same shape for both: one atomic step under a
  lock or a conditional update that only one request can win.

### What was built

- `scanner-images/egress-proxy/payment-check.ts`: `checkRace`, with `RACE_AT_ONCE` set to a handful. The
  concurrency works because the pre-send change ledger holds are per-id and not serialized. `payment-rules.ts`:
  `RaceCheck`, `RaceResult`, and `races` on `PaymentFacts`. `lib/engine/payment-race.ts`: the two findings.
  The step stores them and the panel shows them (`paymentRaceWords`). The check runs inside `checkPayment`,
  so the proxy needed no change.

### How it was proven

- `tests/unit/payment-race.test.ts`, 4 tests, over HTTP against both copies: both races found on the copy
  with no lock (two findings, and the shop's own `creditedTooMuch` above zero), both held on the fixed copy,
  exactly one card paid for the whole suite, and both left unjudged without the balance, with no secret in
  the facts.

## 6B, the whose-payment check (built and approved 2026-12-21)

### What was decided

- **Can a second identity reach the buyer's own order?** It runs as a second signed-in identity asking for
  the buyer's order: to read it, to cancel a fresh one of the buyer's, and to refund the one the honest
  payment paid. Reading another's order is a disclosure; cancelling or refunding one is a change made in
  another's name, and the refund moves money into the stranger's wallet, so it is the gravest of the three.
- **The proof is the buyer's own read-back of the order,** never a status code: weak only where the buyer
  reads the order back changed by a request that was not theirs (or, for the read, where the stranger is
  shown the order at all).
- **It needs the proxy's second-identity sender.** Unlike the earlier 6B checks, the honest payment runs as
  the buyer, so the proxy (`paymentOf` in `proxy.ts`) now also builds a `sendAsOther` tool from the second
  identity's own session, with its own describe for the ledger. It is the only slice of 6B that changed the
  proxy. It runs before the refund race, so both reuse the one paid order and the whole suite pays one card.
- **Three findings,** one per case at its own endpoint, because the endpoint is where the ownership check is
  missing: read (CWE-639, high), cancel (CWE-639, high), refund (CWE-639, critical). The fix is the same
  shape: check that the order belongs to the signed-in account before anything is returned or changed, and
  credit a refund only to the account that owns the order.

### What was built

- `scanner-images/egress-proxy/payment-check.ts`: `checkWhose`, `WhoseContext`, and `sendAsOther` on
  `PaymentTools`. `scanner-images/egress-proxy/proxy.ts`: `paymentOf` takes the second identity's session
  and builds the second sender; the command handler passes `sessions.get(config.payment.other)`.
  `payment-rules.ts`: `WhoseCheck`, `WhoseResult`, and `whose` on `PaymentFacts`. `lib/engine/payment-whose.ts`:
  the three findings. The step stores them and the panel shows them (`paymentWhoseWords`). `PAYMENT_REMAINING`
  no longer names the whose check as the one still missing; it now says only that the checks do not cover
  every way a payment can go wrong.

### How it was proven

- `tests/unit/payment-whose.test.ts`, 4 tests, over HTTP against both copies with a second signed-in
  identity (bob): all three found on the copy that does not check ownership (three findings, refund the
  gravest), all held on the fixed copy (and the one paid order left paid for the refund race), empty where
  no second identity is named, and cancel and refund only where their paths are named, with no secret in the
  facts.

### What it still cannot do

- **It hid the refund race on a target with both weaknesses,** as it was first built: it ran before the race and
  refunded the one paid order. Changed the same day, see "6B, closed" below: the race runs first, and the
  stranger's refund gets a paid order of its own.
- **The e2e specs had not been run on this code** when it was written. They were run on 2026-12-21 with the
  image `qaphela/egress-proxy:0.25.0`, see "6B, closed" below.

## 6B, closed: every planted case in one scan, and the whole of it run with real containers (built and approved 2026-12-21)

The five checks above were each proven alone and over HTTP in one process. This part ran them together, through
the worker and the proxy's image, found what that showed, and changed it.

### What was found, and what was decided

- **The image of the proxy was not the code.** `proxy.ts` and `payment-check.ts` had changed and the image was
  still `0.24.0`, built before them. A scan with it would have ended in the step: the old proxy hands back facts
  without the results of the checks. The image is `qaphela/egress-proxy:0.25.0` now, and the step reads facts
  from an older proxy without failing.
- **The refund race runs before the whose check.** The race refunds the order that the honest payment paid,
  while that order still reads as paid. Turning the two around alone would only have hidden the other one: after
  the race the order is refunded, and a stranger's refund of it is refused by any shop.
- **So the stranger's refund gets a paid order of its own.** Where a refund is configured and a second identity
  is named, a second honest payment is made with the same test card at the stand-in, and the stranger tries to
  refund that order. A scan therefore pays the test card once, or twice where both are set. The rule that
  matters is unchanged: only a published test card, only at the stand-in, and each payment in the ledger first.
- **A second identity that is not signed in holds back only its own check.** Before, the proxy refused the whole
  command, and the honest payment and the four other checks were lost with it. Now the facts carry a note.
- **The ledger says what each change is.** A refund, a cancel and a voucher were written down as "Ask to pay".
  They are `refund`, `cancel` and `voucher` now, for the buyer and for the second identity alike.
- **The return page is written down before it is opened.** It is a GET, and no GET was held. On a weak target
  this one marks an order as paid, so it is held as the op `return`. No other GET of the checks is.
- **The whose findings are access control,** as the findings of the access engine are, and no longer "other".
  Their fingerprints changed with that, which costs nothing: none was ever stored by a scan.
- **A finding of the payment checks says how it was reached** (`HOW` in `lib/engine/impact.ts`), for each of the
  five tools.
- **The panel on the page of the write recipes** said that only the honest payment is built. It says what a
  scan does now.
- **Outside the payment checks, one thing:** the step `payment-pages` took whichever address of a route the
  crawl reached first, so `/pay/1001` or `/pay/1002` named the finding from one scan to the next, and its e2e
  spec failed every other run. Of two addresses of one route it takes the first by its text now.

### What was built

- In `payment-check.ts`: the order of the two checks, the second honest payment, `refundOrder` for the whose
  check, and the note for a second identity without a session. In `proxy.ts`: `opOf`, `holdsGet` on `OwnWay`,
  and the second sender only where its identity is signed in. In `hold.ts` and `lib/writes/change-words.ts`:
  the four ops and their words.
- `tests/e2e/phase6b-payment-checks.spec.ts`: the copy of the shop with all eleven cases, in containers.

### How it was proven

- `tests/unit/payment-whose.test.ts`, 6 tests now. One runs the whole of it with all eleven of `PAY_WEAK` and
  every setting: all 15 cases are weak, the eleven findings are built, and the shop's own count agrees. The
  same on the fixed copy: all 15 held, no finding, and the shop counted nothing.
- `tests/e2e/phase6b-payment-checks.spec.ts`, with the worker and real containers, 2 passed.
  - A pair on a network that still reaches this computer: containment "Not verified", the step skipped, no
    change in the ledger, no order at the shop and not one call in the stand-in's record.
  - On a network that leads nowhere, one scan: eleven findings, all verified, three of them access control.
    Two payments with the test card and one message for each. Every change in the ledger under its own op, the
    return page as the only GET. The proxy let requests through to the shop and the stand-in and to no other
    host. No secret and no card number in the ledger, the findings, the facts or the logs.
- `tests/e2e/phase6b-payment-settings.spec.ts` (the fixed copy), 3 passed: all cases held and no finding.
  `phase6b-standin` 3 passed, `phase6b-payment-pages` 2 passed.
- `npm run check`: typecheck, lint, 83 files with 1,693 unit tests, and the build. In each of two full runs one
  test that this work does not touch failed once and passed when run again and alone (a port that another test
  took in `egress-proxy.test.ts`, and a browser that took over a minute in `sign-in.test.ts`).

### What it still cannot do

- **No capture of packets.** The ROADMAP asks for a capture of the target's network. What was read instead is
  what Docker says (the shop is on one network, that network is internal, only the shop and the stand-in are on
  it, an address outside does not answer from inside the shop) and the three records: the proxy's log, the
  stand-in's record and the shop's own count. A capture needs the TShark image of Phase 8.
- **A finding of the payment checks could not be tested again alone, and the findings were not joined to each
  other.** Both were done after the close, on 2026-12-21: `payment-flow` is in `CHANGES_THE_TARGET`, and
  `lib/engine/fixed-together.ts` joins the findings of one piece of code. `PHASE_6_COMPLETE.md` says how.
- **A case that held leaves its change at "response received".** The check knows that no effect was seen, and
  the ledger is told only where one was.
- **"More decimals" is not a case,** and a scan leaves orders, a top-up, a refund and vouchers behind on the
  target, which is why it has to be disposable.
- **`npm run images:build` stopped at the nuclei image on this computer:** `classify.awk` was checked out with
  Windows line ends, which awk in the image does not read. Repaired after the close, on 2026-12-21, by
  `.gitattributes`, and every image builds again.


## 6C, a GET that ends the session (built 2026-12-22, not yet approved, branch `pentest-limits`)

### What was seen, and what was decided

- **Seen on a signed-in scan:** an address that only sets the language (`/site/setlanguage`) ended the session
  of the identity when a crawler opened it. Qaphela wrote in the log that the session was lost. That is a
  weakness of the target and it was not a finding.
- **It is a finding of the session step, `session:get-terminates-session`** (category auth, CWE-352, low,
  verified). CWE-613 was weighed and is not named: it is about a session that lives too long, and this one
  ends too soon. Low, because a person is signed out and nothing is read or changed. Both are for the owner
  to judge.
- **The test runs where signing out is tested, and for the same reason:** in the session step, after every
  other signed-in step, with a sign-in made for it, after the HTTP Basic test and before the sign-out. No
  step of the scan runs after it as that identity.
- **Which addresses are tested is decided by what the scan saw, never by a guess.** Four reasons, the
  strongest first (`GET_WHYS` in `identity.ts`): `held`, by its name the address sets a language or a
  preference (`setsPreference` in `guard.ts`) and the scan did not open it; `cookie`, an answer to a GET
  took a cookie of the session away; `drop`, one of the last four GETs before the session was found ended,
  and with them every address of the kind `name` that the scan had opened; `name`, the wider names
  (`/lang/en`, `/locale/pt-BR`) that the scan opened. At most six are opened, one for one route.
- **Only an address that the guard lets through is ever a candidate.** The check's own requests do not pass
  the guard, so the proxy notes an address only where a tool was let through to it, or where nothing but
  the new hold kept it shut. An address of the identity itself (check, sign-in, sign-out, code) is left
  out, and so is one that holds a secret of the session.
- **Every yes has a control on both sides.** Before the GET the signed-in check has to open. The GET is sent
  as a browser sends it: the cookies go along and what an answer sets is kept, so a session that is only
  given a new identifier still holds and is not reported. After it the check has to stay shut, asked twice.
  An answer of 500 or more, or 429, says nothing: it is asked again after 2, 5 and 15 seconds, and if it
  stays, a note says that it could not be told. Then the account signs in again and the whole is seen a
  second time. What happened once is a note and never a finding.
- **Never more than three sign-ins in a check** (`MAX_LOGINS`, as before). Seeing one address twice takes
  all three, so the first that is confirmed ends the test, and a note counts what was left.
- **In the middle of a scan such an address stays shut for a signed-in tool** (GET, HEAD, OPTIONS): by its
  name from the start (`PREFERENCE_REASON`), and from the moment the session was found ended after it
  (`SUSPECT_REASON`, `suspected()`), so one link cannot use up every sign-in of an account. A visitor is
  not held to this. Each refusal is in the proxy's log as every refusal is.

### What was built

- `scanner-images/egress-proxy/guard.ts`: `setsPreference`, `namesPreference` and the two reasons.
- `scanner-images/egress-proxy/identity.ts`: `noteGet`, `sawGet`, `suspected`, `getsToTest` on the session
  of a scan; `visit`, `look` and `signInAgain` for the check; `verify` names its suspects when a session
  ended.
- `scanner-images/egress-proxy/proxy.ts`: the hold in the guard of a signed-in listener, the two notes, and
  the candidates handed to `checkSession`.
- `scanner-images/egress-proxy/session-check.ts`: `getsThatEnd`, and `gets` in `SessionFacts`.
- `lib/engine/session-findings.ts`: the finding, one for one route, with the exact request and the status
  of the signed-in check before and after as evidence. `lib/scan/tools/session.ts` counts what was tested.
- `tests/fixtures/header-app.mjs`, option `language`: `/site/setlanguage` and `/lang/<code>`. The weak copy
  makes the session new and forgets who was signed in. The fixed copy makes it new and carries the user over.
- The image is `qaphela/egress-proxy:0.32.0`: run `npm run images:build` and start the worker again.

### How it was proven

- `tests/unit/session-get-ends.test.ts`, 12 tests, through the real proxy code against both copies: the weak
  copy gives one finding with its evidence, after two visits, three sign-ins and no other write; the fixed
  copy gives none with both addresses tested; an error of the server in between is not reported; a fault
  that happens once is not reported; a session that cannot be made again is not used.
- `tests/e2e/pentest-get-ends-session.spec.ts`, with the worker and real containers, 4 passed (2026-12-22,
  two Standard scans of about three minutes each).
  - The weak copy: one finding, low and verified, at `/site/setlanguage?lang=fr`, with the request and the
    check before (200) and after (302) as evidence. No tool was let through to that address as carol: the
    proxy refused it by its name, and the session check opened it twice. `/lang/pt` was opened by the
    crawl, the session ended, the proxy signed in again, and from then on refused it three times. The
    session of the scan was never given up. Five sign-ins in all, two of the scan and three of the check,
    and nothing else was written. The step said that four more addresses were not tested: `/lang/pt` and
    three that were only among the last GETs before the session ended.
  - The fixed copy: both addresses tested, no finding, two sign-ins, signing out proven to work.
  - No session and no password in the database.
- `npm run check`: typecheck, lint, 92 files with 1,812 unit tests, and the build. The first run failed one
  test: the list of nuclei templates that are left out is tied to `guard.ts`, which changed.
  `npm run nuclei:left-out` wrote it again with the same 68 templates.

### What it still cannot do

- **Which GET ended a session in the middle of a scan is a guess until the check tries it.** Tools ask side
  by side, so the last four GETs are suspected, and up to three of them are held for the rest of the scan
  though they did nothing. An address without a telling name that ended the session long before it was
  noticed is not among them, and is not found.
- **One finding for one check.** A second address that ends the session is counted in a note and found by
  the next scan only when the first is repaired.
- **An identity whose session Qaphela cannot make again** (a header, a cookie, a sign-in by hand) is not
  tested. Its addresses are still held during the scan, and a note says how many.
- **A redirect is not followed.** An application that ends the session on the GET and gives it back on the
  page it sends the browser to would be reported. None is known.
- **A scan whose session was lost for good skips the session step,** as before, so nothing is tested there.
- **Not opened by its name, a page that only shows a form to choose a language is not scanned signed in.**
  The session check opens it once.
