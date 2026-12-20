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
