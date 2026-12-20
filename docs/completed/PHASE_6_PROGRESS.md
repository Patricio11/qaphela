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

- **No live checks yet.** Server actions reachable without a session, exposed Telescope or Horizon,
  `APP_DEBUG` on the running target, storage and vendor folders served, debug and telemetry addresses: the
  second half of both packs is not built. Exposed source maps, `.env` and `.git` are found since 4A.
- **"Middleware that does not cover a route" is not built.** It needs the route inventory and the matcher of
  the middleware together, not a rule over one file.
- **A check is known by its name.** A project that calls its own check `ensureMember()` gets the finding
  all the same, with low confidence. The list of names is in the rule.
- **The rules were measured on the planted folders only.** No real Next.js or Laravel application has been
  read with them yet.
- **Only these two frameworks have a pack.**
