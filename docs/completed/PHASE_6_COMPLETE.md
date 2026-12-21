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
