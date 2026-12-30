# QAPHELA - ROADMAP (v0.5)

> Read with `TO_START_EVERY_SESSION.md` (context, rules, stack) and `DESIGN.md` (dashboard look
> and behaviour). *Qaphela* is a working name.
>
> **The shape of this plan:**
>
> - **Part A (Phases 0 to 10)** builds the whole scanner, running locally in Docker, proven
>   against known-answer vulnerable apps and against your own Next.js project. One user, no
>   sign-in, every capability working.
> - **Part B (Phases 11 to 15)** turns it into a service: accounts, scheduling, CI integration,
>   scan-over-time regression, hardening.
> - **Part C** is a list of things to build only when they are actually needed.
>
> **What changed in v0.5** (2026-12-16, from what a bank and the South African Reserve Bank ask of
> payment providers: SARB Directive 1 of 2024):
>
> - **Build order: 3, then 4A, 5, 4B, 6 onwards.** Phase 4 is split. Known vulnerable packages, leaked
>   secrets and exposed files come before Phase 5, because they are among the first things asked for.
> - Added: can the second sign-in step be skipped (3E), payment checks (6B), a read-only review of a
>   cloud account (8B), the SARB directive in the compliance mapping (9), and an incident record (9).
> - Added to 4A: targets with a local name of their own, such as `shop.test`, served on this computer.
> - Said plainly: Qaphela finds weak points. It is not monitoring, malware protection, protection
>   against floods of traffic, or a backup, and no report may suggest that it is.
>
> **What changed in v0.4** (2026-12-15, what a larger organisation will ask for):
>
> - Added: company single sign-on for Qaphela's own users (11), a tamper-evident audit log (11),
>   allowed scan hours and an emergency stop (12), key rotation and an outside key service (14), and
>   compliance mapping in reports (9).
> - Moved up from Part C: Jira and chat integration (13) and the scan agent (14).
> - Ownership proof for targets stays a platform setting, off by default (Phase 11). Confirmed again.
>
> **What changed in v0.3** (after the architecture review of 2026-12-15):
>
> - **Build order: 3, then 5, then 4, then 6 onwards.** The phase numbers stay as they are so that
>   links in the code and the documents keep working.
> - Phase 3 grew into four parts: foundation, reading, headers and sessions, and changing. The route
>   inventory moved into it from Phase 4.
> - Write tests are allowed on targets marked disposable, and nowhere else (Phase 3D, Rule 7).
> - Attack paths moved from Part C into Phase 5. Correlation can ask for a missing link to be tested.
> - Two gaps in the egress proxy were found and are the first work in Phase 3.
> - nmap is on hold for its licence, our own Opengrep rules replace Semgrep's rulepacks, and TShark
>   is limited to disposable targets that run in Docker.
>
> **What changed in v0.2** (after the design review of 2026-12-15):
>
> - Scope is enforced at the network, by an egress proxy, not only by a function.
> - The single `Finding` shape is split into finding, observation and status history.
> - Fingerprints exist from Phase 0. The worker is its own process. Images are pinned by digest.
> - Authenticated scanning moved up to Phase 3 and gained multi-identity access control testing.
> - A route inventory from source, a verification stage and signal-based risk scoring were added.
> - The tool set changed: nikto and grype dropped; OSV-Scanner, Syft, Schemathesis, naabu, nmap,
>   and an out-of-band listener added; dalfox and sqlmap used as verifiers only.
> - The dashboard is built screen by screen with the phase that needs it, not in one late phase.
> - Ownership proof for targets is an optional platform setting, off by default (Phase 11).

---

## Summary

Qaphela takes a registered target (a URL, and optionally the matching source repo), runs a battery
of established open-source security tools against it in Docker, verifies what they report, and
returns one de-duplicated, explained, ranked list of findings with evidence and fixes. It scans
both the running app (DAST) and the source (SAST) and correlates the two through a route inventory.
It is built and proven on your own projects first.

### How the parts fit together

```
Identities + recorded exchanges + routes from source
        |
Detection: the scanners, and our own access control engine
        |
Verification with control requests  <-------+
        |                                   |  "test this missing link"
Attack paths (rules, not AI)  --------------+
        |
Impact, fix, retest, report
```

Success is measured by how often a finding is right and what it leads to, not by how many there are.

### The rules in one table

| Rule | In short |
|------|----------|
| Scope is explicit | Only registered targets are scanned; scanner containers have no route to anything else |
| Safe by default | The default profile is non-destructive; intrusive checks are opt-in and labelled |
| Every finding explains itself | Where, what, evidence, tool, confidence, fix; no bare severities |
| A person decides | Qaphela reports; it never changes the target or the code, never auto-acts |
| AI is narrow and grounded | Triage, rank, explain, suggest, propose a test; never confirms a finding on its own |
| Honest findings | Confidence and verification shown, false positives sticky, severity never inflated |
| Nothing destructive | No DoS, no brute-force in the default profile; writes only to records Qaphela created, on a target marked disposable |
| Reproducible | Image digests, profile, target and config recorded; re-runs diff against the last |
| Secrets stay safe | Scan credentials and keys encrypted, never logged, never in findings |
| Audit what matters | Scans, scope and profile changes, finding-status changes, key changes |

### The data shapes everything turns into

Every tool's output is normalised to an **observation**. Observations with the same fingerprint
on the same target are one **finding**. Status changes are rows, not overwrites.

```
Finding {                      the persistent issue; one row per (target, fingerprint)
  id, project_id, target_id
  fingerprint        stable hash; the rule depends on the category (see below)
  title
  category           injection | xss | access_control | auth | ssrf | config | headers | tls |
                     deps | secrets | info_leak | network | other
  cwe                e.g. CWE-79, when the tool or the rule supplies it
  severity           info | low | medium | high | critical   (the rubric result)
  severity_reasons   [ text ]  why the rubric landed there; shown on the finding
  cvss_vector        only when a tool or an advisory supplies it, never guessed
  confidence         low | medium | high
  verification       unverified | verified | refuted   (set by the verification stage)
  location           { kind: url | file | package | host, value, method?, param?, line? }
  description, remediation, references [ urls ]
  status             new | triaged | confirmed | false_positive | accepted | fixed
  ai                 { explanation?, suggested_severity?, suggested_fix?, model, generated_at } | null
  first_seen_scan_id, last_seen_scan_id
  created_at, updated_at
}

Observation {                  one tool saying one thing in one scan
  id, project_id, finding_id, scan_id, step_id
  tool               httpx | katana | zap | nuclei | testssl | opengrep | trivy | osv | syft |
                     gitleaks | schemathesis | network | config | access | verifier
  rule_id            the tool's own id (a nuclei template id, an opengrep rule, a CVE)
  tool_severity      what the tool said, before the rubric
  evidence           request/response, or code snippet, or package@version (secrets redacted)
  created_at
}

FindingLink        { finding_id, related_finding_id, kind: correlates | confirms | duplicates }
FindingStatusHistory { finding_id, from_status, to_status, note, user_id, at }
```

**Fingerprint rules** (in `lib/engine/fingerprint.ts`, pure and tested):

| Location kind | Hashed parts |
|---------------|--------------|
| url | category, rule family, method, the route template (`/users/{id}`, not `/users/123`), param |
| file | category, rule family, the repo-relative path, a hash of the flagged code with whitespace removed (never the line number) |
| package | category, ecosystem, package name, advisory id |
| host | category, rule family, host, port, protocol |

---

# PART A - THE WHOLE SCANNER ON YOUR OWN PROJECTS (Phases 0 to 10)

*Goal: a working scanner you can point at your own app and get a short, true, useful list from,
running entirely in Docker on your machine.*

---

## Phase 0: Foundations (done 2026-12-15)
*Goal: a correct skeleton with the data model, the job queue, the sandboxed Docker harness and the
egress proxy already in it.*

### 0.1 Project
- [x] Next.js (App Router, no `src`), TypeScript strict with `noUncheckedIndexedAccess`.
- [x] Tailwind v4, tokens from `DESIGN.md` in `app/globals.css`, both themes, no flash.
- [x] The first `components/ui/` primitives (button, input, select, dialog, tooltip, toast,
      table, tabs) and a lint rule that refuses a raw form element outside `components/ui/`.
- [x] Folder layout:
  ```
  app/            routes: (app) dashboard, (later) (auth)
  components/     ui/ (primitives) + feature folders
  db/             drizzle schema, client, queries, migrations
  worker/         the scan worker: its own Node process, shares lib/ with the app
  lib/engine/     pure: normalisers (per tool), fingerprint, de-dup, correlation (no db, no net)
  lib/runners/    one module per tool: build the docker run, parse output to raw results
  lib/docker/     the dockerode client, image pins, sandboxed container lifecycle, log streaming
  lib/scope/      the scope policy: inScope() and the egress allowlist it produces
  lib/scan/       the orchestrator: a scan is a pg-boss job with tool steps
  lib/ai/         the triage/explain/remediate adapter (off by default)
  lib/audit/      logAction()
  lib/clock.ts    the one injectable clock
  docs/           completed/, research/
  scanner-images/ our own images (the egress proxy) and a compose for the dev targets
  ```
- [x] Postgres in Docker, Drizzle client, first migration, `npm run db:reset`.
- [x] `pg-boss` wired. The web app only enqueues; **a separate worker process** (`npm run worker`)
      runs the jobs, so a scan survives a dashboard restart or hot reload.
- [x] Vitest and Playwright wired, CI runs typecheck, lint, tests and build.
- [x] `git init` with a `.gitignore` that keeps secrets, scan output and generated files out.
- [x] `tests/unit/no-em-dash.test.ts` fails the build on a single em-dash.

### 0.2 The spine (build now)
- [x] The tables: `users`, `projects`, `targets`, `scans`, `scan_steps`, `scan_step_logs`,
      `findings`, `observations`, `finding_links`, `finding_status_history`, `audit_log`.
      `project_id` on every project-scoped table from the first migration.
- [x] `lib/engine/fingerprint.ts` with the four rules above and tests, because `first_seen` and
      de-dup depend on it from the first stored finding.
- [x] `lib/scope/`: `inScope()` decides whether a URL may be touched, and `egressAllowlist()` turns
      a target's scope into the host and port list the proxy enforces.
- [x] **The egress proxy** (`scanner-images/egress-proxy`). Every scan gets its own internal Docker
      network with no route out. The only way out is the proxy container, which allows exactly the
      registered hosts and ports, logs every request (allowed and refused), and maps `localhost`
      to the Docker host so a target at `localhost:3000` is reachable without renaming it.
- [x] `lib/docker/`: connect to Docker, check pinned images by digest, run a container in the
      sandbox (non-root, read-only root filesystem, all capabilities dropped, no new privileges,
      memory, CPU and process caps, no network unless a scan network is given), stream its logs to
      a scan step, capture its exit code and output. Every container and network carries a scan
      label, and a cleanup that removes everything with that label always runs.
- [x] `lib/clock.ts` and a lint rule that nothing else reads the time.
- [x] `logAction()` and the audit table, called from the one job that exists.

### 0.3 The shell
- [x] Rail, top bar, theme switch (`DESIGN.md`). An empty Dashboard that reads from the database.
- [x] A Docker health panel: is the Docker engine reachable, which scanner images are present and
      at what digest. This is the first thing that must work on Windows, so build it first.
- [x] **The self-test**, started from that panel: a real pg-boss job with three steps (run
      `hello-world`; start the egress proxy; run `httpx` through it against the dashboard's own
      health endpoint on `localhost` and against an off-scope host). It passes only when the
      in-scope request succeeded and the off-scope one was refused by the proxy.

**Done when:** the app boots in both themes, the Dashboard renders from the database, Docker is
reachable from the app, the self-test runs in the worker and streams its logs to scan step rows,
the off-scope request is refused, no container is left behind, and the checks are green.
`docs/completed/PHASE_0_COMPLETE.md`.

---

## Phase 1: Projects, the target registry, and the scan runner skeleton (done 2026-12-15)
*Goal: register a target, press Scan, watch one real tool run against it, store findings.*

- [x] **Projects:** create a project (name, the stack it is, optional repo path on the host that
      Docker can mount read-only). `/projects`.
- [x] **The target registry.** A target belongs to a project: a base URL, the host and path scope,
      a scan profile (default: safe), and optional notes. Add, edit, remove. This registry is the
      scope control: nothing outside it is ever scanned. `/targets`.
- [x] **A scan** is a pg-boss job over a target. It records the target snapshot, the profile, the
      image set with digests, start and end time, and a status (queued, running, done, failed,
      cancelled). Cancelling stops the containers.
- [x] **Scan steps:** one per tool, each with queued/running/done/failed, a live log, and a
      duration. Shown on the scan page as it runs. **Screens:** Targets, Scans, the scan page.
- [x] **The first real tool wired through the whole pipe:** `httpx`, through the egress proxy.
      Capture the live-host and technology fingerprint, normalise to observations, fingerprint
      them, upsert findings of category `info_leak` and `config`.
- [x] A scan of a target whose base URL redirects off-scope stores no request to the other host.

**Done when:** you register your Next.js app at `localhost:3000` as a target, press Scan, watch the
httpx step run and finish with a log, and see findings stored and listed. Re-running creates a
second scan and the same findings, not duplicates. `docs/completed/PHASE_1_COMPLETE.md`.

---

## Phase 2: Recon and the DAST core
*Goal: crawl the running app and run the dynamic scanners against it. First real vulnerabilities.*

*Shipped 2026-12-15. See `docs/completed/PHASE_2_COMPLETE.md` for the proof, the find list and
what changed from the plan below.*

- [x] **Crawl and map (`katana`):** discover every page, form, parameter and API route reachable
      from the base URL. Store the site map on the scan. The map is what the active scanners are
      pointed at, and what the dashboard shows as "what was tested". *(2026-12-15. Two passes:
      plain HTTP, then a headless browser. Forms are recorded, never submitted.)*
- [x] **OWASP ZAP:** a ZAP container per scan. Import the crawl map. Run the **passive** scan
      always. Run the **active** scan only when the profile is intrusive. Map each alert to an
      observation with its request and response as evidence. *(2026-12-15. Changed from the plan:
      ZAP runs one-shot under its Automation Framework, not as a daemon driven over REST. One
      plan file in, one report out, nothing listening. The OpenAPI import is left out on purpose:
      it would make ZAP send the write methods the specification lists.)*
- [x] **`nuclei`:** the non-intrusive template set by default, the intrusive templates only on the
      intrusive profile. *(2026-12-15. Templates baked into our own image and sorted by request
      method when it is built: Standard runs only templates whose every request is GET, HEAD or
      OPTIONS; Deep adds POST; no profile runs a template that sends PUT, DELETE or PATCH.
      Default-login templates are not shipped at all.)*
- [x] **`testssl.sh`:** the full TLS report. It speaks raw TCP, so the proxy gains a scoped TCP
      relay for it. *(2026-12-15)*
- [x] **`schemathesis`:** when the target has an OpenAPI spec, property-based API testing from it
      (read-only methods on the default profile). *(2026-12-15. GET only on every profile for
      now. Write methods wait for Phase 3, when a scan has an identity and a target built for it.)*
- [x] **An out-of-band listener**, so blind SSRF probes that call back are caught locally and no
      target data goes to a third-party service. *(2026-12-15. SSRF only, local targets only,
      Deep only. XXE probes wait for a request body to put them in: Phase 3.)*
- [x] **The off-scope test:** a crawl is seeded with links to an external host and to another port,
      and the test asserts from the proxy log that every such request was refused. *(2026-12-15.
      It also runs a server on the other port and asserts that nothing ever reached it.)*
- [x] **The known-answer target:** OWASP Juice Shop in Docker, registered as a target. The find
      list goes in the phase document as the first real accuracy number. *(2026-12-15)*
- [x] **Screens:** the Findings explorer (filters, sort, search, on top of the plain list Phase 1
      shipped), the finding page with the status control, the site map. *(2026-12-15)*
- [x] **Runners drop what is not the target's own answer:** every runner filters results through
      `inScope()` and checks the proxy log, as the httpx runner does, because a proxy refusal or a
      proxy 502 looks like a response to the tool. *(2026-12-15)*
- [x] **Added while building: the method rule.** The egress proxy is told which request methods
      the profile may send and refuses the rest: GET, HEAD and OPTIONS unless the profile is
      intrusive, POST as well when it is, never PUT, DELETE or PATCH. Found necessary when the
      first Standard scan was seen, in the proxy log, to send POST and DELETE from nuclei
      templates, and when the browser crawl of Qaphela's own dashboard tried a POST. *(2026-12-15)*

**Done when:** a scan of Juice Shop finds the expected vulnerability classes with evidence, a scan
of your own Next.js app returns a real (hopefully short) list, the off-scope test is green, and no
destructive check ran on the default profile. `docs/completed/PHASE_2_COMPLETE.md`.

---

## Phase 3: Identities, access control and session testing
*Goal: scan behind the login, and prove who can reach and change what. This is the capability that
sets Qaphela apart, so it is built in four parts, each proven before the next starts.*

### 3A. The foundation (built 2026-12-15)
*What was built, and what was and was not proven: `docs/completed/PHASE_3_COMPLETE.md`.*
- [x] **Close two gaps in the egress proxy first.** Found by reading the code on 2026-12-15:
  - *The Host header is not checked against the scope.* The proxy decides on the URL and forwards
    whatever Host header the tool sent. On shared hosting, that could reach a site that was never
    registered. Allow only a registered host or a reserved test name (`.invalid`), and refuse the
    rest.
  - *The method rule cannot be enforced inside TLS.* For an https target the proxy sees only the
    host and port. Add inspection with a certificate authority made for that scan and thrown away
    with it, trusted only by the scan's own containers. Then methods, paths and Host headers are
    held to the profile on https as they are on http. The connection to the target still reports
    its real certificate problems. testssl.sh keeps its raw relay.
  - No scan with an identity runs against an https target until this is in place.
- [x] **A credential vault per target:** one or more scan identities (username and password, a
      bearer token, or a cookie), each with a label ("user A", "user B", "admin"), a role, and a
      tick that it is a dedicated test account. Encrypted at rest, never logged, never in a finding,
      never shown again after saving (Rule 9).
- [x] **Login:** form, JSON or header, with a logged-in check, one re-login when the session drops,
      and a stop after repeated failures so an account is not locked out. The scan never requests
      the logout address with a session it still needs.
- [x] **Recorded exchanges:** store the full request and a redacted response for what the crawl and
      each identity requested. Today only the URL, the method and the parameter names are kept,
      which is not enough to replay. Credentials are replaced by a reference to the identity before
      anything is written. A size limit and a retention limit apply.
- [x] **HAR and Burp import:** recorded traffic a person exports from their browser or from Burp
      seeds the same store. Out-of-scope entries are dropped and credentials are stripped.

### 3B. Reading what is not yours (read-only, built 2026-12-15)
*What was built, what real scans showed and what is not proven: `docs/completed/PHASE_3_COMPLETE.md`.*
- [x] **The route inventory (`lib/engine/routes`)**, moved here from Phase 4: routes read from
      source (the Next.js `app/` and `pages/` trees first, Laravel's route list after, then the pages of a Yii 2 app) as route
      template, methods and source file. It finds the routes the interface never links to. *(Next.js)*
- [x] **The route inventory for Laravel.** *Built and reviewed 2026-12-16. Routes that installed packages
      add are not in it. It was not compared with `artisan route:list` yet.*
- [x] **The access table:** for every route and every identity, what is expected and what happened.
      Qaphela proposes the expected side, a person confirms it, because some sharing is deliberate.
- [x] **The access control engine (`lib/engine/access`, our own).** For an object that belongs to A,
      ask as A, as A again (is the answer stable), as B, as nobody, and for an object that does not
      exist. Confirmed only when A's marker, a value that appears nowhere else, reaches someone who
      should not have it. A `200` alone is never a finding. Covers objects (BOLA, IDOR), functions
      (BFLA) and fields (BOPLA).
- [x] **Identifiers of every kind:** integers, UUIDs, slugs and usernames, in the path, the query or
      a header (a body is open, see below). Predictable ids are reported as something that makes a missing check easier
      to abuse, not as the weakness. No mass enumeration: only ids that belong to the test
      identities are used, plus one that does not exist.
- [x] **Inconsistency checks:** the same resource refused on one route, API version or format and
      given on another, and a function the interface hides from a role that the server still answers.
- [x] **Minimal evidence:** which fields leaked and the marker that proves it. Another person's data
      is not stored: values that are not the marker are masked.
- [x] **Record ownership without a profile text** *(built 2026-12-23)*. Real detail endpoints (a
      payout, a transaction, an order) return record fields without repeating the owner's email or
      organisation name, so a marker never reaches them and the record comparison used to run zero
      checks on them. Ownership is now worked out from the scan: an identifier a list named for one
      account and no other and no visitor, or a parameterised detail that only one account's pages
      linked and that the owner is given while a visitor is refused. The read-only comparison then runs
      on the worked-out owner (as every other account and as a visitor, beside a non-existent control).
      A route whose two accounts' own records read almost the same once numbers are set aside is a
      shared or generic sub-resource, not an ownership signal, and nothing is claimed. These findings
      are medium confidence and not marker-verified. No value of the record is stored: only field names
      and a masked shape.

- [x] **Identifiers in a request body, and reads made with POST.** A signed-in scan sends no POST, so
      this is part of the write step and its rules in 3D. *(Built 2026-12-16.)*
- [x] **Added while building: harder sign-ins.** Two-factor codes from a setup key, and a sign-in by
      hand in a browser window for a CAPTCHA or single sign-on. No CAPTCHA is ever solved.
- [x] **Added while building: signed-in steps before the heavy tools**, and the guard reads what a link
      says, not only its address.

### 3C. Headers, origins and sessions
- [x] **First, a third gap in the egress proxy.** The proxy checked the request line and the Host
      header, but a header, the query or the body can name another method, path or site, and many
      frameworks believe it. One policy (`scanner-images/egress-proxy/routing.ts`) now holds all of
      them to the profile and the scope, on every way HTTP leaves the proxy. *(2026-12-15. What it
      cost in nuclei coverage, and what it does not see: `docs/completed/PHASE_3_COMPLETE.md`.)*
- [x] **A short list of header tests, each with a control request**, not every combination: Host and
      the forwarded headers, the rewrite headers some proxies trust, Origin and Referer, CORS with
      credentials, a missing, malformed or expired token. A difference counts only when it repeats
      and the control does not show it.
- [x] **Cache safety:** every such request carries a unique cache key, so a test can never leave a
      poisoned page for a real visitor.
- [x] **Session checks with our own identities:** does logout end the session on the server, does the
      session id change at login, are the cookie flags and the token's expiry and signature checked.
- [x] Our own checks for security headers, cookie flags and CORS, moved here from Phase 4.
- [x] **Added while building: four limits of the proxy fix, narrowed.** Override names by their shape
      and an application's own, calls inside calls, false client addresses and schemes, and the
      testssl relay. *(3C built 2026-12-16. How it was proven and what it still cannot see, such as
      a signed token that is accepted after its end: `docs/completed/PHASE_3_COMPLETE.md`.)*

### 3D. Changing what is not yours (disposable targets only)
*Agreed on 2026-12-15. In one study of disclosed reports, 84 confirmed as broken object level
authorisation, about 42% were unauthorised changes (arXiv 2605.25865). Read-only tests cannot prove
those.*
*Built, reviewed and committed 2026-12-16, in three slices. What was and was not proven:
`docs/completed/PHASE_3_COMPLETE.md`. The limits that are left are in 3F.*
- [x] **The disposable setting on a target:** off by default, with its own confirmation, checked on
      the server and audited. It says the target holds only test data and can be reset. It is
      separate from Deep: Deep does not turn it on.
- [x] **Write tests touch only canaries:** records Qaphela created in that scan, as one identity,
      each with a marker. Another identity then tries to change or delete that record, and the owner
      reads it back to see whether it changed. The read-back is the proof, not the status code.
- [x] **The proxy enforces it:** POST, PUT, PATCH and DELETE pass only for the scan's write step, only
      to the addresses of that scan's canaries, and only up to a fixed number. Everything else is
      refused as before.
- [x] **Never:** a change to a role, a permission or a password of an existing account, a payment, a
      message to a person, or a record Qaphela did not create. Those are reported as "needs manual
      testing".
- [x] **Clean-up:** canaries are removed at the end, and whatever could not be removed is listed.
- [x] **Password reset and account recovery**, against a throwaway account and a local mailbox only.

**Known-answer targets:** crAPI (Docker), Juice Shop behind its login, and **two copies of the planted
app, one vulnerable and one fixed**. The fixed copy is what measures false positives.

**Done when:** an authenticated scan reaches routes an anonymous one could not; the engine finds the
planted object, function and field cases and the crAPI cases it claims to cover, with the misses
listed; it reports nothing on the fixed copy; a write test is refused by the server and by the proxy
on a target that is not marked disposable; no request in the proxy log touched a record Qaphela did
not create; and no credential is in any log, exchange or finding.
`docs/completed/PHASE_3_COMPLETE.md`.

*Where it stands (2026-12-18): **Phase 3 is complete.** crAPI was run and 5 of its 18 challenges were proven, with
the misses listed. No write test fitted crAPI, so those are proven on our own app only. What stays a limit is in
`docs/completed/PHASE_3_COMPLETE.md`.*

*How the last three items of 3F ended (2026-12-18):*
- *Other frameworks: Yii 2 is read (built 2026-12-18, waiting for review). Symfony, Django, Rails and the rest are not,
  by decision. The scan page says so.*
- *The review of nuclei's templates: the first group is approved, 3,938 templates that only read. The others do not
  run until a person has read them. That is work for a person, as it comes, and no open item of this phase.*
- *Step 7 (UAT): decided against. Rule 7 got its second exception for contained targets only.*

### 3E. The second sign-in step (added 2026-12-16)
*Small, and on its own: 3A to 3D do not wait for it.* *Built and approved 2026-12-18.*
- [x] **Can it be skipped?** For an identity with two-factor codes: after the password and before the
      code, does the session already open a signed-in page, or an address the access table knows? The
      proof is the identity's private text in the answer, with the full sign-in as the control.
- [x] **Does a code work twice**, and does one from an earlier time step still work after a newer one?
- [x] An identity whose role is elevated and that signs in without a second step is listed for a person
      to judge. It is not a finding by itself.
- [x] Both copies of the planted app get the cases. The fixed copy stays silent.

### 3F. Closing the limits of 3D (added 2026-12-16)
*What 3D left open, so that it is not lost. The first item is built for Next.js, Laravel and Yii 2.*
- [x] **The guard goes by English names.** A GET that changes something under a harmless name is still
      opened. Read the source where there is one, read what links say for visitors too, and add words
      from other languages. Without the source this can be narrowed, not closed: say so in the report.
      *Built and reviewed 2026-12-16: link labels for visitors, words from other languages, the
      wording in the report, and the source of Next.js apps. Built and reviewed 2026-12-16: the source of
      Laravel apps. Built 2026-12-18, waiting for review: the source of Yii 2 apps, where a parameter names
      the page (`/index.php?r=order/view`), so the proxy's guard reads that parameter too. Other frameworks are
      not read, by decision of 2026-12-18, and the scan page says so.*
- [x] **What the source reader does not see yet:** a change made in middleware, in a layout, through a
      rewrite, in a package, or more than five calls deep.
      *Built and reviewed 2026-12-16: middleware, layouts, rewrites, the repository's own packages, and
      calls of any depth.* *Built and approved 2026-12-17.* Installed packages, for Next.js and Laravel: their code is followed from
      the call in the app. Frameworks, database clients, mail, payment and sign-in libraries still go by the names
      of what is called in them. The scan page names the packages that could not be followed.
- [x] **The two writes it lets through**, a new line in a log and an update of a session: list them on the
      scan page, so that nobody has to guess what was let through.
      *Built and reviewed 2026-12-16.*
- [x] **Where it refuses too much**, such as a page that counts its views: a person can allow a route that
      the source reader refuses, by name and with a reason, and it is audited. Never one that deletes, pays,
      sends a message or changes another system (Rule 7).
      *Built and reviewed 2026-12-16.*
- [x] **Scanner probes that the guard holds back**, about 50 of nuclei's on one Deep scan. Find the ones
      that are false alarms. The guard is not loosened to win coverage.
      *Built and reviewed 2026-12-17: five kinds of harmless probe are let through by their exact address,
      a template that the guard would cut in half is not run at all, and templates that nuclei dropped or could
      not send without saying so now run.*
- [x] **Scanner probes that write (found 2026-12-17, decided 2026-12-17, steps 1 to 6 built, step 7 decided against 2026-12-18).** Hundreds of
      nuclei's templates show signs of uploading a file, making an account or changing something on a target
      that has the flaw. Some do it with a GET. What was decided, and what is built: "Scanner probes that
      change something" below. 14 raw templates with a POST stay held back until they are reviewed.
- [x] **Recovery:** more than 10 wrong codes, and a token lifetime longer than 60 minutes without
      keeping the scan worker waiting.
      *Built and approved 2026-12-17.* From 10 to 100 wrong codes, as a person sets it. A lifetime up to a week: one scan
      leaves an unused token in the test mailbox, and the first scan after the lifetime tries it.
- [x] **Write tests:** file uploads, objects and lists inside a JSON body, and ids in the query string.
      *Built and approved 2026-12-17.* Only the request that makes the record can send a file: a small text, PNG or PDF of our own.

#### Scanner probes that change something (design approved 2026-12-17)
*The aim: keep what the templates can find, and never change a system by surprise. A template is kept and
held, not thrown away, and it runs only under controls that fit what it does.*

**Where it stands**

| | |
|---|---|
| **Exists** | Templates sorted by request method. The guard and the list of templates it would cut in half. Write tests and their canaries (3D), with the disposable setting for this computer and private addresses. The quarantine (step 1). The classes, the policy and the review (step 2). The ledger (step 3). Verified containment and the confirmation (step 4). The step and the port for additive templates (step 5). The same for state-modifying ones (step 6). |
| **Assessed, not built** | A count by keywords, which is wrong in both directions: 325 of the 2,461 POST templates that Deep can run show signs of writing, 233 of them by an upload. nuclei's tag `intrusive` is missing on 79 of the 325. |
| **Decided against** | Step 7 (2026-12-18). No test changes a UAT system. |
| **Reviewed** | One group, approved 2026-12-17 by Patricio as read-only: 3,938 templates that ask for a fixed address, 1,273 of them on Standard. They run. |
| **Blocked or waiting for review** | Everything else, 6,350 templates. Three groups are proposed as only reading and not approved: 251 that put a fixed value in the query, 281 that look for a text of their own in the answer, and 198 that read a file. 5,600 are to be read one by one, 660 of them on Standard. The twenty in quarantine, and the 14 raw templates with a POST, are held apart from that. No template is reviewed as additive or as state-modifying, so the step of 5 and 6 has nothing to run yet. |

**The steps**
- [x] **1. Quarantine.** Twenty templates that send only GET and still write or delete something no longer run on
      Standard or Deep. They stay in the image, unchanged, with their hash, what they do and why they are held
      (`lib/runners/nuclei-quarantine.ts`). One of them, CVE-2019-7256, ran on Standard. They are kept so that each
      can be reviewed by itself, and a suitable one offered in the controlled change step. None is classified
      yet, and not all of them will become runnable. *(Built and approved 2026-12-17.)*
- [x] **2. Classes and the policy.** The four classes, the reviewed manifest, the stale check, `templatePolicy()`,
      and no unreviewed template on Standard or Deep. Nothing that changes a target runs yet.
      *(Built and approved 2026-12-17. Until a person approved the first group, nuclei ran nothing. Since
      2026-12-17 it runs the 3,938 templates of that group, and the scan says how many of the profile did not run.)*
      - **Proposals** (`nuclei-proposals.ts`, `nuclei-proposed.json`): rules that look for proof of reading. What they
        do not fully understand gets no proposal, with the reason. They know nothing of the quarantine, and none of
        the twenty passes them. No scan reads the proposals.
      - **Decisions** (`nuclei-reviewed.json`): made by a person with `npm run nuclei:review`, for a group that was
        read or for one template. Each holds the hash of the file. Decided twice counts as not decided.
      - **The stale check** runs with every build of the images. The container also checks every hash itself in the
        moment before nuclei starts, and when one differs nothing is sent.
      - **The proxy** lets only those methods through that the approved templates have. It does not know which template
        a request belongs to. Only the change port of step 5 does.
      - **5,600 templates are to be read one by one,** 660 of them on Standard. Most on Deep send POST. Until then the
        scan does not look for what they find, and says how many there are.
- [x] **3. The ledger,** save before send, and crash recovery. The write tests and the account recovery of 3D are
      moved onto it. *(Built and approved 2026-12-17.)*
      - **The gate** (`hold.ts` in the proxy) holds each request at the last point before the target, until the worker
        says that its row is committed (`lib/writes/changes.ts`). No answer within 15 seconds, a "no", a worker that was
        silent for 20 seconds, or no ledger: it is not sent. The proxy never sends one of these twice.
      - **Covered:** every request of the write tests that is no GET, reads by POST included, and every POST of the
        account recovery, its sign-ins included. Of those bodies only the field names and the account are kept.
      - **Added after that** *(built and approved 2026-12-17)*: every request of a scanner that is not GET, HEAD or
        OPTIONS, and every sign-in and sign-out that the proxy sends for an identity, also from "Check sign-in". So every
        scan has a ledger now. Those of scanners are saved many at a time, and each still waits for its own commit.
      - **What is kept of those:** of a sign-in only the names of its fields. Of a scanner's request the address and the
        start of the body, with the values masked that have the name of a secret.
      - **A lost one of those stops nothing.** It is unresolved like any other and the scan page counts it, but it does not
        block the next change and nobody has to settle it. Nobody could say where to look, and on Deep some are always
        lost. This is an exception to the rule below, for `scan` and `login` only (`SETTLED_BY_PERSON`).
      - **Not covered:** a GET that changes something, because the ledger goes by the method (the guard and the template
        reviews are there for that). A sign-in by hand in a person's own browser. What testssl sends through the raw TLS
        relay, which the proxy cannot read.
      - **What an answer says** is kept apart from what a second request showed. After a change or a delete the owner
        reads the record once more, so a scan sends a few more reads than before.
      - **One more state, "Not sent",** for what was held back or never had a connection.
      - **An unresolved change** stops the write tests and the recovery check on that target, and on any other target
        with the same address. Cleaning up its own records goes on.
      - **History:** the database refuses to change or delete it. Rows hold a copy of the target's name and address and
        no reference to it. Test records from before, and not known to be gone, were taken over.
      - **"Check again"** is one look at a record with a known address. It deletes nothing.
- [x] **4. Verified containment** and the confirmation for one scan. *(Built and approved 2026-12-17.)*
      - **The check** (`lib/containment/`): "Check containment" on the page of a target, done by the worker. Docker's
        own facts first, then tries from inside every container of the group to reach the internet, this computer and the
        gateway. The same tries are made from outside as a control. Where those fail too, the result proves nothing and
        counts as not verified, so a computer without internet cannot verify.
      - **An internal network is not enough.** Measured: from a plain `internal` network a container still reaches this
        computer at the gateway. So the network also needs `com.docker.network.bridge.gateway_mode_ipv4: isolated`
        (Docker 28 or newer). The target's page shows the compose lines.
      - **The base URL is the name of the container** and its inner port, such as `http://shop-test:3000`, because nothing
        is published there. The proxy joins that network and no other with a way out, goes to the address that Docker gives,
        never looks the name up elsewhere, and takes no connection from the target's side.
      - **The confirmation** is asked at each "Scan" of a target with confirmed recipes or a recovery check. "Scan without
        them" scans and only reads.
      - **Checked again** by the worker before the scan, before the write step, before each further recipe and before the
        account recovery. Records that a scan made itself are still cleaned up after a check fails.
      - **The write tests and the account recovery of 3D now need all of this.** They no longer run on an application at
        `localhost`. What they may do is as before.
      - **Found on the way, with crAPI in such a network:** httpx and katana send nothing for an address without a dot and
        without a port (`http://shop-test/`), and do not say so. They are now given the port (`lib/runners/address.ts`). And
        plain HTTP to a container is no finding, as for `localhost`.
      - **Limits:** a browser on this computer cannot open such an application, so sign-in by hand does not work for it. The
        out-of-band step is skipped there. The check looks at moments, not all the time: a way out that opens and closes
        between two checks is not seen.
- [x] **5. Additive templates** on a verified contained target, in a step and on a proxy port of their own.
      *(Built and approved 2026-12-17. **No template is reviewed as additive, so it runs nothing yet.** The tests
      make their reviews in memory.)*
      - **What can run:** a template that a person reviewed as additive, with a word on what it leaves. One in quarantine can
        be decided that way too, but never as read-only. It stays in quarantine for every other step.
      - **The confirmation of step 4** names each template, who reviewed it and what it leaves. The yes is bound to the hash of
        each file. A review that is changed or taken back while the scan waits ends it.
      - **The step** (`lib/scan/tools/change-templates.ts`) is the last of the scan. One template at a time, three minutes at
        most. Before each, the containment is checked again and nothing on the target may be unresolved.
      - **The change port** is open only while one approved template runs. So each request belongs to that template, and is in
        the ledger before it is sent, a GET as well. POST only where the reviewed template has one. Nothing is sent twice.
      - **What it leaves is never removed by Qaphela.** After a match one entry needs a person, with what to look for. No
        match is not called proof that nothing was made.
      - **Found on the way:** in about one run of a hundred nuclei rolled a random file name again between writing the file and
        reading it. The file was there, and nuclei reported no match. It concerns two of the twenty, `raisecom-rce` and
        CVE-2026-39808. Their file name is now chosen by Qaphela, once for each run. The template files are unchanged.
      - **Limits:** the same can happen in the ordinary nuclei step to a reviewed template of that form. There it can miss a
        finding, and was not looked into. A way out that opens while a template runs stops the next one, not that one.
- [x] **6. State-modifying templates** on a verified contained target. *(Built and approved 2026-12-17. **No template is
      reviewed as state-modifying, so it runs nothing yet.** The tests make their reviews in memory.)*
      - **What can run:** a template that a person reviewed as state-modifying, with a word on what it changes or deletes
        (`--leaves`). On a verified contained target only. The mark for UAT does nothing for this class.
      - **The same step, port and controls as in 5.** One template at a time, in the order of their files, additive or not.
      - **The confirmation** shows them apart and first: what each does, what it changes or deletes, and that Qaphela does not
        revert it. The yes is bound to the class as well, so one approved as additive does not run as state-modifying.
      - **After a match or a lost answer** one entry asks a person to put back what was there. Qaphela does not know what that
        was and keeps no copy of it.
      - **A template that lost an answer sends nothing more.** The ledger refuses its later requests. Until this step only the
        next template was stopped, so one with several requests went on. It holds for additive ones too.
      - **Limits:** as in 5. A way out that opens while a template runs stops the next one, not that one. And a deletion whose
        proof did not match is not put before a person: the step only says that no match is not proof.
- **7. UAT: decided against, 2026-12-18.** It was to run the few templates that a reviewer marked as fit for UAT, with
      a warning. It is not built. Rule 7 in `TO_START_EVERY_SESSION.md` got a second exception for contained targets
      only, so a system that somebody calls staging or UAT is only read. `templatePolicy()` blocks it, and the mark
      `--uat` of a review permits nothing.

**There can be more GET templates that write:** these twenty were found by patterns and then read. Only step 2 closes
this, because there nothing runs that was not reviewed.

**Classes.** The whole template counts: methods, paths, bodies, headers, payloads, flows and chained requests.

| Class | Meaning |
|---|---|
| Read-only | Every request was reviewed and shown to read without changing the target |
| Additive | Makes something new that can be identified, and changes nothing that is there |
| State-modifying | Changes or deletes what is there, or has effects that cannot be bounded |
| Never | Messages to people, password resets, payments, using up resources, opening a shell, and the like. Blocked everywhere. A safer way to find the same flaw is looked for |

- What is unknown, not reviewed, changed or stale is blocked. No warning sign is not proof of reading.
- Rules propose, a person decides. The proposals and the reviewed manifest are two files.
- A decision holds the id, the path, the SHA-256, the class, the reason, the reviewer, the date, and what the
  template leaves behind. Another hash ends it, and a check at build time finds it.
- A template that cleans up after itself is not read-only for that. Its clean-up can fail.

**Who may run what.** One pure function, `templatePolicy()`, asked when a scan is queued, by the worker and for what
the proxy enforces. Deep does not turn changes on.

| Target | Read-only | Additive | State-modifying |
|---|---|---|---|
| Public | By profile | Blocked | Blocked |
| Remote staging or UAT, so named by the operator | By profile | Blocked (step 7 was decided against, 2026-12-18) | Blocked |
| Private network, containment not verified | By profile | Blocked | Blocked |
| This computer, containment not verified | By profile | Blocked | Blocked |
| Contained Docker target, verified | By profile | Explicit approval | Explicit approval |

A target that nobody named as staging or UAT goes by the other rows. Never templates are blocked everywhere.

**UAT** *(decided against 2026-12-18: nothing below is built, and UAT is only read. Kept as what was designed.)*
(Decided 2026-12-17; before that it was to stay read-only.) Qaphela cannot check that such a system is separate
from production, and a tick does not prove it. So what may run there is kept small instead:
- Only an additive template that a reviewer also marked as fit for UAT, for its exact hash. It writes a harmless text
  of its own to one known place, under a random name long enough not to meet a file that is there, and runs no
  program that it left. Nothing with data of the target in it, nothing that deletes or overwrites, no shell.
- Naming a target as UAT is what the operator says. It is a setting of its own, off by default and audited, and
  it permits nothing by itself. The disposable setting does not stand in for it.
- The approval is for one scan, with three statements ticked and the host typed. It is bound to the address, the scope
  and the template list, ends when one of them changes or after 30 minutes in the queue, and is audited.
- The ledger, save before send and the block after an unresolved change hold here as everywhere.
- First to be reviewed for it: CVE-2026-4631, CVE-2026-39808, CVE-2026-13001 and `raisecom-rce`. None is approved.

An unresolved change blocks the next change step on that target. It does not block scanning that only reads. The one
exception is in step 3: an ordinary scanner request on Deep and a sign-in. The templates of steps 5 and 6 are not excepted.

**Disposable is what a person says. Contained is what Qaphela checked.** A local address, a private address or the
disposable setting is never proof: an application on this computer can be connected to a production database.
- Contained means: the operator names the container, and Docker confirms that the scan address leads to it; it and
  every container that shares a network with it are on internal networks only; no host networking, privileged mode,
  Docker socket, writable host mount, or volume shared outside the group; and probes confirm that it cannot
  reach the internet, the host or the gateway.
- Checked before the step and before each template. If anything changed, it stops.
- Whether a volume holds a copy of production data cannot be told. The operator is asked.
- The confirmation for a contained target is for one scan and never ticked beforehand. It is bound to the address, the scope, the container,
  the template list and the result of the check, ends when one of them changes or after 30 minutes in the queue, and
  is audited. It never replaces the check.

**The write tests of 3D are not let off.** A private address or the disposable setting must not lead around these
rules. Since steps 3 and 4 they are judged against the same containment, confirmation and ledger, and run on their
own canaries only. What they may do is not widened.

**The ledger.** Every change-capable request that the target receives has a saved entry. The proxy does not send one
until the worker says that its entry is committed.
- *Attempted* (saved before sending, may have arrived), *response received* (says nothing about a change), *effect
  verified* and *no effect verified* (by an independent request), *unresolved* (cannot be established).
- Clean-up is its own state: pending, removal independently checked, manual recovery required, removal reported by the
  operator. What an operator reports is never shown as checked by Qaphela.
- History is only added to. It stays when the target is deleted, with a copy of the target's name and address.
- If saving fails, nothing is sent. If the worker is gone, no further change is taken. A lost answer is unresolved and
  is never tried again by itself. Cancelling stops new approvals and settles what is under way. After a restart the
  ledger is settled from the database, also without Docker.
- Automatic recovery starts switched off for scanner templates. Switching one on needs a reviewed, exact undo for
  that hash, a look at the artefact before, and proof afterwards that it is gone.

**The proxy** goes by the approved hash and the exact manifest. Methods, tags and words in a payload are a second line
and never the proof. No traffic goes around it, and a protocol it cannot control stays off.

### 3G. Optional roles (decided 2026-12-16)
*Built and reviewed 2026-12-16.*
- [x] **Scanning without identities** works already: the signed-in steps are not planned. A test states it as
      a rule, so that it stays that way.
- [x] **The role is optional** when an identity is added or edited. Without one the sign-in and all checks
      with private texts run as usual.
- [x] **Without a role, no false alarm.** An account that may be an administrator's and reads a user's record
      is "Needs a decision", and no finding, until a person confirms the role.
- [x] **The likely role is shown with its evidence**, such as what the profile answer or the token says. It is
      a hint for a person to confirm, never proof and never a finding.
- [x] **What this account reached**, beside the role. Not called "permissions": a scan shows only what an
      account could open, and changes are tried only on a disposable target.
- [x] **A given role is the baseline.** Where the access does not fit it, the access table asks once and keeps
      the answer. A later scan that breaks that decision is a finding. A name such as "manager" is not.
- [x] **The identity form asks for what proves the most:** two accounts with the same role, each with a
      private text.

Later, once more addresses are known: a full map of what each role may do.

**Order of what is left in Phase 3** (decided 2026-12-16): the guard (first item of 3F), 3G, the route
inventory for Laravel, the other items of 3F, then 3E.

---

## Phase 4: The SAST, dependency, secret and config layer
*Built in two parts. 4A comes straight after Phase 3, 4B after Phase 5.*

*Goal: read the source and the dependencies for the same bugs at their origin.*

### 4A. Known vulnerabilities, secrets and exposed files (before Phase 5)
- [x] **Local names:** a target such as `https://shop.test` that this computer's hosts file sends to a
      loopback address. Today only `localhost` is sent on to the Docker host, so such a target cannot be
      scanned. The worker reads the hosts file when the scan starts, and never asks DNS, accepts only a
      loopback address, and pins it for that scan. If the file says anything else, the scan is refused.
      Whether such a target may be marked disposable is decided separately, with its own test for a name
      that changes. *(Built and reviewed 2026-12-16. Such a target cannot be disposable yet.)*
- [x] **Dependencies:** `trivy` and `osv-scanner` over the repo and its lockfiles. Each vulnerable
      package is an observation of category `deps` with the package, the version, the fixed
      version and the advisory id. Trivy also checks Dockerfiles and infrastructure config.
      *(Built and approved 2026-12-18. Both run on Standard and Deep, on a project with a source folder,
      in a container without a network. The databases of advisories are public, and are fetched once a day by
      another container that is given nothing of the project. One advisory for one package is one finding,
      whichever of the two saw it. See `docs/completed/PHASE_4_COMPLETE.md`.)*
- [x] **Known to be exploited:** the CISA KEV list, from a cached public feed. A package or product on it
      is listed first and says why. (EPSS and the rest of the risk scoring stay in Phase 5.)
      *(Built and approved 2026-12-18. A finding whose CVE number is in the catalogue is listed first and
      has a panel that says why, in CISA's words. No severity changes. The CVE numbers come from Trivy,
      OSV-Scanner, nuclei, testssl.sh and ZAP. Migration 0013. A fetch that fails does not give an old OSV
      database a new day.)*
      *(Changed in Phase 5, 2026-12-19: such a finding is now also rated at least High. See risk scoring.)*
- [x] **SBOM:** `syft` writes a CycloneDX SBOM per scan, stored, so a newly published advisory can
      be checked against old scans without rescanning.
      *(Built and approved 2026-12-18. A step lists the packages of the source without a network, and
      the list is stored with the scan and can be saved from the scan's page. Migration 0014.
      **Not built: checking a stored list again.** Nothing reads a stored list yet, so an old scan is not
      compared with a new advisory. That needs its own design: see `docs/completed/PHASE_4_COMPLETE.md`.)*
- [x] **Import-level reachability:** for each vulnerable package, record whether the source
      actually imports it. An unimported package is marked and ranked lower, never hidden.
      *(Built and approved 2026-12-18. For npm and Composer packages. A finding says which files import
      the package, or that none does. One that is not imported is listed after the others of its severity, with
      a mark. No severity changes. Where it cannot be told, nothing is said. Migration 0015.)*
- [x] **Secrets:** `gitleaks` over the repo and its history. Category `secrets`, with the match
      **redacted** in the evidence (never store the live secret, Rule 9). The same rules read the
      scripts the target sends to a browser, where a payment provider's secret key must never be.
      Qaphela never tries a key it finds.
      *(Built and approved 2026-12-18. Two steps. gitleaks hides every value before it reports, so
      Qaphela never has one. A finding names the kind of secret, the file, the line and the commit. The
      scripts are fetched through the proxy inside the container. Stored answers of the target now also
      mask keys by their form. No migration.)*
- [x] **Our own config checks (`lib/runners/config`):** exposed `.git`, exposed `.env`, directory
      listing, verbose error pages, source maps in production. These run against the live target.
      (Security headers, cookie flags and CORS moved to Phase 3C.)
      *(Built and approved 2026-12-18. One step on Standard and Deep, reads only, as a visitor. An
      answer counts only when it has the form of the thing itself. Of a file of settings only the names are
      kept. Proven on a careless and a fixed copy of one site. No migration, no new image.)*
      *(Changed and approved 2026-12-19: a server that refuses `.git/HEAD` is asked for `.git/config` too,
      because some servers hide one file of the folder and not the next. Of the configuration nothing is kept: it
      can hold the address of the repository with a password in it.)*
- [x] **Unauthenticated data exposure** *(added 2026-12-17)*:
      pages, API answers and files that show personal, financial, credential or internal information to a visitor
      who is not signed in.
      - Read-only, and strictly inside the authorised scope.
      - As little data as possible, and no mass enumeration. Fixtures use made-up data.
      - Evidence is redacted, and a complete sensitive record is never kept.
      - That something is public is not a finding by itself. First comes whether it is meant to be.
      - Proven on a vulnerable and a fixed copy.

      *(Built and approved 2026-12-18. One step on Standard and Deep. It asks again, as a visitor, for one
      address of each route that answered a visitor in the crawl, 60 at most, and guesses none. It counts the
      kinds of values and keeps the names of the fields, never a value. A credential counts at once, anything
      else from three different values on, or one record that says three things about a person. Whether a
      visitor is meant to have it is the decision in the access table: "allow" means no finding, and until
      somebody decides the finding has low confidence. Besides the step: no finding, no line of a tool's
      output and no stored answer of any scan keeps such a value any more. Proven on an open and a fixed copy
      of one site with made-up people. No migration, no new image.)*

### 4B. Our own source rules (after Phase 5)
- [x] **Opengrep with our own rules** for JS, TS and PHP against the mounted repo. Each result is an
      observation with the file, the line and the code snippet as evidence. Semgrep's own rulepacks
      are left out: their licence allows internal use only, not offering them as a service, which
      Part B would do. Any third-party rule needs its licence checked and recorded.
      *(Built and approved 2026-12-20. Opengrep 2.1.0 by checksum, in an image of our own, with
      fourteen rules of our own: a value from a request that is run, opened, shown or sent on, in
      JavaScript, TypeScript and PHP. A finding says what the code does, with medium confidence, and
      never that it can be used. The planted source has every mistake once and the safe way beside it:
      14 found, nothing in the safe files. `docs/completed/PHASE_4_COMPLETE.md`.)*
- [x] **Correlation through the route inventory** (the inventory itself is built in Phase 3B): a
      SAST observation in a file that serves a route, and a DAST observation on that route in a
      matching category, are linked as one finding with both evidences and a higher confidence.
      *(Built and approved 2026-12-20. A pair is joined when the file of the source finding
      serves a route, the address of the other finding belongs to that route, and both name the same
      CWE. The same CWE and not the category: two tools file one CWE under two categories. The finding
      of the running target stays in front, the source finding is shown under it with its code, and
      the pair reads as High confidence, worked out when it is read. Only where the inventory knows
      the file of a route. `docs/completed/PHASE_4_COMPLETE.md`.)*
- [x] **A deliberately vulnerable repo** (a small checked-in app with known planted SAST bugs and a
      planted leaked key in history) is the known-answer target: the scan must find each.
      *(Built and approved 2026-12-20. One source folder with the planted packages, the planted
      mistakes of the source rules, the source of the small shop and a key that only the history holds.
      It is written out by a fixture and is no folder of this repository: a vulnerable lockfile here
      would be reported by every tool, and a history cannot lie inside a history. One Deep scan finds
      each answer. The scan page now says to how many routes of the source a request went, and lists
      the others. `docs/completed/PHASE_4_COMPLETE.md`.)*

**Done when:** scanning the planted repo finds every planted SAST bug, every vulnerable dependency
and the leaked key (redacted), a known SAST-plus-DAST pair is one finding with both evidences, and
the scan page shows routes in source against routes tested. `docs/completed/PHASE_4_COMPLETE.md`.

---

## Phase 5: Verification, attack paths and risk scoring
*Goal: turn many tools' overlapping noise into one clean, proven, ranked list, and show how the
findings connect. Built after Phase 4A.*

**Where Phase 5 stands (2026-12-20): closed.** Every item is built and approved, and every box below is ticked.
What an item leaves out on purpose is said in the item. What was moved out of the phase is listed once, under
"Left for later" at the end of the phase. `docs/completed/PHASE_5_COMPLETE.md` has a section for every part.

| Item | State |
|---|---|
| Cross-tool de-duplication | Done, approved 2026-12-18 |
| Risk scoring | Done, approved 2026-12-19 |
| The diff and the Dashboard | Done, with its limits, approved 2026-12-19. A scan keeps its counts, so the trend is history (approved 2026-12-19) |
| The verification stage | Done, approved 2026-12-20. The stage, a second fetch for files, a browser for a script in the address, how a page shows the text of a record that the scan made, and a second method for SQL injection by two conditions of our own, on Deep. Our own conditions and our own browser check stand where the first plan named `sqlmap` and `dalfox`: both were weighed and left out, and that was approved. A browser for ZAP's stored-script rule 40014 was left out too. Known limit, under "Left for later": a parameter inside `LIKE '%...%'` |
| Attack paths | Done, approved 2026-12-20. Six kinds of thing: the identifier of a record, a script in a page, a session in a cookie, being signed in, the source where a .git folder is handed out, and an address that only a specification names. A link that is not proven is tested by the verification stage where a test that only reads exists. Moved to "Left for later": a reachable address inside a network, more of what nuclei reports, a secret that opens something |
| Send less | Done, built 2026-12-19 and approved 2026-12-20: on Standard, nuclei's templates about five products run only where the scan saw a sign of the product, and every scan has a request budget that the egress proxy holds it to. Moved to "Left for later": the same choice for more products, and for Deep |
| Impact on the finding page | Done, approved 2026-12-20: the page says how a finding was found, how its kind can be abused, how to see it again safely and how to check a fix, a person labels the routes that matter, to which findings are traced, and the list of findings shows the labels, with a filter. Moved to Phase 9: the labels in a report |
| Retest | Done. Approved 2026-12-19 and 2026-12-20: a retest of a finding of every step that reads, signed in where the finding was seen signed in. Built 2026-12-20, under the approval of that day to close the phase with it: a retest of the three steps that change the target, which asks for a person's yes for that one retest and is held to every rule of a scan that changes the target |
| API documentation pages | Done, built and approved 2026-12-20: the specification is read out of a page that shows an API, from a script of the page or a link it names. Moved to "Left for later": a specification that a script builds at run time |
| A run on the real targets | Done, approved 2026-12-20: crAPI (Standard, signed in), Juice Shop (Deep, signed in) and the local copy of Callpay (Standard, signed out). The link through being signed in stands on crAPI, the specification of Juice Shop is found in its page, and Callpay shows nothing of this phase until a scan signs in. `docs/completed/PHASE_5_COMPLETE.md` |
| One normaliser per tool (the gaps) | Done, built and approved 2026-12-20: what the stored scans showed for testssl and ZAP. The identity of a finding did not move |

- [x] **One normaliser per tool**, each with a fixture of real output and a test. Pure
      `lib/engine/` code. (Each normaliser lands with its tool; this phase closes the gaps.)
      *(Built 2026-12-20, approved 2026-12-20. The stored scans were read for what a normaliser said badly.
      testssl: the second certificate of a server and the certificates of its chain get the titles and fix
      texts of their checks, and a date in a title no longer changes it every day. ZAP: eight CWEs are shown
      under a better category by a second table, `SHOWN_AS`, that the fingerprint never reads. No fingerprint
      changed. Left on purpose: no CWE is invented where a tool names none.
      `docs/completed/PHASE_5_COMPLETE.md`.)*
- [x] **Cross-tool de-duplication** (carried from Phase 2): ZAP and nuclei both report the exposed
      `.git/config`, the missing headers and the cookie flags, as separate findings today. Link
      them as one finding with both evidences.
      *(Built and approved 2026-12-18. A table that a person wrote says which rules of which tools are
      one weakness (`lib/engine/same-weakness.ts`): the three cookie flags, Strict-Transport-Security, the
      version in the Server header, the `.git` folder, a file of settings, a folder that lists its files. After
      every scan the findings of the target are compared by it. Where two are the same weakness on the same
      server, one stands behind the other: our own check before ZAP, ZAP before httpx and testssl, those before
      nuclei. The list, the counts and the scan's page show the weakness once, and the page of the finding in
      front shows what each other tool said, with its severity and its evidence. No finding is removed or
      changed, and no severity moves. Not joined: nuclei's one finding of all missing headers, which names more
      headers than any other finding covers, and anything whose rule is not in the table.
      `docs/completed/PHASE_5_COMPLETE.md`.)*
- [x] **Send less** (carried from Phase 2): choose nuclei templates by the technologies httpx and
      the crawl detected, so an Express app is not asked for four thousand other products' paths.
      A Standard scan sent about 7,000 requests when Phase 2 shipped, and that was enough to
      exhaust a target that leaks memory per request (Juice Shop). Add a per-target request
      budget beside it. *(First step done 2026-12-15: the product panel and technology
      fingerprints moved from Standard to Deep, about 5,700 requests now.)*
      - *(Built 2026-12-19, approved 2026-12-20. **Templates by technology, on Standard only:** a
        table that a person wrote names five products that cannot easily hide (WordPress, Drupal,
        Joomla, Adobe Experience Manager, SharePoint), each with the signs by which a scan knows it:
        a technology httpx named, a header of the answer, an address the crawl came to. A template
        about one of them runs only when a sign was seen. That is 101 of the 1,273 reviewed
        templates of Standard, about 183 of nuclei's 1,544 requests there. Everything else always
        runs: a template about no product of the table, every template of a flaw that is known to
        be exploited, and every template on Deep. Spring Boot, Laravel and Symfony are left out of
        the table on purpose, because an API built on one of them shows nothing by which to know it.
        The log of the step names what did not run and why, and the comparison of scans reads a
        place that was not asked as "not looked at" (`lib/runners/nuclei-technology.ts`,
        `lib/runners/nuclei-families.ts` written by `npm run nuclei:families`).*
      - ***The request budget:** the egress proxy counts what a scan sends to its target, all steps
        and identities together, and refuses the one over the limit and every one after it. The
        step that was running ends with what it has, the later steps that send to the target do
        not run and say why, and the scan ends as done with a note on its page. Not counted and
        never refused: signing in, and reading back or removing a test record, so a scan can
        always tidy up. Making or changing a test record counts. The limit is 2,000 requests on
        Recon, 12,000 on Standard and 40,000 on Deep, above the most a stored scan of each profile
        had sent (1,010, 8,168 and 24,533), and a target can be given its own
        (`lib/scan/budget.ts`, `createBudget()` in `scanner-images/egress-proxy/proxy.ts`).
        Egress proxy 0.23.0, migration 0021.)*
- [x] **API documentation pages:** read the specification out of a Swagger UI page, not only from a
      specification file. *(Found on Juice Shop, 2026-12-15: its `/api-docs` holds one in a script,
      and the API test was skipped.)*
      *(Built 2026-12-20, approved 2026-12-20. The step reads the page as text, with up to four of its set-up
      scripts and the links it names (`lib/engine/api-docs.ts`). JSON only, links in scope only, the base on
      the registered origin only. A specification out of a page reaches schemathesis as a read-only file. The
      old probe took a script for a specification, which is repaired. Not built: a specification that a script
      builds at run time, which needs a browser: moved to "Left for later". Run on Juice Shop on 2026-12-20: the
      specification is found in its `/api-docs/` page.)*
- [x] **The verification stage:** before a candidate is called confirmed, an independent method
      re-tests it. Reflected and stored XSS: a headless browser loads the page and checks that a
      harmless marker ran. SQL injection on the intrusive profile: two conditions of our own, one
      always true and one never true, detection only, no data read. Exposed files:
      a second fetch and a content check.
      *(The first plan named `dalfox` for the payload and `sqlmap` for the injection. Both were weighed
      and left out, which was approved 2026-12-20, and the line above was changed to what was built.)* The result sets `verification` to verified or refuted,
      and the verifier's own evidence is stored as an observation.
      *(First part built 2026-12-18 and approved 2026-12-19: the stage itself, a second fetch for files, and a
      browser for a script in the address. One step, last on Standard and Deep (`lib/engine/verify.ts`). A
      file that a scanner said is handed out is fetched again and judged by its form: a git configuration,
      a file of settings, an OpenAPI specification, Prometheus metrics. A page that ZAP said reflects a script
      is loaded, on Deep only, in the Chromium of the pinned crawler image, with ZAP's `alert(1)` changed
      into a mark that only a script that ran can leave. Verified, refuted, or "could not tell", which is
      never called refuted. A refuted finding stays in the list with its severity. Not built yet: stored
      XSS, `dalfox`, and SQL injection with `sqlmap`. `docs/completed/PHASE_5_COMPLETE.md`.)*
      *(Third part built 2026-12-20, approved 2026-12-20: SQL injection, on Deep, as a visitor, by GET. The
      parameter is asked with a condition that is always true and one that is never true, twice each. Verified
      when the first leaves the page as it was and the second changes it. Never refuted. Nothing is read from a
      table. **Weighed and left out, which was approved 2026-12-20: `sqlmap` and `dalfox`.** Two constants answer the
      question with a handful of requests and no new image, and the browser check has its payload already.)*
      *(Second part built 2026-12-19, approved 2026-12-20: stored XSS, by another road than the one above.*
      - *Weighed and left out: a browser for ZAP's rule 40014, "Cross Site Scripting (Persistent)". Two
        reasons. The active scan sends GET requests only (Rule 7), and a real application stores what a form
        sends with POST. So the rule can only ever find a GET address that stores its query, and a browser
        behind it would confirm a kind of flaw that is rare, and say nothing of the common one. And what the
        rule stores is ZAP's own script, which calls `alert`: a dialog that blocks, and a browser without a
        window waits at it until the time runs out. On a page that shows what other requests stored, nobody
        can change that call into a mark, as is done for a script in the address.*
      - *Built instead: a canary write test. A confirmed write recipe can name a page that shows the text
        of its record (`view` of a `WriteRecipe`). The write step then makes one more record of its own,
        on a target that is disposable, verified contained and approved for this scan, as every write
        test is. The text of that record is its marker, `qaphela-` and 24 hex digits, and one element with a
        mark: a script that multiplies two numbers made from the marker and writes the product to one
        attribute of the page. No `alert`, no dialog, no request, nothing that waits for a person. Its
        owner loads the page in the Chromium of the pinned crawler image, in a container whose only way
        out is the owner's port of the egress proxy, which only reads on every profile. The product on the
        page: the page built the text into itself as HTML and the script ran, a finding, High, verified, with
        what was sent, what the server answered and what the browser showed. The text shown as text, or as
        HTML with the script taken out: no finding. The script in the page and not run, or the text not on
        the page: "not known", never a finding and never "held". The record is planned before it is made,
        sent through the ledger of changes, and removed by its owner at once and again by the cleanup of
        the step (`lib/engine/render-check.ts`, `lib/engine/write-tests.ts`, `lib/scan/tools/writes.ts`).
        Egress proxy 0.22.0.*
      - *The page of a Deep scan now says that the test inputs of the active scan may still be in a
        target whose GET addresses store what they are sent. Qaphela cannot see that from outside.)*
- [x] **Attack paths (`lib/engine/paths`, our own, pure):** each kind of finding declares what an
      attacker needs for it and what it gives them (a leaked id, a session, a role, a reachable
      address). Rules join one finding's gain to another's need. No AI decides a link.
  - Every link is marked **proven** (a verifier showed the gain used in the next step),
    **supported** (both findings are verified, the join is not) or **unproven**.
  - A missing link can be sent back to verification as a test, inside the same scope and profile.
  - A path is rated by its proven steps only, its parts' own severities are listed beside it, and no
    finding's severity is raised because it appears in a path. No CVSS score is made up for a path.
  - Shown as a list of steps with evidence first, and a drawing of the same steps beside it.
  - *(First part built and approved 2026-12-19. A check declares, with its finding, what the finding gives an
    attacker and what it needs from one (`facts` on an observation). `lib/engine/paths.ts` joins a gain to a need
    only when both are the very same thing, with the same value, and rates a path by the findings its proven
    links join. One kind of thing so far: the identifier of a record. The access check now also says where a
    reader is handed the identifier of a record that opens for whoever names it (`access:identifier`, low), and
    that finding is joined to the record it opens: proven when one scan saw the same reader handed it and use
    it. The links are written after every scan, and `/findings/paths` shows each path as steps with their
    evidence and a drawing. Not built yet: other kinds of thing (a session, a role, a secret, a reachable
    address), what the scanners of others report, and sending a missing link back to verification as a test.
    `docs/completed/PHASE_5_COMPLETE.md`.)*
  - *(Third part built 2026-12-20, approved 2026-12-20. Two more kinds of thing: a script that runs in a page of
    an origin, and a session of an origin in a cookie. A table that a person wrote says which rules of ZAP and
    of our own checks give or need them (`lib/engine/path-facts.ts`). The link from a script to a cookie is
    proven when the browser of the verification stage ran the script and it read that cookie: only the name is
    kept. A link into a session is at most supported. Not built: a role, a secret, a reachable address, what
    nuclei reports, and sending a missing link back as a test.)*
  - *(Fourth part built 2026-12-20, approved 2026-12-20. Three more kinds. **Being signed in:** a session that
    can be made up, or the cookie of a session that a script can read, leads to a record that only somebody
    signed in opened. Never proven, since no check carries a session to the next finding. **The source:** a
    `.git` folder that the site hands out leads to a key that gitleaks found in the source. **An address:** a
    specification that is handed out leads to a fault that the API test found where no page leads.
    **A missing link is tested** by the verification stage where a test that only reads exists
    (`lib/engine/link-tests.ts`): the commit that the folder hands out is looked for in the source that was
    scanned and its object is fetched, with a control, and the specification is read for the address. The page
    says under every link that is not proven which test would prove it, or that none exists. For the source and
    an address a link is supported when the join was seen and the finding it leads to has no second method,
    and proven only when that finding is verified too. Not built, and moved to "Left for later": packed objects,
    a reachable address inside a network, more of what nuclei reports, a secret that opens something.)*
  - *(Second part built and approved 2026-12-19. Two limits of the first part are gone. A path now goes on
    through a record that was itself opened without a right: an answer that opens for whoever names it and hands
    out the identifier of the next record both needs an identifier and gives one, so three findings stand in one
    path. And a link is no longer called proven or supported once a later scan looked for one of its findings with
    the same tool and did not see it: it is shown as unproven, with a sentence that says which side is gone, and
    the path loses its rating. Still not built: the other kinds of thing, the scanners of others, and sending a
    missing link back to verification.)*
- [x] **Impact on the finding page:** what it is, how it was found, the evidence, how it could be
      abused, what it leads to, how to reproduce it safely, how to fix it and how to check the fix. A
      person labels what matters on the target (payments, personal data, admin) by route. Qaphela
      traces which findings reach it and never guesses business impact.
      - *(Built 2026-12-20, approved 2026-12-20. **Labels:** on the page of a target a person labels
        a route as Payments, Personal data or Admin, with a note. A route is a path and everything
        under it, by whole parts, and a part in braces or a star stands for any one part
        (`/orders/{id}/pay`). A finding reaches a label in two ways and no other: it is at the
        route, or attack-path links lead from it to a finding that is, in at most six steps. Such a
        path is called as sure as its weakest link. A finding that reaches nothing says so, and
        says that this does not make it harmless. Nothing is stored but the labels, and no label
        moves a severity (`lib/engine/impact.ts`, `lib/targets/labels.ts`, migration 0022).*
      - ***The words of the page that no tool supplies,** each from a table that a person wrote or
        from the evidence as it was stored. "How it was found": how each tool that reported it
        comes to a finding, who was signed in, and whether a second method tested it. "How it
        could be abused": what a weakness of its category allows in general, who can reach it,
        and that its worth on this target is not guessed. "How to reproduce it safely": one
        `curl` command, only for a request that reads, never with a credential, and none when
        a secret was redacted from the request. "How to check the fix": the retest where one can
        run, and otherwise a scan and its comparison, which shows a fix only where the scan
        looked.)*
      - *(Built 2026-12-20, approved 2026-12-20: the list of findings and the page of a scan show which
        labelled route a finding reaches, and the list can be narrowed to one label. The labels in a
        report belong to the reports of Phase 9, and are written into its first item.)*
- [x] **Retest:** run one finding's check again, without a whole scan.
      *(Partly built, approved 2026-12-19. The page of a finding has "Test this finding again". It
      crawls the target as a visitor, starting also from the address of the finding, and then runs only the
      steps that reported the finding. It says "seen again", "looked for and not seen" or "not looked for"
      with the reason, by the rules of the comparison, and never "fixed". It is a run of its own kind and is
      in no comparison, trend or list of scans. The first four steps that ran alone: `config`, `exposure`,
      `gitleaks-scripts` and `headers`.*
      *Second part, built 2026-12-20, approved 2026-12-20: `zap`, `nuclei`, `httpx`, `testssl`, `access`,
      `session`, `trivy`, `osv-scanner` and `gitleaks` run alone too. Each runs whole, as a scan of the profile
      runs it, so ZAP on Deep runs its active scan, and the page says so before the button. A finding that was
      seen signed in is retested signed in as the people who saw it. The access and session checks sign in as
      everybody. A finding that only the source steps reported is retested without a crawl, and nothing is sent
      to the target. Run through the interface on Deep and for every step it names. A step is judged by who it
      ran as, so a sign-in that failed gives "not looked for" and never "not seen" (migration 0023). *
      *Third part, built 2026-12-20, approved 2026-12-20: `schemathesis` and `oob` run alone too, each whole.
      The API test looks for the specification again, and the probe is on Deep only.*
      *Fourth part, built 2026-12-20 under the approval of that day to close the phase with it: the three steps
      that change the target, `writes`, `recovery` and `change-templates`. Such a retest is held to every rule of
      a scan that changes the target, and none is left out. The target must be disposable, its containment
      verified and not older than 30 minutes, and a person says yes for that one retest in the same two boxes,
      with no box ticked beforehand. The yes is bound to the check of the containment and to everything a scan
      of the target would change, so a change to any of it ends it. Only the tests of the step that is run are
      shown and handed on: a retest of the write tests runs no recovery check and no template. There is no
      retest of such a step without the changes: without the yes nothing is queued, and the server refuses for
      itself. The worker asks all of it again before the first change, every change goes through the ledger
      before it is sent, and what the step made is removed as in a scan
      (`CHANGES_THE_TARGET` in `lib/engine/retest.ts`, `createRetest` in `lib/scan/retest.ts`).)*
- [x] **Risk scoring from real signals (`lib/engine/risk.ts`):** the tool severity, the CVSS vector
      when supplied, the EPSS score and the CISA KEV listing for CVEs (both from cached public
      feeds), whether the route is reachable without authentication, the verification state, and
      correlation. Every signal that moved the severity is written to `severity_reasons`.
      *(Built and approved 2026-12-19. A finding starts at what its tool or check said, and that is
      kept beside the rating. The owner decided what may move it, on 2026-12-19:*
      - *a CVSS 3.0 or 3.1 vector that came with it raises it to the word the CVSS specification gives its base
        score, and never lowers it. The first real scan showed why: an advisory rates a flaw High beside a
        vector without any impact;*
      - *an EPSS score of 0.5 or more raises it one step. The number is ours, FIRST publishes none;*
      - *a CVE in CISA's catalogue makes it at least High;*
      - *a finding that the verification stage refuted is Info.*

      *The first three are about a CVE and raise a finding only when a check saw the flaw. A finding that rests
      only on a version number in a header (ZAP's "version with known vulnerabilities") is a lead: they are shown
      and raise nothing. That was my choice, made when the first whole scan raised such a finding. The owner
      read it in the report and approved it, on 2026-12-19.*

      *In that order, and each move is a sentence under "Why this severity". Shown and moving nothing: that a
      finding is verified, who reached it (a visitor or only somebody signed in), and that it stands in an attack
      path. The page lists those under "Also looked at, and it changed nothing". The EPSS file of FIRST is
      fetched once a day, as the catalogue is, and searched in a container without a network. Within a severity
      the list puts the higher EPSS score first, then what a visitor reached. Migrations 0018 and 0019. Not built: CVSS
      4.0 and 2.0 vectors are not worked out, and a route that a person labelled as mattering does not weigh
      in yet (that is the item "Impact"). `docs/completed/PHASE_5_COMPLETE.md`.)*
- [x] **The diff:** every scan is compared to the previous one for the target: new, still open,
      resolved. **Screens:** the Dashboard home with the summary strip and trend, the diff view.
      *(Built and approved 2026-12-19. Three things differ from the line above. They were my choices, and
      the owner read them in the report and approved them:*
      - *a scan is compared with the finished scans before it, not only the last one. Each finding is followed
        back to the last scan that saw it, through at most 20 scans. Otherwise a shorter scan in between hides
        what the full scan before it found;*
      - *nothing is called resolved. A finding is "not seen again" only when the scan looked for it: every step
        that reported it ran to its end, signed in as the same people. Otherwise it is "not looked for", with
        the reason. The comparison changes no status. Since 2026-12-20 a step is judged by who it ran as: ZAP
        as a visitor that finished says nothing of what ZAP as alice saw, and a sign-in that failed means
        nothing was looked for as that person (migration 0023);*
      - *there are five groups, not three: new, came back, still there, not seen again, not looked for.*

      *The comparison is on its own page of a scan, with one line on the scan's page. The Dashboard has the
      targets with their last finished scan, the comparison in one sentence and a small line of how many
      findings the last ten scans saw, the open findings by category, and a line under "Needs attention" when
      the last scan of a target found something new at High or above or such a finding came back. No
      migration. Not built: comparing two scans of one's own choice, and the comparison in a report.
      `docs/completed/PHASE_5_COMPLETE.md`.)*

      *(The limits, built and approved 2026-12-19. Four limits of the first part are gone:*
      - *a scan now keeps where each of its steps asked and was let through (migration `0020_scan_places`). A
        step that ran to its end, asked for nothing at the place of a finding, and whose crawl did not reach
        the place either, did not look. The finding is "not looked for", with the place in the reason.
        Before, it was called "not seen again";*
      - *a scan that failed or was cancelled is read too, for what its finished steps saw;*
      - *a scan can be compared with one earlier scan of one's own choice, alone;*
      - *on the Dashboard a scan of another profile than the last one is a hollow point, and the page says
        why.*

      *Still not built: the comparison in a report, which belongs to the reports of Phase 9.)*

      *(Third part, built and approved 2026-12-19: a place the crawl reached counts as looked at only
      for the steps that work from the crawl. A step with a list of its own, as nuclei, looked only where it
      asked itself.)*

**Done when:** a scan that previously produced forty raw results produces a de-duplicated list, a
planted false positive is refuted by the verifier, a planted true positive is verified, every severity
shows its reasons, crAPI's leaked vehicle id is joined to the vehicle it opens as one proven path, and
two unrelated findings on the same target are not joined.
`docs/completed/PHASE_5_COMPLETE.md`.

**Left for later.** Moved out of Phase 5 when it was closed, on 2026-12-20. None of these has a date.

- **SQL injection, a parameter inside `LIKE '%...%'`.** The two conditions of the second method give the same
  page there, so the answer is "could not tell". Most searches are written this way. It was planned for the
  closing of the phase and is not built: the assistant that writes this code was stopped by its own safety
  check each time it wrote more forms of an injection condition. A person can add the form to `sqlAsks` in
  `lib/engine/verify.ts`. Until then such a finding keeps what the scanner said, and is never called refuted.
- **Attack paths, three kinds of thing.** A reachable address inside a network, which waits for the network
  scans of Phase 8. More of what nuclei reports, a line each in `lib/engine/path-facts.ts`. A secret that
  opens something, which needs a check that uses a key that was found: a decision of its own, since it is no
  longer only reading what the target hands out.
- **The source link test and packed objects.** A commit that only stands in a pack file of the `.git` folder
  is not looked for.
- **A specification that a script builds at run time.** It needs a browser in the step that looks for the
  specification.
- **Send less, for more products and for Deep.** A line each in the table of products, when a product shows a
  sign by which a scan can know it.
- **In a report:** the labels of the routes that matter and the comparison of scans. Both are in the first
  item of Phase 9.
- **Risk scoring:** CVSS 4.0 and 2.0 vectors are not worked out.

---

## Phase 6: Framework-aware checks (Next.js and Laravel first)
*Goal: the checks that make it worth more than a generic scanner.*

- [x] **Next.js pack:** server actions reachable without auth, API route handlers missing
      authorisation, `NEXT_PUBLIC_` secrets, `dangerouslySetInnerHTML` sinks, unvalidated `fetch`
      targets (SSRF), middleware that does not cover a route, exposed source maps, debug and
      telemetry endpoints. Built as Opengrep rules plus targeted live checks.
      *(Built and approved 2026-12-20: five source rules. A secret under a `NEXT_PUBLIC_`
      name, HTML without a cleaner, a fetch of an address from the request, and a server action or a
      route handler that writes without a check of the caller. Approved the same day:
      one live check, for a development server. Left out on purpose: calling a server action,
      which is no read. Also middleware that does not cover a
      route, as a step of its own that compares the route inventory with the matcher
      (`lib/engine/middleware-gap.ts`). Source maps are found since 4A.
      `docs/completed/PHASE_6_PROGRESS.md`.)*
- [x] **Laravel and PHP pack:** `APP_DEBUG=true` in production, exposed `.env`, mass-assignment on
      models, `DB::raw` and raw query concatenation, Blade `{!! !!}` unescaped output, missing CSRF
      middleware, default or published `APP_KEY`, storage and vendor directories served, Telescope
      or Horizon exposed. Opengrep PHP rules plus live checks.
      *(Built and approved 2026-12-20: six source rules. An empty `$guarded`, a whole
      request handed to a model, a raw query joined from a variable, an unescaped Blade value, CSRF
      switched off for a group of addresses, and debug on where nothing is set. Also
      five live checks, for debug mode, Telescope, Horizon, the log and the vendor
      folder, each one read that counts only by the form of its answer. Left out on purpose: a rule for `APP_KEY`, which would show the key, so the step for
      secrets has it. An exposed `.env` is found since 4A. `docs/completed/PHASE_6_PROGRESS.md`.)*
- [x] **A stack detector** picks the right packs from what httpx and the repo say, and the scan
      records which packs ran.
      *(Built and approved 2026-12-20. `lib/engine/stack.ts`: one sign of the source or of the
      running target picks a pack, every sign is said, and the scan page shows which packs ran, why,
      and what they reported. `docs/completed/PHASE_6_PROGRESS.md`.)*
- [x] Each pack has planted cases in the known-answer repos and a test per rule.
      *(Built for the source rules, and approved 2026-12-20. The source rules: `tests/fixtures/pack-repo.mjs`,
      every mistake once with the safe way beside it, and a test that fails for a rule without one.
      The live checks, approved the same day: `tests/fixtures/framework-app.mjs`, a
      careless copy, a copy set up for others, and one that answers every address with its front page.)*

**Done when:** a Next.js target and a Laravel target each get their framework-specific findings
with evidence, the stack detector picks the right packs, and every rule fires on its planted case
and stays silent on clean code. `docs/completed/PHASE_6_COMPLETE.md`.

### 6B. Payment checks (added 2026-12-16)
*Goal: can somebody pay less, pay once for two things, or be marked as paid without paying? OWASP
describes the subject as WSTG-BUSL-10. It is the part of a payment system no general scanner knows.*

**The rule comes first: no real money can move.** Payments stay on the "never" list of the write tests.
These checks are a step of their own, with a confirmation of their own, and run only when all of this
holds:
- the target is marked disposable and runs in Docker on this machine, on a network without a route out,
  so that it cannot reach a real provider whatever its settings say. A setting called "sandbox" is not
  proof;
- the provider it talks to is **our own stand-in**, which answers as a provider would and notes every
  call;
- card numbers are the published test numbers, and no other number is accepted in a recipe.

- [x] **Reading only, for any payment target:** the list of scripts on a payment page, where each comes
      from and whether it can be changed unseen, and what changed since the last scan (PCI DSS 6.4.3 and
      11.6.1 ask for this). A payment page over plain HTTP. A secret key in a script (4A).
      *Built 2026-12-20, approved 2026-12-21: the step `payment-pages` (`lib/engine/payment-page.ts`). The
      page is read as HTML and not run, so a script that another script adds is not in the list.*
- [x] **The provider's message (webhook):** without a signature, with a wrong one, with a right one over
      a changed body, an old one, and the same one twice.
      *Built 2026-12-21: the check in `scanner-images/egress-proxy/payment-check.ts` (`checkCallbacks`), the
      findings in `lib/engine/payment-callbacks.ts`. The decrypted webhook secret stays in the proxy and is
      struck from the log and the findings; every forged message is held in the ledger before it is sent, and
      the proof is the order and balance read back plus the stand-in's own record, never a status code. The
      signature, wrong-secret, changed-body and old cases run for any configured target; the "same one twice"
      case needs a top-up order recipe and the balance, which the settings form does not take yet (follow-up). The form takes the top-up since the same day. Approved 2026-12-21.*
- [x] **The amount:** changed in the browser's request, negative, zero, with more decimals, in another
      currency. Is what was paid compared with what was owed?
      *Built 2026-12-21: the check in `scanner-images/egress-proxy/payment-check.ts` (`checkAmount`), the
      findings in `lib/engine/payment-amount.ts`. It runs after the honest payment, so the real price is known.
      Four cases: the request names its own amount, its own currency, an amount of zero or less that pays for
      nothing, and a valid signed message that names an amount which is not what was owed. The proof is the
      order read back and the stand-in's own record of the payment the application asked it to make, never a
      status code, and the card is never paid. The first three run only where the settings name the amount or
      currency field; the comparison of what was paid with what was owed runs always. Approved 2026-12-21.*
- [x] **The return page:** does opening "payment successful" mark an order as paid?
      *Built 2026-12-21: the check in `scanner-images/egress-proxy/payment-check.ts` (`checkReturn`), the
      finding in `lib/engine/payment-return.ts`. It makes a fresh pending order, asks to pay so the stand-in
      holds a payment, and then opens the return page with the provider's own success query, the way a payer's
      browser would arrive. No card is paid and no message is sent. The proof is the order read back and the
      stand-in's own record: weak only where the order turns paid though the stand-in took no payment. Runs
      only where the settings name the return page. Approved 2026-12-21.*
- [x] **Twice at once:** the same payment, refund or voucher in two requests together. A handful of
      requests, never a flood.
      *Built 2026-12-21: the check in `scanner-images/egress-proxy/payment-check.ts` (`checkRace`), the
      findings in `lib/engine/payment-race.ts`. It sends the same mutating request a handful of times together,
      through the ledger like every change. The proof is the balance read back, never a status code: for the
      voucher, a fresh one is redeemed a handful of times at once and weak where the balance rises by more than
      one redemption; for the refund, the order the honest payment paid is refunded a handful of times at once
      and weak where the balance rises by more than the one refund. It runs before the whose check, while that
      order still reads as paid. Runs where the settings name a voucher or a refund path, with a balance.
      Approved 2026-12-21.*
- [x] **Whose payment:** one merchant reads, refunds or cancels another's. This is the Phase 3 engine
      with payment recipes.
      *Built 2026-12-21: the check in `scanner-images/egress-proxy/payment-check.ts` (`checkWhose`), the
      findings in `lib/engine/payment-whose.ts`. It runs as a second signed-in identity asking for the buyer's
      own order: to read it, to cancel a fresh one of the buyer's, and to refund one that reads as paid. The proof is the buyer's own read-back of that order, never a status code: weak only where the
      buyer reads the order back changed by a request that was not theirs (or, for the read, where the stranger
      is shown the order at all). It needs the proxy's second-identity sender (`paymentOf` in `proxy.ts`). It
      runs after the refund race, which uses the first paid order up, so where a refund is configured a second
      honest payment is made with the same test card for the stranger to try to refund. Runs only where the
      settings name the second identity, and cancel and refund only where their paths are named. Approved
      2026-12-21.*
- [x] **The proof is the state the merchant reads back**, and the stand-in's own record of calls, never a
      status code. As in 3D, the honest payment goes first.
- [x] **A vulnerable and a fixed copy** of a small payment app, with every case planted.

**Done when:** every planted case is found on the vulnerable copy and none on the fixed one, the checks
are refused for a target that has a route out, and a capture of the target's network shows that nothing
but the stand-in was ever called.
*(Run 2026-12-21, `tests/e2e/phase6b-payment-checks.spec.ts` and `phase6b-payment-settings.spec.ts`, with the
worker and real containers: one scan found all eleven planted cases on the vulnerable copy and none on the
fixed one, and a pair with a route out was refused before anything was ordered. What was called is read from
what Docker says of the network and from three records, the proxy's, the stand-in's and the shop's. It is not
a capture of packets: the image for that was built in Phase 8 on 2026-12-29 and has not been run on this pair yet. `docs/completed/PHASE_6_COMPLETE.md`.)*

### 6C. What a penetration test report added (added 2026-12-21)
*A report of a penetration test of a payment system was read whole and held against what a scan would have said.*

- [x] **Yii 2: an action that no filter stands before.** The comparison that Next.js and Laravel have, for
      `behaviors()`, modules and the filters of the configuration.
      *(Built 2026-12-21, approved 2026-12-25. `lib/engine/yii-gap.ts`, the step `routes`. Seven planted actions
      with safe twins, `tests/fixtures/yii-gap-repo.mjs`. Run on real source 2026-12-21, which repaired three
      mistakes of the rule.)*
- [x] **Five small reads:** the password as HTTP Basic, a token in the address that opens a page alone, a
      redirect from https to http, an inner name in a response header, a log left behind.
      *(Built 2026-12-21, approved 2026-12-25. `tests/e2e/pentest-report-checks.spec.ts` and, for the redirect,
      `pentest-redirect.spec.ts`. A scan of a real local copy added the empty log as a finding of its own.)*
- [x] **Ask for what the source rules report,** as a visitor, where the route only reads, so that a finding of
      the source is confirmed on the running target.
      *(Built 2026-12-21, approved 2026-12-25. The step `route-visitor` on Standard and Deep,
      `lib/runners/route-visitor.ts`, for what the rules of Yii 2, Laravel and a Next.js middleware report. One
      GET as a visitor, then two controls: an address beside it that does not exist, and a page that a check
      does stand before. Refused there and open here is a verified finding, which stands in front of the finding
      of the source. A route that writes, takes no GET, is named for something that it does, or changes
      something when it is opened is listed and not asked for, and a record is asked for only at an address
      that the crawl saw. Unit tests only so far: no proof on containers yet.)*
- [x] **What a handler must do itself where no filter can stand:** a message of a payment provider or a bank
      that is written down without a proof of who sent it, a signature compared with an operator, and a page
      that prints what the server knows of itself.
      *(Built 2026-12-21, approved 2026-12-25. `lib/engine/notify-gap.ts`, in the step `routes`, for Yii 2 and
      Laravel: `routes:notification-without-proof`, `routes:proof-compared-loosely`,
      `routes:debug-output-open`. Read from the source of a local payment system and written without a name of
      it. The same reading repaired a fourth mistake of the Yii rule and made one finding of a method that many
      controllers inherit. Unit tests only so far.)*
- [x] **A scan with a large source runs:** the list of the routes that change something reaches the proxy
      by a command where it is too long for its settings, the first probe says when the proxy and not the
      target kept it back, and the Yii reader no longer counts a form as saved on a GET because another
      class with its own `load()` is named in the same file, nor a change of the caller's own session.
      *(Built 2026-12-22, approved 2026-12-25. `placeChanges` in `lib/engine/source-changes.ts`, the command
      `source-changes` of the proxy, `refusedSentence` in `lib/scan/tools/httpx.ts`, `prepare` and `special`
      in `lib/engine/yii-changes.ts`. On a real local source: 1,975 of 2,155 routes were refused and the
      scan stopped at its first probe; with one allowance by a person 1,008 are refused and the sign-in
      page opens.)*
- [x] **The same for every framework:** *(built 2026-12-25 on planted apps, approved 2026-12-25; what is
      still open is the next item)* what was repaired for Yii is checked and built for Laravel and
      Next.js too, each with tests on a planted app. (1) A form that one handler shows and saves: the save
      is not counted on a GET, by the method that the code asks for and by the object that the form is made
      of. Laravel has `isMethod`; a controller method behind `Route::match` or `Route::any`, and a Next.js
      server action or a `pages/api` handler that asks `req.method`, are to be measured on a real source.
      (2) The caller's own session: `session()->put`, `flush`, `regenerate` in Laravel, and the cookie or
      session of Auth.js and iron-session in Next.js, change nothing for anybody else. (3) A write that most
      routes share, as the renewal of a token: shown once with the number of routes, and allowed once.
      (4) Why a route is refused: the path from the route to the write, so that a person can judge it.
      **What was built:** (1) Laravel: a save behind `isMethod('post')`, `method() === 'POST'`,
      `getMethod()`, a `!== 'POST'` gate or `$_POST` is not counted on a GET, also in a controller or a
      helper behind `Route::match` and `Route::any`. Next.js: `req.method` in `pages/api`, in route
      handlers and in `getServerSideProps` and `getInitialProps`, with `&&` and `||` of sending verbs; a
      server action never runs on a GET. Only POST, PUT, PATCH and DELETE count. Repaired in the safe
      direction for both: a branch on any other value called `method` (a payment method "card"), the
      `else` of a GET branch (HEAD and OPTIONS reach it), a `case "POST"` that another case falls into, a
      switch that is not on the request method and the code after a switch are refused again, where the
      old reading dropped them. The form reading that Yii and Laravel share is `lib/engine/php-posts.ts`.
      (2) Laravel `session()->flush()` and `invalidate()`, and iron-session `save()` and `destroy()`, are
      let through and listed; a delete in the sessions table, `Auth::logout`, `logoutOtherDevices` and a
      record saved beside a session stay refused. (3) `shareCommon` now runs for Next.js too: a write
      that more than 10 routes share is listed once by its file, with the number of routes, and one
      allowance opens them. (4) Every refused route carries the way from the route to the write
      (`trails`, `ways`, `sayWay`): in the summary, on the scan page, in the allow dialog and in the log.
      The first way found, at most 3 writes a place and 10 steps each. Proof: 119 tests in
      `source-changes`, `laravel-source` and `yii-source`. Limits: Laravel has no `load()`, so "by the
      object the form is made of" is `$_POST` only; `->post()` and `validate()` open no route; a method
      condition in brackets or in a ternary stays refused; an iron-session wrapped in a helper of another
      file stays refused; old scans have no `ways`.
- [ ] **Still open of "the same for every framework":** the second reading, as when a form is sent
      (`sent`, `leavesBy`, `sendReason`, `sourceSends`), is not wired for Laravel and Next.js; and nothing
      of the item above was measured on a real Laravel or Next.js source, only on planted apps.
- [x] **Seen on 2026-12-22, repaired 2026-12-25, approved 2026-12-25.**
      (1) `tests/unit/sign-in.test.ts`, "keeps what the target is sent after single sign-on", failed once in
      three runs of the whole suite. The session was read in time in every failing run; what ran out the 60
      seconds was the wait for the browser to end, which on a busy Windows computer was measured at up to 67
      seconds after the browser was told to close and then killed. `openSignIn` in
      `lib/identities/browser.ts` now gives the session as soon as it is read and the end of the browser
      apart (`tidied`), and `runHandSignIn` saves the session first and waits for the profile to be deleted
      afterwards. 32 of 32 runs green with 16 copies at once, where 9 to 15 of 16 failed. Limit: why the
      system takes that long was not found.
      (2) The answer of the proxy to a refusal no longer names what the source says: `refused (not opened:
      its source changes something; the log of the scan says where)`. The whole reason is in the log as
      before and in the header `x-qaphela-egress-reason`, which `askAs` reads (`shownReason`,
      `REASON_HEADER` in `scanner-images/egress-proxy/proxy.ts`). Unit tests with the real proxy; not
      measured on a crawl.
      (3) The reading of a source is kept while nothing that was read has changed
      (`lib/scan/source-kept.ts`, `source-witness.ts`): every file the reader looked at, with its size and
      time, every folder it listed and every address it resolved is asked again before a kept reading is
      used, and the reading is bound to the allowances, the path of the target and a hash of the readers'
      own code. The log of the first step says whether the source was read and why.
      `QAPHELA_SOURCE_FRESH=1` reads again. Limits: a change that keeps the size and the time of a file is
      not seen; a file changed within 3 seconds before a reading is read again next time; not timed on a
      large source yet. Proof: `tests/unit/source-kept.test.ts`, 10 tests.
- [ ] **Attack requests as a signed-in user, on any target that is proven to be the person's own**
      (decided with the owner on 2026-12-22, and it changes Rule 7: until now a signed-in scan only
      read, everywhere, and changes ran only on a contained Docker copy). Three levels for each target,
      each a switch of its own with an audit row, and the same proof of ownership for all three:
      (1) **Read:** what Standard does today. (2) **Active, signed in:** the active rules of ZAP and
      the injection tests as each identity, POST too, on any address, after a named yes on the target
      and with a test account. (3) **Changes:** the write tests on records that the scan makes, and
      the payment checks against a sandbox provider, on a system of which the person says that it holds
      only test data and can be reset, without Docker. There the platform can no longer check that
      nothing leaves the system, and the page says so. **Refused at every level, by the proxy:** a
      route that signs out, deletes, pays, refunds or sends a message, by its name and by what the
      source says, with a list that the person can add to; a change of a password, a role or a
      permission of an existing account; load tests and password guessing; everything outside the scope.
      **Order:** the proof of ownership (done, see Phase 11), then level 2 proven on a planted app, then
      level 3, then Rule 7 and the documents rewritten.
      *(Level 3 built 2026-12-25 on the owner's word of that day, approved 2026-12-26. **The declaration:**
      the panel "A test system outside Docker" on the page of a target, off by default, with the whole
      sentence shown and a box to tick (`lib/targets/uncontained.ts`, `uncontainedAt` on the target,
      migration `0029_uncontained`, audited as `target.uncontained_declared` and
      `target.uncontained_withdrawn` with the words that were shown). It asks for the proof of ownership
      whatever the platform is set to; only this computer itself needs none. It stands for "disposable"
      where that box could not be ticked, and a new address of the target takes it back. **What it
      opens:** the write tests and the payment checks, without a container that was checked. The yes for
      one scan is its own (`uncontained` on `ChangeApproval`, `approve` in `lib/containment/approval.ts`):
      the dialog says "Not checked" where it showed the containment, the boxes say what the person
      vouches for, and the yes is bound to the declaration, so taking it back or making it again ends it.
      The worker asks the declaration again before the proxy starts and before each step that changes
      something, and writes "Containment: NOT CHECKED" in the log. The proxy is told `outside`
      (`WriteConfig` and the payment settings, image `qaphela/egress-proxy:0.37.0`) and still checks for
      itself: the writes go to the registered address, the stand-in is this computer or a private network
      address and never a name with a dot, the card is a published test card. **What it does not open:**
      the recovery check and the templates that change a target, which the offer lists as not run with
      the reason (`outsideRefusal`); and a target that is a container keeps every rule of a container
      (`isOutside` in `lib/writes/permission.ts`). **The payment checks there:** the stand-in runs where
      the person starts it, and the target is set to it by the person. That the target calls nothing else
      cannot be checked. What holds is in `scanner-images/egress-proxy/payment-check.ts` as it was: no
      card is sent unless the page the target sends its payer to is the stand-in's own, and nothing else
      runs before that honest payment worked. The report of such a scan says, before the findings, that
      nobody checked whether anything left the system. Rule 7 has its fourth exception. **Proof:** 19
      tests in `tests/unit/level3.test.ts` ask every gate with and without the declaration, one more in
      `payment-baseline` asks the proxy, one in `report`. **Not proven: no scan has changed a real system
      outside Docker yet**, and no end-to-end test covers the panel and the dialog. **Limits:** a write
      test that makes a record can cause the system to send a message, and nothing here sees or stops
      that; asking to pay on a system that is set to a real provider makes a payment session at that
      provider before the check stops, without a card and without money.)*
      *(Level 2 built 2026-12-22, approved 2026-12-25. The yes: `lib/targets/active.ts` and the panel
      "Signed-in attack requests" on the page of a target. The proxy: `activeSignedIn` in its settings
      opens the listeners of the identities for what the profile sends, and `activeRefusal` in
      `scanner-images/egress-proxy/guard.ts` holds the addresses that stay shut. ZAP sends the forms and
      runs its active rules as each identity (`lib/scan/tools/zap.ts`). The image is
      `qaphela/egress-proxy:0.28.0`. Rule 7 has its third exception. Proven by two Deep scans of
      `tests/fixtures/active-app.mjs` on this computer: see below. **Known limits:** the list goes by the
      name of an address, so on a payment system, where many addresses say "payment", it leaves many
      forms alone, and a form that sends a message under a name that does not say so is sent; a person
      cannot yet add to the list or take from it for one target, beyond the avoid list of an identity;
      what the source says a route does on a POST is not read yet; no test on containers in the suite
      yet, the proof was run by hand; nuclei and the other steps still only read when signed in.)*
      **The proof, 2026-12-22.** With the yes: ZAP as the identity found the planted script in a form
      field that only a signed-in POST reaches (Cross Site Scripting, reflected, High). The app counted
      204 signed-in POSTs to `/notes/find` and 210 to `/profile/update`, and none to `/account/delete`,
      `/payments/new`, `/messages/send`, `/account/password` or `/logout`; the session lasted the whole
      scan. Without the yes, the same scan: no signed-in POST at all, and no High finding.
      **Three of the limits repaired, 2026-12-22, approved 2026-12-25.** (1) Two lists for one target, in
      the same panel: paths that no attack request goes to, and paths that may be sent to although the
      list of names or the source holds them back (`activeRules` of a target,
      `lib/targets/active-rules.ts`, audited as `target.active_rules_changed`). What by its name signs
      out, deletes, cancels, refunds or sends cannot be opened there. (2) The source is read a second
      time as when a form is sent (`sent` in the readers, `leavesBy` in
      `lib/engine/source-changes.ts`): a route whose code sends a message or asks another system stays
      shut for signed-in attack requests whatever it is called (`sendReason`, `sourceSends`, told to the
      proxy with the command `source-changes`). Only where a scan has the yes, and **only of a Yii app
      so far**: Laravel and Next.js belong to "The same for every framework" above. No allowance takes
      from this list; a person opens a path by name. (3) `tests/unit/active-app.test.ts` sends every
      form of the planted app through the real proxy code, with and without the yes, in the suite. The
      image is `qaphela/egress-proxy:0.30.0`. **Still open:** a write is known by the name of what is
      called, so a message sent by a function with a plain name is missed; where the reader stopped
      early on a route, nothing is said of it; a command that the code runs is not counted as leaving
      the application; nuclei and the other steps still only read when signed in; the Deep scan with
      ZAP on containers is still proven by hand.
      **Seen on the first Deep scan with the yes, 2026-12-22, and repaired:** the page that proves the
      session answered once with an error of the server (500) while ZAP sent its attack requests. The
      proxy took that for the end of the session, and 4,085 requests of the step were not sent; four
      minutes later the same session answered as before. Now an error of the server on that page is
      asked again after 2, 5, 15 and 30 seconds before anything is given up (`ERROR_PAUSES_MS` in
      `scanner-images/egress-proxy/identity.ts`, image `0.30.0`).
      **The cause, read in the log of the target on 2026-12-22, and the second repair, approved
      2026-12-25:** the target ties a session to the User-Agent and ends it when that changes. The check
      of the proxy called itself `Qaphela`, ZAP called itself a browser, and the window of the sign-in
      by hand was a third name, so the session was ended and made again many times in one scan, until
      it was not. Now everything that is sent as one identity carries one User-Agent, whatever the tool
      sends: the one of the browser that signed in by hand, kept with the session (`userAgent` of
      `BrowserSession`), and else `Qaphela` (image `0.31.0`). An identity that was signed in by hand
      before this has to be signed in once more, so that the name is kept. **Not done:** the User-Agent
      rules of ZAP now test nothing when signed in.
      **A GET that ends the session is a finding, built 2026-12-22, approved 2026-12-25.** On the same
      target an address that only sets the language (`/site/setlanguage`) ended the session when a
      crawler opened it, and all that Qaphela said was a line in the log. Now the session step tests
      it (`getsThatEnd` in `scanner-images/egress-proxy/session-check.ts`): with a sign-in made for
      it, after every other signed-in step, the signed-in check is asked, the GET is sent as a browser
      sends it, and the check is asked again, twice. An error of the server says nothing and is asked
      again, and the whole has to be seen a second time after a new sign-in. The finding is
      `session:get-terminates-session` (auth, CWE-352, low, verified), with the exact GET and the
      status of the check before and after as evidence. Which addresses are tested comes from the
      scan: an address that by its name sets a language or a preference, one whose answer took a
      cookie of the session away, and the last addresses opened before a session was found ended. The
      first kind stays shut for a signed-in tool during the scan, and so does a suspected one from
      the moment the session ended, so that one link cannot use up the sign-ins of an account
      (`setsPreference` in `guard.ts`, `suspected` in `identity.ts`, image `0.32.0`). Proven in the
      suite against two copies of `tests/fixtures/header-app.mjs` (option `language`,
      `tests/unit/session-get-ends.test.ts`), and by a scan of each copy with the worker and real
      containers (`tests/e2e/pentest-get-ends-session.spec.ts`, 4 passed): one finding on the weak
      copy with the session of the scan never given up, none on the fixed copy. **Not done:** one
      check reports
      one such address; a session that Qaphela cannot make again is not tested.
      `docs/completed/PHASE_6_PROGRESS.md` has the bounds.
      **Added after it, 2026-12-22, approved 2026-12-25:** the same name keeps a signed-in attack request
      away too (`activeRefusal`, reason `ACTIVE_PREFERENCE_REASON`, image `0.33.0`), unless a person
      opens the path by name. The check above only held reads, so on a target whose language is set
      by a POST the attack strings of ZAP still reached it. **Still not done:** what was seen on the
      local copy of the payment portal is not a finding yet. There a POST left a value in the session
      that made every later page answer 500; the session did not end, and an error of the server is
      taken as "says nothing". To report it, the last requests before a session starts to answer 500
      have to be sent again one by one, with a session that can be made again.
- [x] **A person may allow a program that the app starts,** at the place they name *(decided with the
      owner and built 2026-12-23; it widens what Rule 7 lets a person allow)*. On the local copy of the
      payment portal the pages of transactions, payouts and users were never opened: their views
      minify their own script with a program, and a started program could not be allowed by anybody.
      What a program does cannot be read from the source, so the person reads the code and gives the
      reason; it is written to the audit log like every allowance. What removes, pays, sends a message
      or changes another system still cannot be allowed.
- [x] **A per-target switch to fire destructive requests at the owner's own system** *(built 2026-12-23;
      widens Rule 7's third exception)*. With attack requests allowed and the switch on, a Deep scan fires
      its requests at routes that by their name delete a record or change a role, a permission or a password
      of the test accounts, to test them (`activeDeep`, `openableChange` in the proxy; image `0.34.0`). A
      hard floor holds whatever the person allowed: nothing whose name says it moves real money, reaches a
      real person, or changes another system is ever sent (`realWorldActive`, `REACHES_WORLD`); the exposure
      is reported instead. This also closed a gap where the per-route `may` list could open a money or
      message route. The destructive set is a named allow-list, so an unknown or foreign destructive word
      stays shut. Owner decided the split on 2026-12-23. Limit: foreign money nouns that are not verbs are
      not all in the floor yet.
- [x] **What the floor holds back is a finding** *(built 2026-12-23, approved 2026-12-24)*. Until now a
      request that the proxy refused because its address moves money, reaches a person or changes another
      system was a line in a log. Now it is reported, in three forms of one family, all `access_control`:
      `access:sensitive-route-held`, for information, one for each method and route, read from the proxy's
      own log after every step (`lib/scan/held.ts`, `heldDrafts` in `lib/engine/access-sensitive.ts`), and
      only where the crawl saw a form or a call of the target with that method at that address: the
      route is there, is offered to that reader, and was not tested, so it needs a test by hand. A scanner
      also tries a POST on a page that it read and on an address that it made up; those are held back too,
      say nothing of the target, and are counted in the log of the step and not reported (the first run on
      containers showed three of them beside the one real form). The query and the body are never kept,
      because they hold the scanner's payload. `access:sensitive-route`, high
      and medium confidence, from the access comparison: such a route gives a visitor, or an ordinary
      account where only higher accounts are led there, the page that a reader who is led there gets,
      twice, with an address beside it answering differently. And `access:sensitive-route-gated`, one
      finding for information that names every such route that turned a visitor away. A person's "allow"
      in the access table silences the high one. Nothing is sent for any of them but the reads of the
      comparison. Limits: it goes by the name of the address, as the floor does; a page that is public on
      purpose and linked only for signed-in accounts is reported until a person allows it; and what a
      lower role can do at a route behind the page is not tested. Proof: `tests/unit/access-sensitive.test.ts`
      and, with the worker and Docker, `tests/e2e/pentest-sensitive-routes.spec.ts` on the two copies of
      `tests/fixtures/sensitive-app.mjs`, run 2026-12-24. The careless copy, on Deep with attack requests
      as the identities allowed: both open routes and the list of another tenant found, high; the form
      that pays reported as held, and by the app's own count no POST reached it, while the form that only
      searches was sent. The careful copy, on Standard: nothing but the list of the gated routes.
- [x] **A list that takes its tenant from the query** *(built 2026-12-23, approved 2026-12-24)*. Beside the
      records with an identifier in the path, the access comparison now reads lists that are filtered by
      `organisation_id`, `org_id`, `tenant_id`, `merchant_id`, `account_id` and their like, also inside
      brackets as Yii writes them (`tenantLists` and `tenantParam` in `lib/engine/access.ts`,
      `access:tenant-list`, CWE-639). A value belongs to the one account whose crawl alone was led to an
      address with it. Every other account then asks for that same address, read-only, and so does a
      visitor. A reader counts when identifiers that only the owner's list names come back, and are in
      neither what the reader gets for a tenant that does not exist nor what it gets for its own (high),
      or, for a page without identifiers, when the answer reads as the owner's and not as the reader's own
      (medium). Twice. Medium confidence and never "verified": whose the value is was worked out. Only
      field names and a masked shape are kept, and no identifier of the list. Nothing is claimed where
      the parameter filters nothing, where a visitor reads the list too (then only the visitor is
      reported), of an administrator without a rule, or where a person allowed it. Only values that a
      crawl named are asked for, never a neighbour. Limits: at most 20 lists a scan; a list that carries
      a private text is left to the marker comparison; an HTML list of two tenants in one heavy layout
      reads alike and is passed over. Proven on containers by the same spec as the item above. Run on the
      local payment system on 2026-12-24: the item below.
- [x] **The three checks on the local payment system, and two repairs of the access table** *(run and
      built 2026-12-24, approved 2026-12-24)*. Three Standard scans of the agent portal, signed in as two
      merchants, each about 25 minutes. What they showed: no sensitive route open to a visitor, and one
      finding for information that names the 16 routes that turned a visitor away; 4 lists filtered by
      `UserQuery[organisation_id]` asked for across tenants and none read; no new finding in any of the
      three, so no false positive. What they could not show: both accounts were rated elevated, so the
      comparison of an ordinary account with a higher one had nothing to compare; and on
      Standard no POST is sent, so the floor held nothing back and that finding stays proven on containers
      only. (Corrected 2026-12-25: this item said that the lists were asked for in one direction only,
      which was a guess from the site map and wrong. The 4 lists are `/user/administrators` and
      `/user/agents`, each for the tenant of each merchant, so both directions were compared.) The log
      of the step did not name the lists it compared: the item after the next. Two repairs, both seen in the table of
      the first scan and gone in the third. (1) A page that builds its links from its own address encodes
      the brackets of a parameter name once more (`Query%255Bid%255D`): `add` in `lib/engine/access.ts`
      now folds that into the one address too, and the doubly encoded name is not asked for (17 rows
      before, none after). (2) A Yii URL rule whose parameter takes one of a few words,
      `<controller:(reseller|merchant|partner)>/<action>`, was read as a place for any word, so
      `/user/index` and `/payouts/index` were taken for that rule's and shown as `/{id}/index`, with the
      section as a record. `addressesOf` in `lib/engine/yii-routes.ts` now spells such a rule out into
      its addresses, at most 12 for a rule (`SPELLED_OUT`); a rule with more keeps the parameter. With
      the sections apart, 24 records were compared across accounts where 4 had been, none read. Beside
      it, in the engine: two addresses of two accounts that differ in one place name a record only where
      neither shows the other account its own private text (`showsOwn`), since two sections that each
      crawl reached one of differ in one place too. Proof: `tests/unit/access-records.test.ts` and
      `tests/unit/yii-source.test.ts`, 1,847 unit tests green. Limit that the run made worse: the table
      holds 300 routes and now leaves 209 out where it left 163, because routes that were merged count
      apart. The addresses with a literal `\u0026` that the crawl reads out of scripts: the item below.
- [x] **An address that a script wrote with its escapes is read as the address it is** *(built and run
      2026-12-24, approved 2026-12-24)*. katana reads addresses out of script text, where `&` is written
      `\u0026`, reports them with the escape in and follows them so. `?a=1\u0026b=2` was then one
      parameter with a long value, and a second copy of a real page: 20 such addresses in the site map
      of a scan of the agent portal, and the page at each one built links and forms from its own
      address with the escape encoded (`%5Cu0026`), 6 of the 20. `asWritten` in
      `lib/runners/address.ts` turns `\u00XX`, `\xXX` and `\/` back into the character, except a
      space and a control character, and gives nothing for the encoded echo. It is used in two places:
      where the output of katana is read (`lib/runners/katana.ts`: links, form actions, calls from
      script and the page a link was found on), and where the access step is given what the proxy saw
      a crawler reach (`lib/scan/run-scan.ts`), since the crawler does send the misread address. The
      exchange itself is stored as it was sent. Proof: `tests/unit/runners.test.ts`, 1,848 unit tests
      green, and two Standard scans of the agent portal: after the first repair the site map had none
      of them and three rows of the access table still had one as their example, after the second
      neither had any (470 addresses, 300 rows), with no new finding. Limit: katana still asks the
      target for the misread address, 35 requests in that scan, because the repair is on what it
      reports and not on what it follows.
- [x] **The log of the access step names the lists filtered by a tenant that it compared** *(built
      2026-12-24, run 2026-12-25, approved 2026-12-25)*. After the line that counts them, one line names
      each list by its route and by the account whose tenant the value is, and never the value:
      `/user/agents?UserQuery[organisation_id]={id} (the tenant of Merchant71)`. At most 20 lists are
      compared in a scan, so every one is named. `tenantNoted` in `lib/engine/access.ts`. Proof:
      `tests/unit/access-sensitive.test.ts`, 1,848 unit tests green, and one Standard scan of the agent
      portal, whose log named 4 lists, two routes for each of the two merchants, none read across
      tenants and no new finding. It is what showed the mistake corrected in the item before the last.
- [x] **The access table holds 1,000 routes, where 300 left out what no link leads to** *(built and run
      2026-12-25, approved 2026-12-25)*. On the agent portal all 207 routes that the table left out were
      routes read from the source that no link leads to: the ones nobody who browses would see open.
      `MAX_ROUTES` in `lib/engine/access.ts` is 1,000 and the requests of the step (3,000) are the limit
      that counts. Among the routes that no link leads to, one whose name says it moves money, reaches
      a person or changes another system is asked first (`sensitiveRoute`), so that it is not the one
      lost where a limit ends the step. The line of the log that counts what was left out names the
      first 40. Run: one Standard scan of the agent portal, 397 routes of the source asked where 193
      were, none left out, 2,302 reads where 1,592 were, and the step took 9 minutes 20 seconds where
      it took 4; 56 of them open to a visitor where 27 did, no new finding. Seen in that scan and
      repaired after it, with a unit test only: routes of the source that are listed and not opened
      (their source changes something, or their name says they act) filled the table to 1,000, 502 of
      them, and the rest were cut without a word; the log now counts them. Proof:
      `tests/unit/access-records.test.ts`, 1,850 unit tests. Limits: the summary of the step still
      counts a route that is listed and not opened as compared; and a route that no link leads to,
      whose name is sensitive and that opens to a visitor, is a cell of the table and no finding,
      because the sensitive-route check needs an account that is led there to compare with: the item
      below.
- [x] **A sensitive route that no page links to and that opens for a visitor is a finding** *(built
      and run 2026-12-25, approved 2026-12-25)*. `access:sensitive-route-unlinked`, medium, confidence
      low, CWE-306: a route read from the source, to which no link leads, whose name says it moves
      money, reaches a person or changes another system, and that gives a visitor a page. Nobody is
      led there, so there is no page of a rightful reader to compare with. The plain rule would have
      been wrong 8 times out of 8 on the agent portal: 4 callbacks of payment providers and 4 parts of
      the public description of a payment interface. So it is reported only where all of this holds:
      another route of the same section turns the visitor away and lets a test account in; it is no
      route that another system calls (`calledByAnotherSystem`: a callback or a webhook has to open,
      and what it must check instead is the matter of `notify-gap.ts`); the answer is HTML or JSON
      with words in it, the same at a second request, no sign-in page and not the page of an address
      that does not exist; and nobody said in the access table that a visitor may open it. Nothing of
      the page is kept, and the finding says that it is for a person to decide. `unlinkedOpen` in
      `lib/engine/access.ts`, `unlinkedDraft` in `lib/engine/access-sensitive.ts`. Proof:
      `tests/unit/access-sensitive.test.ts` (reported on the careless case; silent where the route is
      gated, is a callback, answers a schema, stands alone in its section, or was allowed), 1,854 unit
      tests green, and one Standard scan of the agent portal in which it reported nothing, as the table
      of the scan before it had led to expect. So on a real system it is proven silent and not yet
      proven to find: no container proof either. That scan also gave the first count of what the
      table does not list: 1,211 routes of the source that are not opened, beside the 502 that are
      listed. Limits: a section is the first part of the path, so an application with flat or deeply
      nested addresses gets fewer reports; and the words are those of the floor of the proxy, in
      English.
- [x] **Identifiers that are easy to guess,** as a fact of an attack path *(built 2026-12-23)*. When an
      authenticated detail route numbers its records one after the other, and the records of two test
      identities are one step apart, the one is asked for the record of the other with a read-only GET,
      and so is a visitor. Only an identifier that is known to belong to a test identity is asked for:
      never a range, and never id-1 or id+1 on a guess, which could be a real customer's record. A
      reader counts only when it is given the kind of record that the owner is given, not a page that
      says no with a 200, and not where a person allowed that reader there. A successful read is
      reported as a low-severity amplifier (CWE-639) with the HTTP evidence, not as a standalone
      high-severity issue: it makes a missing check easier to abuse. On a copy where the check holds,
      nothing is reported. Limit: where the test identities hold no records that are one step apart,
      this says nothing.
      Limits of the ownership without a profile text, measured on nothing but the planted app so far: a
      list is read only when it is JSON; a detail page in HTML is compared by its wording, so two
      records in one heavy page layout read alike and the route is taken as shared; and a visitor who
      is sent to a sign-in page (a 3xx, or a page with a password field) counts as refused.
- [x] **Scripts from another site without a hash,** on pages that are not payment pages *(built
      2026-12-25, approved 2026-12-25)*. `payment-pages:script-not-pinned-elsewhere`: category config, low,
      confidence high, CWE-829. One finding for each other party (the host of the script) and origin of
      the target, naming the pages, so a site with one analytics script on 400 pages has one finding. The
      pages are read once and not run; the scripts are not asked for. It joins `zap:90003` as the same
      weakness. Planted on `/contact` of `tests/fixtures/payment-app.mjs` with a safe twin; 7 new unit
      tests. Not run in containers yet (`tests/e2e/phase6b-payment-pages.spec.ts`).

---

## Phase 7: The AI layer (off by default, grounded)
*Goal: the triage and explanation that make the list fast to act on, without ever inventing a bug.*

- [x] **The adapter (`lib/ai/`):** pluggable Claude or OpenAI, one at a time, model named, key from
      the Integrations screen, encrypted at rest. Off unless a key is set and switched on.
      *(OpenAI built 2026-12-28, approved 2026-12-28, works with the owner's key; the default model of each provider is its least expensive, on the owner's word: `lib/ai/openai.ts`, the official `openai` package and
      its Responses API with `store: false`, the models `gpt-6.3-astra`, `gpt-6.2-sol` and `gpt-6-luna`
      as the provider's documentation named them that day. One provider and one key at a time. Proven
      with a stand-in that answers instead of the provider, and by the owner with a real key.)*
      *(Claude built 2026-12-25, approved 2026-12-25. `lib/ai/model.ts` is the one door
      to a model and `lib/ai/claude.ts` the one provider, with the official SDK, the answer in a fixed
      form, no tool, and the provider's refusals and limits said in plain sentences. The key is encrypted
      with the vault under `platform|ai|claude` in `platform_settings` and is never handed to a page
      (`lib/ai/settings.ts`). Saving a key switches nothing on. The Integrations screen has the model,
      the key, the switch, a Test button and a button to remove the key. Proven on the database with a
      made-up key and a stand-in model. **Not proven with a real key: no request was ever sent to a
      provider.**)*
- [x] **What it is given:** the normalised findings and their evidence, and for SAST findings the
      surrounding source. **Never** a live secret. Target responses and code comments are
      untrusted text: the model gets no tools, and its output is parsed against a fixed schema.
      *(Built 2026-12-25 for one finding at a time, approved 2026-12-25: `lib/ai/brief.ts`. The stored words of
      the finding, marked F, and at most 6 pieces of evidence of 6,000 characters, marked E1 and so on.
      Every text goes through `redactSecrets` and `maskSensitive` once more. The label of an identity is
      not sent, only whether somebody was signed in. What a target wrote is fenced, and a closing tag in
      it is taken out.)*
      *(The surrounding source built 2026-12-28, approved 2026-12-28: `lib/ai/source.ts`, marked S1, 60 lines
      before the flagged line and 40 after, at most 8,000 characters. Never a file of settings or keys,
      never a file in which a secret was found, never one outside the source folder, and every written
      value that is named or shaped like a secret is masked. **Limit:** masking by name and shape can miss
      a short secret under an unusual name, so this is less certain than for stored evidence.)*
- [x] **What it does:** *(The rest built 2026-12-28, approved 2026-12-28. **Order and grouping:** "Ask
      the AI to sort" on the page of a target (`lib/ai/review.ts`): one line for each open finding, at most
      80 with the most severe first, ten to look at first and proposed groups. A group is shown as one only
      when a person accepts it (link kind `grouped`), and can be taken apart. **A proposed test** is `check`
      in the answer about one finding, words for a person: **the verifier does not run it.** **A draft
      diff** is `patch`, only for lines that were read. Proven with OpenAI `gpt-6-luna` on the planted
      target: the explanation was kept, one sorting was refused for naming a number it was not given and
      the next was kept. Its reasons there mostly repeat the rating. **Repaired 2026-12-28,
      approved 2026-12-29,** after a review of that commit: an accepted group was not shown or counted as one anywhere
      but on the page of the finding in front; it could not be taken apart after a rating had changed;
      groups that share a finding could be accepted together; and a draft diff was not held against the
      lines the model was given. Now one rule (`db/behind.ts`) decides for the list, the counts, the
      comparison and the report, and a group holds only while the finding in front is open and in the list
      itself, so none is lost. A diff that does not fit the lines is left out and the page says so
      (`lib/ai/patch.ts`). Tests on the real database, rolled back: `tests/e2e/ai-groups.spec.ts`.)*
  - Group near-duplicates the fingerprint missed and propose the grouping for the user to accept.
  - Re-rank severity with context and say why, as a suggestion beside the rubric score. *(Built
    2026-12-25 for one finding, approved 2026-12-25: shown beside the finding, and the severity is never
    changed. Not built: ranking a whole list.)*
  - Judge whether a SAST finding is reachable or already sanitised, as a suggestion with the lines
    it relied on. *(Built 2026-12-28, approved 2026-12-28: `reachability` in the answer, "reachable",
    "cleaned" or "unclear", refused unless every reason cites the lines. Shown beside the finding; it
    changes and closes nothing. Not proven with a real model.)*
  - Write the plain-words explanation and the reproduction steps from the evidence. *(Built
    2026-12-25, approved 2026-12-25: the button "Ask the AI to explain" on a finding, `lib/ai/explain.ts`.)*
  - Draft a fix (a diff or a code snippet) the user reads and applies. *(Built 2026-12-25 as sentences,
    approved 2026-12-25. Not a diff.)*
  - **Propose a test.** It may suggest a check for the verification stage to run. Only a
    deterministic verifier's result can create or confirm a finding (Rule 5).
- [x] Every AI sentence carries a link to the finding evidence it used. Output is marked "AI" until
      the user has read it. A test asserts the AI can never emit a finding id that no tool created.
      *(Built 2026-12-25, approved 2026-12-25: `lib/ai/answer.ts`. Every sentence names F or the evidence it
      rests on, and an answer with one sentence that names nothing, or evidence that was not given, is
      refused whole. The form is closed: it has no field for a finding, a status or an action, and an
      answer that carries one is refused. What is kept is stored in `findings.ai` and nowhere else,
      marked AI and "not read by a person yet" until a person presses "I have read this". Every request,
      refusal, reading and removal is in the audit log with the model and the number of tokens, never the
      text. `tests/unit/ai.test.ts`, 16 tests.)*

**Done when:** with AI on, a raw list comes back grouped, ranked and explained, each explanation
traceable to its evidence, and with AI off the product is whole and the list is still complete.
`docs/completed/PHASE_7_COMPLETE.md`.

---

## Phase 8: Network services and infrastructure
*Goal: the same care for what listens beside the web app.*

- [x] **Open ports, by the proxy itself** *(built 2026-12-25, approved 2026-12-25, and not what this
      phase first named: see why below)*. The step `network` of Standard and Deep. The egress proxy
      opens one TCP connection to each port of a list, on the host of the target and on no other
      (`scanner-images/egress-proxy/ports.ts`, command `ports`, image `0.36.0`): the host has to be one of
      the scope, the address is the one the proxy already uses for it, and only the port varies, so no
      tool is handed a way to another host. It reads what a service says by itself, and sends one line
      that only reads to four services that wait for the client, each only on its usual port: `PING` to
      Redis, `version` to Memcached, a GET to Elasticsearch and to the Docker API. Standard asks 66 usual
      ports of services, Deep every port up to 1024 as well. It keeps to the rate and the request budget
      of the scan. **Why not naabu:** a tool in a container would need a relay that takes a port from
      the tool, and the version detection of naabu (`-sV`) uses the probe file of nmap, whose licence is
      the reason nmap is on hold. Naabu was dropped on 2026-12-29, see below.
      Proven in the real proxy image against `scanner-images/dev-targets/network.compose.yml`: it found
      the open Redis, the old SSH banner and the FTP greeting, kept the safe twin to an open port, and
      refused a host outside the scope and a list that is no list of ports. `tests/unit/network.test.ts`,
      19 tests. **Proven by a whole scan on 2026-12-28:** a Standard scan of the agent portal asked 65
      ports in 2 seconds and found 7 open. **What that scan found wrong, repaired the same day, approved
      2026-12-28** (image `0.38.0`): for a target on this computer the proxy goes through the gateway of
      Docker, which also reaches what listens on the loopback address alone, so Redis and Memcached that
      no other machine can reach were reported as high. The proxy now asks each open port again on the
      network addresses of this computer (private addresses only, and only for such a target): a port
      that answers there keeps its severity, and one that is refused there is low or information and says
      "on this computer only". A retest on the same day rated 135 and 445 as reachable from the network
      and the other five as this computer only, under the same findings. A refusal on Windows takes about
      two seconds, so this question waits four. **Repaired 2026-12-28, approved 2026-12-29** (image `0.39.0`):
      "on this computer only" was also said when one address refused and another gave no answer, or when
      there were more addresses than it asked. It is said now only when every address refused. Networks
      inside this computer (WSL, containers, virtual machines) are not asked, and IPv6 is not either.
      Limits: TCP only; a service on a port outside the list is not looked for; the version of a
      service is only what it names itself.
- **Dropped 2026-12-29, on the owner's word: `naabu`.** The proxy's own port check does its work without
      handing a tool a way to a port. If a scan ever has to ask all 65,535 ports, the proxy's list is made
      longer. **`nmap` is on hold:** its
      licence counts software built to run it and parse its results as a derivative work, which
      matters as soon as Qaphela is given to anyone else. Compare openly licensed fingerprinting
      tools first, and take legal advice before choosing nmap.
- [x] **Traffic of a disposable target (TShark):** for a target that runs in Docker on this machine and
      is marked disposable, capture what the target itself sends: DNS, unexpected outbound
      connections, plain-text credentials and database traffic, joined to the scan step that caused
      them. The capture container needs a network privilege the sandbox removes, so it is its own
      image, attached only to that target's network, with no route out. Captures are redacted, size
      limited and deleted after they are parsed. Scan traffic does not need this: the proxy sees it.
      *(Built and approved 2026-12-29.)* The image `scanner-images/capture` (`0.1.0`) stands in the
      network of the target's container, the only place where this can be read, with the capability
      NET_RAW and no other. `startCapture` in `lib/docker/run.ts` is the one function that gives it, and it
      refuses where any network of the target is not internal, because the capture would have the target's
      way out. The step `traffic` is the last of a scan and is in the plan only for a container that is
      marked disposable. Passwords, queries and contents are taken out inside that container
      (`facts.ts`), the packets are in its memory only, in two files of 8 MB that are written over, and
      are gone with it. Findings: `traffic:plain-database` and `traffic:plain-credentials` (low, because only
      containers beside it can listen there), and `traffic:outside-name` (information; low, with low
      confidence, where only a scanner's own requests brought it about). Each names the steps during
      which it was seen, which is when and not proof of why.
      Proven 2026-12-29 by two whole scans of `scanner-images/dev-targets/traffic.compose.yml`: all four
      planted cases found, none on the twin that uses TLS, and none of the planted passwords anywhere in
      the database. A target that restarts makes the step fail, so nothing counts as gone.
      Limits: a target on a network with a way out is not read, so an outside connection is seen by the
      name it looks up and not by a bare address; a service it does not know (Oracle, Kafka, RabbitMQ) is
      listed as a connection only; a finding is not retested alone; and no real application was read yet.
- [x] **`nuclei` network templates** against the detected services (non-intrusive set by default).
      *(The list was reviewed and accepted by the owner on 2026-12-29: `docs/NUCLEI_NETWORK_TEMPLATES.md`.
      11 checks that only read, and 2 that see whether a service asks for a password without sending one.
      The proxy sends them, and not nuclei.)*
      *(Built 2026-12-29, approved 2026-12-29, image `0.40.0`: `scanner-images/egress-proxy/hellos.ts` holds the
      questions and reads the answers, and only an answer in the service's own protocol counts. Findings
      `network:no-password:<service>` and `network:mail-without-tls`. Standard asks 71 ports.
      **Proven by two whole Standard scans** of `scanner-images/dev-targets/services.compose.yml`: all 13 planted
      mistakes found on the open host, and nothing but open ports on its safe twin, which also has a web
      server on the ports of Docker and Elasticsearch and an echo server on that of Dubbo. No planted
      secret was in the database. **Repaired on the way:** any web server on port 2375 was reported as an open
      Docker API, critical; a web server on the port of a database was called "usually" that database; and a
      service that answers in its own protocol is now named for certain.
      Limits: Dubbo and the Checkmk agent are stand-ins; the 4 services asked before are proven with real
      Redis and Docker answers, and with written ones for Memcached and Elasticsearch; each question is
      asked only on the usual port of its service, and not through TLS.)*
- [x] Observations of category `network`: an unexpected open port, a database or cache reachable without
      authentication, an outdated protocol. **"A service with a known CVE" is skipped for now** (2026-12-29,
      on the owner's word): it would rest on the version a service names, and a distribution repairs a
      version without changing its number, so it would often be wrong. The report says that the version of
      a service is not checked beyond what it names itself.
      *(Built 2026-12-25, approved 2026-12-25, without "a service with a known CVE":
      `lib/engine/normalisers/network.ts`. `network:no-password:<service>` (seen: high, the Docker API
      critical), `network:plain-protocol` (FTP, Telnet, POP3, IMAP, SSH protocol 1), `network:old-ssh`
      (read from the version the server names, confidence low, and it says that a distribution can repair
      a version without changing its number), `network:open-port` (a database, a cache or a queue medium,
      a port for managing the host low, anything else info). A service that did not name itself is called
      "usually" what its port is known for. On this machine an open port is info, with the reason.)*
- [x] **Container images:** `trivy image` for a project's own images when it names them. *(Built
      2026-12-28, approved 2026-12-28: up to five images on the project (migration `0030_project_images`), the
      step `trivy-image` of Standard and Deep. Each image is saved from the Docker of this computer
      (nothing is pulled), read by the pinned Trivy with no network and the database read-only, and the
      archive is deleted. A finding of an image is apart from the same advisory in the source. Proven by a
      whole scan: `node:24-alpine` 41 known vulnerabilities, Juice Shop 177, and a name that is not there
      said as not checked. **Not checked:** Java archives, and secrets or settings inside an image.
      **Repaired 2026-12-28, approved 2026-12-29:** when one image could not be read and another was, the
      findings of the first were called "not seen again", and the report did not name it and still said that
      images are not checked. The step now keeps which images it read. Proven by two scans of the planted
      target: with the Juice Shop image missing, its 177 findings are "not looked for" and none is gone. A
      retest of an image no longer crawls the target, the step runs when the request budget is used up, and
      a worker removes the saved images of one that died.)*
- [x] A known-answer compose with planted services (an open Redis, an old SSH banner) *(built
      2026-12-25, approved 2026-12-25: `scanner-images/dev-targets/network.compose.yml`, one host with a web
      page, Redis without a password, an SSH server that names an old version, a server that greets as
      FTP and a safe twin; `network.ports.yml` publishes them on this machine for a whole scan)*.

**Done when:** a scan of the planted compose finds each planted service issue, and a port scan
never touches a host or port range outside the registered scope.
*(Met for the open ports on 2026-12-28, by a whole Standard scan of the compose as a container target
`http://planted-web/`, in its own project without a source, in 1 minute: Redis without a password
high, the FTP greeting and the old SSH banner low as on this machine, the safe twin an open port only.
The refusal of a host outside the scope was proven before, in the real image and by the tests. The
phase stays open for the unticked items above.)*
`docs/completed/PHASE_8_COMPLETE.md`.

### 8B. A cloud account, read-only (added 2026-12-16)
*Goal: the questions a bank asks first. Who is an administrator, is a second step on, how old are the
keys, what is open to the internet, and is anybody logging it?*

- [ ] **A design review before any code.** A cloud account is not a web target: it has no base URL, it
      needs a credential of a new kind, and its addresses belong to the provider. One provider
      at a time, each proven before the next: AWS, then Azure, then Google Cloud.
- [ ] **An existing tool in our sandbox.** First candidate: Prowler (Apache-2.0; AWS, Azure, Google
      Cloud). Check its licence, image and output format before choosing it.
- [ ] **The credential is what makes it read-only.** Many cloud APIs use POST to read, so the proxy's
      method rule cannot tell reading from changing. Only a role with the provider's own read-only
      policies is accepted, short-lived where the provider offers it. The scan first asks what the role
      may do, and refuses to run with one that can write.
- [ ] **A proxy allowlist of its own:** the API addresses of that provider and account, nothing else. It
      is never mixed with the scope of a web target.
- [ ] **The first checks:** administrators without a second step; keys that are old or never used; roles
      that can do everything; access given to other accounts; storage, databases and admin ports open to
      the internet; logging that is off or can be deleted; secrets in plain settings; backups that are
      missing or not protected from deletion.
- [ ] Account numbers and names of people are kept out of logs. The findings say what is open, and are as
      sensitive as a credential.

**Done when:** a throwaway account with each weakness planted gives every finding, a clean one gives
none, a credential that can write is refused, and the provider's own log shows only reading.

---

## Phase 9: Reports and export
*Goal: something to hand to a colleague or keep as a record.*

- [ ] **A scan report** as an HTML document with a print stylesheet, then a stored PDF: the target,
      the profile, the tool set and digests, the findings by severity with evidence, a summary.
      *(Carried from Phase 5: the report also says which labelled route each finding reaches, and
      holds the comparison with the scans before it.)*
      *(Built 2026-12-25 without the stored PDF, approved 2026-12-25: `/scans/<id>/report`, linked from an
      ended scan and from Reports. One object, `ScanReport` (`lib/report/scan-report.ts`,
      `lib/report/load.ts`), is what the page and every export are written from. **What was not tested
      stands before the findings** (`lib/report/not-tested.ts`): the steps that did not run or failed and
      why, what a step said it could not do, what the profile leaves out, the routes of the source that
      were never asked, the routes the access comparison did not open, by reason, what was held back for
      a person, the request budget, hosts outside the scope, the findings no second method confirmed, and
      last what no scan of this kind tests. It is made only from what the scan kept. On a real scan of
      1,079 findings it gave 20 such groups and was built in 1.2 seconds. Seen on a development server
      on screen and in the print view; **not on a production build and by no end-to-end test yet**.)*
- [ ] **A target-over-time report:** what was found, fixed and newly introduced across scans.
- [ ] **Machine export:** the findings as JSON and as SARIF, CSV for a spreadsheet, the SBOM as
      CycloneDX. Findings carry their CWE and OWASP Top 10 mapping where the tool supplied it.
      *(Built 2026-12-25, approved 2026-12-25: `/api/scans/<id>/export?format=json|sarif|csv|not-tested`.
      JSON is the report object (`qaphela.scan-report/1`). SARIF 2.1.0 (`lib/report/sarif.ts`): the level
      from the severity and no made-up score, a stable fingerprint, the state against the scan before, a
      suppression for a finding a person marked false positive or accepted, and what was not tested as
      notifications of the run; a real file of 1,079 results was valid against the official schema. CSV
      (`lib/report/csv.ts`) guards a cell that a spreadsheet would run as a formula. Not built: the link
      to the CycloneDX SBOM from the report, and the OWASP Top 10 mapping.)*
- [ ] **Compliance mapping:** findings are mapped to OWASP ASVS, PCI DSS, ISO 27001 and **SARB Directive 1
      of 2024** (payment institutions in South Africa; mainly 5.1.3 and the testing section) controls by a
      versioned table a person maintains, from the CWE and the category. The report says which
      controls had evidence against them, which were tested without a finding, and which a scan cannot
      test. It never says that a target complies: a scan cannot show that. It also says what a scan does
      not replace, such as the external scans PCI DSS wants from an approved vendor.
- [ ] **An incident record:** what happened and when, what it touched, how long it may have been open,
      whose data, what was done, who leads. Finding dates help to say when a weak point was first *seen*,
      never when it began. It keeps two clocks, 24 hours to tell SARB and 48 hours for the report
      (Directive 1 of 2024, 5.2.1), and exports a draft with the fields the directive and a bank ask for.
      **A person checks it and sends it. Qaphela sends nothing.** It holds no card or personal data.
- [x] Every export is audited *(built 2026-12-25, approved 2026-12-25: `report.exported` with the format, and `report.opened`)*.

**Done when:** a scan produces a clean printable report and a valid SARIF file, the
over-time report shows the fix history for a target, and a mapped report lists what was not tested. `docs/completed/PHASE_9_COMPLETE.md`.

---

## Phase 10: States, small screens, the accuracy gate, the demo gate
*Goal: a stranger can walk the whole product with nothing broken. This is the Part A gate.*

- [ ] Loading, empty, running, failed, blocked (out of scope, Docker down) and read-only states on
      every screen (`DESIGN.md`).
- [ ] 360px and 820px passes, measured by a test that walks every route and fails on sideways
      scroll. Dark theme pass. Print pass on a report. Keyboard pass and an accessibility sweep.
- [x] **Accuracy as a tracked number:** one command scans every known-answer target and writes
      precision and recall per category against the expected list. A drop fails the run.
      *(Built and approved 2026-12-29: `npm run accuracy`, in `tests/accuracy`. 23 whole scans, 14 applications
      with planted mistakes and 9 without, in about 25 minutes. The numbers, what was missed and what is not
      measured go into `docs/ACCURACY.md`, which the command writes with `-- --accept`. The first accepted
      numbers, of 2026-12-29: 123 of 123 planted mistakes found and no false alarm. With one rule renamed on
      purpose the command said what was missing and what was reported wrongly, and ended with an error. The right answers are taken from what each
      fixture says it plants, never from what a scan reported. What nobody explained counts as a false alarm.
      A scan with a step that failed is never a good result.
      **Its first runs found two false alarms, both repaired:** ZAP took account numbers for timestamps, and took
      the identity number of a South African born in 1967 for a Maestro card, rated High and sure.
      **Not in it:** the tests that change something, TLS, container images, attack paths, whether a severity is
      right, and real applications such as crAPI, of which nobody has a complete list. The numbers
      are of mistakes we planted ourselves, so they are no promise for an unknown application.)*
- [x] **Accuracy on a real application of others:** OWASP Juice Shop v20.5.0, measured against a list of right answers
      that was written before the scan and not changed after it.
      *(Built and approved 2026-12-30: `npm run accuracy -- --only juice,juice-code`, about 90 minutes. The 118
      published challenges are 68 weaknesses, or left out with a reason. **Deep, signed in as two customers: 4 of 44
      found from outside, 9 of 68 with the source.** The numbers have a section of their own in `docs/ACCURACY.md`.)*
- [ ] **What Juice Shop showed, in the order of what it should give.** Each repair needs a planted mistake and a safe
      twin of our own first, so that it is not made for Juice Shop alone.
  - [ ] The crawl finds 11 API addresses and never the basket, the users or the feedback: the addresses in the scripts
        of the page are put together from parts and are not read. The access table and the signed-in attacks can only
        look at what the crawl found (3 addresses for one customer, 1 for the other).
  - [ ] The source rules do not know Express: no routes, no missing sign-in check, no rule for MongoDB. The SQL rule
        misses `models.sequelize.query`, because it takes only a name that is exactly `sequelize`. The redirect rule
        misses a request that is taken apart in the brackets of the function (`({ query }, res)`).
  - [ ] Folders that list their files: `/ftp` was found and not asked. Addresses that do not exist took places among
        the 10 folders, an address without a slash at its end is not taken for a folder, and the list that Express
        writes ("listing directory") is not known.
  - [ ] Fewer reports that help nobody: 63 values in tests, 36 in example files, a stream of events taken for a page,
        public numbers taken for secrets.
- [ ] A written demo script in `docs/DEMO.md`: register a target, scan, triage, fix, re-scan, see
      the diff, export.
- [ ] `docs/completed/PART_A_COMPLETE.md` including the accuracy and false-positive numbers.

**Done when:** someone who has never seen it follows the demo script unaided and reaches an exported
report, in either theme, on a laptop and a phone, with no dead end. **Part A gate.**

---

# PART B - A REAL SERVICE (Phases 11 to 15)

*Goal: the same scanner, behind accounts, scheduled, wired into CI, able to tell you what changed.*

---

## Phase 11: Accounts, projects as tenants, roles
- [ ] Better Auth: email and password, verification, reset. TOTP 2FA for owners.
- [ ] Projects become the tenant boundary. `project_id` is already everywhere; add the membership
      model, the three roles (owner, engineer, viewer), and route and action guards per role.
- [ ] Row-Level Security on every project-scoped table, forced, with the request path running as a
      role that cannot bypass it. A test proves no context means no rows and project A cannot read
      project B.
- [x] **Platform settings, for the platform admin only.** The first one is **"Require ownership
      proof for targets"**, off by default. When it is on, a target must prove ownership (a DNS TXT
      record or a token file under `/.well-known/`) before it can be scanned. When it is off,
      registering the target is the authorisation, as in Part A. Changing the switch is audited.
      *(Built 2026-12-22, before the rest of this phase, approved 2026-12-25. `lib/ownership/proof.ts` and
      `check.ts`, the panel "Ownership" on the page of a target, the switch on Settings, the table
      `platform_settings`. Decided with the owner on 2026-12-22: the proof is asked of a private
      address too, and only this computer itself and a named container are left out; it is asked for
      again before every scan and retest; one proof serves every level of testing. Until accounts
      exist, the one local user is the platform admin. Unit tests, and the refusal and the pass were
      run against the database in a transaction that was rolled back. No proof in a browser yet.)*
- [ ] **Company single sign-on** for Qaphela's own users: OpenID Connect and SAML, per organisation,
      with a setting that turns passwords off. **SCIM** adds people and removes them: someone removed
      in the company's directory loses their sessions and API tokens at once, not at the next sign-in.
      One break-glass owner account stays, with 2FA, and its use is always audited and notified.
- [ ] **A tamper-evident audit log:** each row holds a hash over itself and the row before it, and the
      application's database role can add rows but not change or delete them. A command checks the
      chain. The latest hash is written regularly to a place outside the database, because a chain
      alone does not stop someone who can rewrite all of it.
- [ ] The single-user Part A mode stays available behind a flag for local use.

**Done when:** each role signs in to the right view, a viewer is refused a scan by the server not
just the screen, a second project's user sees none of the first's scans or findings, and with the
ownership switch on an unproven public target is refused a scan. A user removed through SCIM is
refused on the next request, and an audit row changed straight in the database is found by the check.

---

## Phase 12: Scheduling and CI integration
- [ ] **Scheduled scans:** a target can run on a schedule (the weekly or nightly safe profile).
- [ ] **Allowed scan hours** per target, with a time zone. Outside them a scan waits, and one that is
      still running when they end stops cleanly and says what was not tested. The worker decides this,
      not the screen.
- [ ] **An emergency stop** for one target, one project or everything. It closes the egress proxies
      first, so no request leaves from that moment, then stops the containers. Nothing starts again
      until a person lifts it. Both are audited.
- [ ] **Back off by itself:** a scan slows down, then pauses, when the target's answers become much
      slower or turn into errors. *(Seen needed on 2026-12-15: a Deep scan brought Juice Shop to more
      than 40 seconds for one sign-in.)*
- [ ] **A CI entry point:** a GitHub Action (and a plain webhook) that triggers a scan of a target
      on a push or a pull request, waits for it, and **fails the build when a new finding at or
      above a chosen severity appears**. The SARIF export feeds the platform's code-scanning view.
- [ ] **Notifications:** a summary to email (and later a chat webhook) when a scheduled or CI scan
      finds something new at or above a threshold. Never a secret in the notification body.

**Done when:** a push to a test repo triggers a scan that fails the build on a planted new high-
severity finding and passes when it is fixed, a scheduled scan runs overnight and is waiting
in the morning, and the emergency stop ends all traffic to a busy target within 2 seconds, shown from
the target's own log.

---

## Phase 13: The triage workflow
- [ ] **Regressions:** a fixed finding that came back is called out in the diff.
- [ ] **Triage that sticks:** a false positive or accepted risk stays suppressed across future
      scans by fingerprint, with the note and who decided, until someone reopens it.
- [ ] **Ownership and due dates** on a finding, and an over-SLA view, so a team can work the list.
- [ ] **Jira and chat integration** (moved here from Part C): a person files a ticket from a finding,
      with its owner and due date, and the status is kept in step both ways. A ticket closed in Jira
      asks for a retest and does not mark the finding fixed by itself. Slack and Teams get a summary
      and a link. No evidence, request or credential is sent to either, unless the owner turns evidence
      on for that project. Their tokens go in the credential vault.

**Done when:** re-scanning after a fix shows the finding resolved, a suppressed false positive
stays quiet on the next scan, a regression is flagged, and a ticket closed in Jira leads to a retest.

---

## Phase 14: Hosting, scale and hardening
- [ ] The scanners run on a server (one box with Docker, or a small pool of runner containers),
      with a queue and concurrency limits so one big scan does not starve the rest. The worker
      reaches Docker through a restricted socket proxy, not the raw socket.
- [ ] **Hosted-mode egress rules:** the proxy refuses private ranges, link-local and cloud metadata
      addresses unless the instance is in local mode, and pins the resolved address for the length
      of the scan so a DNS change cannot move the target.
- [ ] **Key handling:** every stored credential names the key that encrypted it, so a key can be rotated
      while the system runs: new writes use the new key, a job re-encrypts the rest, and the old key is
      retired when nothing uses it. Each organisation gets its own data key, wrapped by a master key
      that can live in the customer's own service (AWS KMS, Azure Key Vault, Google Cloud KMS,
      HashiCorp Vault). Until then there is one key, `QAPHELA_SECRET_KEY`.
- [ ] **A scan agent** (moved here from Part C) that a customer runs inside their own network, so an
      internal app is scanned without being exposed. It makes outgoing connections only, has its own
      identity that can be revoked, and runs the same sandbox and egress proxy. The targets it may
      reach are also listed on the agent's side, so the service cannot point it at anything else.
      Credentials for internal targets can stay with the agent.
- [ ] Time caps per scan, and a reaper that removes any labelled container whose scan has ended.
- [ ] Security headers, rate limits, upload and input limits on the dashboard itself. Secrets out
      of the repo, keys encrypted, a test that fails on a tracked key.
- [ ] A load test: several concurrent scans, recorded times, the indexes the query plans ask for.
- [ ] An outside review of the dashboard's own security before anyone else's data is on it.

**Done when:** several scans run concurrently within recorded limits, a killed scan leaves no
container running, a key is rotated during a scan without losing a credential, an agent refuses a target
that is not on its own list, and the review's findings are closed or written down as accepted risks.

---

## Phase 15: Onboarding and launch readiness
- [ ] A first-run flow: connect Docker (or a hosted runner), create a project, register a target,
      run the first scan.
- [ ] Monitoring, uptime, error reporting with secrets scrubbed. A runbook: deploy, roll back,
      rotate keys, add a scanner image.
- [ ] Docs: what each scanner does, what each profile runs, how to read a finding, how to wire CI.
- [ ] The name decided, trademark and domain checked.

**Done when:** a new user goes from nothing to a first real scan result without help.

---

# PART C - ONLY WHEN NEEDED

- [ ] **More stack packs:** Django, Rails, Express, Spring, WordPress, each behind the Phase 6
      interface.
- [ ] **More scanners** as they prove their worth, each behind the runner interface and the
      normaliser. Candidates: Joern for cross-file data flow, a GraphQL checker.
- [ ] **Learned prioritisation** beside the rubric, only once there is enough triaged real data,
      only as a second opinion a person can see, never replacing the evidence.
- [ ] **More integrations** beside Jira, Slack and Teams (Linear, ServiceNow, a SIEM feed).
- [ ] **A shared finding knowledge base** across a team's projects, so a fix written once is
      offered everywhere the same bug appears.

---

# APPENDIX

## A. The scanner set (Part A), what each one is for

| Tool | Kind | Finds | Phase |
|------|------|-------|-------|
| httpx | recon | live hosts, technology fingerprint, basic exposures | 1 |
| katana | recon | the crawl: pages, forms, parameters, API routes | 2 |
| OWASP ZAP | DAST | injection, XSS, access control, headers, with request/response evidence | 2 |
| nuclei | DAST | known CVEs, misconfigurations, exposures, via a large template set | 2, 8 |
| testssl.sh | DAST | the full TLS and certificate report | 2 |
| schemathesis | DAST | API faults found by generating requests from the OpenAPI spec | 2 |
| out-of-band listener (our own) | DAST | callbacks from blind SSRF and XXE probes, kept local | 2 |
| access control engine (our own) | DAST | broken authorisation on objects, functions and fields, proven with markers and control requests | 3 |
| Opengrep, our own rules | SAST | source-level bugs in JS, TS and PHP, with the file and line | 4 |
| trivy, osv-scanner | supply chain | vulnerable dependencies and fixed versions; trivy also config files | 4 |
| syft | supply chain | the SBOM (CycloneDX) stored with each scan | 4 |
| gitleaks | secrets | leaked keys and credentials in the repo and its history (redacted) | 4 |
| config (our own) | DAST | headers, cookie flags and CORS (3); exposed .git/.env, listings, debug pages (4) | 3, 4 |
| headless browser, our own conditions (verify) | verifier | confirm or refute a candidate; never used for discovery. `dalfox` and `sqlmap` were weighed and left out (Phase 5) | 5 |
| network (our own, in the egress proxy) | network | open ports of the target's host, and services that answer without a password | 8 |
| TShark | network | what a disposable Docker target itself sends | 8 |

Each is a Docker image pinned **by digest**, run in the sandbox through `lib/runners/`, reaching
the target only through the egress proxy, normalised by `lib/engine/`.

**Left out on purpose:** nikto (noisy, overlaps nuclei and ZAP), grype and `npm audit` (the same
advisories trivy and osv-scanner already report), CodeQL (its licence does not cover private code
without a paid plan), Semgrep's rulepacks (internal use only), Burp as an engine (licensed per
person; its recorded traffic can be imported), ZAP's access control add-on (no sign that it works with
the Automation Framework we run ZAP under), naabu (the proxy asks the ports itself), and nmap until its
licence question is settled.

## B. Scan profiles

| Profile | Runs | Intrusive | Default |
|---------|------|-----------|---------|
| Recon | httpx, katana, config, testssl | no | |
| Standard | Recon plus ZAP passive, nuclei (templates that send only GET, HEAD and OPTIONS, less those in quarantine), schemathesis (read-only), all SAST and supply chain | no | yes |
| Deep | Standard plus ZAP active scan, nuclei intrusive templates, the out-of-band SSRF probe, the second method for SQL injection | yes (opt-in, rate-limited) | |
| Authenticated | any of the above, with scan identities (Phase 3); adds the access control and session checks | as chosen | |
| Write tests | not a profile: a separate setting on a target marked disposable (Phase 3D) | yes (its own confirmation) | |

Nothing destructive may run in any profile (Rule 7). For nuclei on Deep that is not true yet: see "Scanner probes
that change something" in 3F. "Intrusive" means active probing that sends
crafted but non-destructive requests, and it is always opt-in and labelled.

The egress proxy holds each profile to its request methods (built in Phase 2): Recon and Standard
may send GET, HEAD and OPTIONS; Deep may also send POST; no profile may send PUT, DELETE or PATCH.
A request that asks for another method in a known override header or field is held to the same rule.
The one planned exception is the write step of Phase 3D, on a disposable target, to its own canaries.
Saving a target on Deep needs a ticked confirmation, checked on the server.

## C. Known-answer targets (the planted bugs)

| Target | For | Proves |
|--------|-----|--------|
| OWASP Juice Shop (Docker) | DAST, authenticated | the dynamic scanners find the planted web vulnerabilities |
| crAPI (Docker) | access control, attack paths | broken object and function level authorisation, and a leaked id that opens another user's vehicle |
| The planted app, a vulnerable and a fixed copy | access control | every planted case is found, and the fixed copy stays silent |
| A small DVWA-style PHP app (Docker) | DAST, Laravel/PHP pack | PHP-side dynamic and framework checks |
| A checked-in vulnerable repo (JS/TS and PHP) | SAST, deps, secrets | source bugs, vulnerable packages, a leaked key in history |
| A small payment app, a vulnerable and a fixed copy, with our own stand-in provider | payments | every planted payment flaw is found, and nothing reaches a real provider |
| A throwaway cloud account with planted weaknesses | cloud | each is found, and only reading was done |
| A planted-services compose | network | open and outdated services are found |
| Your own Next.js app | the real thing | a true, short, useful list |

Every scanning phase is proven against the relevant known-answer target, and the find rate and the
false-positive count go in that phase's document.

*Last updated: 2026-12-16 · v0.5 · Qaphela (working name)*
