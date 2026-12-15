# Phase 1 complete: Projects, the target registry, and the scan runner

Shipped 2026-12-15. Roadmap v0.2.

## What shipped

**Projects** (`/projects`). Create and edit a project: name, stack, optional repo path (checked to
exist on this machine; nothing reads it until Phase 4). The current project is shown in the rail
head and switched on the Projects screen. Every project-scoped screen reads the current project.

**The target registry** (`/targets`). Register, edit and remove targets. A target is a name, a base
URL, a path scope, a profile and notes. The scope is derived by `lib/targets/validate.ts`: the base
URL's host and port, under its path or the path prefixes typed in. The form refuses a URL that is
not http or https, one with credentials, one with a query string, a prefix that climbs out with
`..`, and prefixes that would exclude the base URL itself. Deep is listed but cannot be chosen
until it exists. Removing a target asks first and says it deletes the scans and findings.

**Scans.** A scan is a pg-boss job run by the worker (`lib/scan/run-scan.ts`). It records the
target snapshot, the profile, the images by digest and id, start and end time, a status, and a
summary (requests the proxy allowed and refused, observations, new findings, findings seen before).
Only a target id can start a scan; there is no path by which a typed URL is scanned. One scan per
target at a time.

**Cancel.** A queued scan is cancelled on the spot. For a running scan the dashboard sets a flag,
the worker sees it within a second, kills the scan's containers and ends it as cancelled.

**httpx through the whole pipe.** Scan network, egress proxy, sandboxed run, parse, scope filter,
normalise, fingerprint, store. The normaliser (`lib/engine/normalisers/httpx.ts`) is pure and
produces four kinds of observation, each with its reason for the severity, a fix and references:

| Rule | Category | Severity |
|------|----------|----------|
| Technology stack can be identified | info_leak | info |
| X-Powered-By names the framework | info_leak | info, or low when it carries a version |
| Server header gives an exact version | info_leak | low |
| Served over plain HTTP on a non-local host | tls | medium |

**Findings stored once.** `lib/scan/persist.ts` finds a finding by target and fingerprint or creates
it, and adds an observation per tool per scan. A re-scan refreshes what the tools said and moves
`last_seen`; it never touches the triage status. A finding marked fixed that is seen again is
reopened with a history row.

**Redaction (Rule 9).** `lib/engine/redact.ts` masks cookie values, credentials, JWTs, AWS key ids
and secret-named values. Every log line a tool prints and every evidence block passes through it
before it is stored.

**Screens.** Projects, Targets (cards with scope, profile, last scan, open findings), Scans (the
list), the scan page (live steps and logs, cancel, findings, what was scanned), and a first
Findings list across the project. Finding rows lead with what and where, carry the severity rail
and mark, and open to the description, the severity reasons, the evidence block with a copy
button and the proving line marked, the fix and the references.

**Audit.** `project.created`, `project.updated`, `target.created`, `target.updated` (with the old
and new scope and profile), `target.removed`, `scan.started`, `scan.cancelled`, `scan.stopped`,
`scan.finished`, `scan.failed`.

## How it was proven

On a production build with the worker running, Windows 11, Docker Desktop 28.3.3.

| Check | Result |
|-------|--------|
| `npm run typecheck`, `npm run lint` | clean |
| `npm test` | 164 tests in 11 files, all passing |
| `npm run build` | compiles |
| `npm run test:e2e` | 18 tests, all passing (7 from Phase 0, 11 new) |

The new end-to-end tests drive the real interface against small servers the test starts on this
machine:

1. **Register and scan.** A target at `http://localhost:4390/old` is registered and scanned. The
   scan follows the same-host redirect to `/`, stores 3 findings, and the scan page shows them as
   first seen in this scan. About 5 seconds.
2. **Re-scan.** A second scan of the same target reports "0 new, 3 seen before". The Findings
   screen shows 3 findings, not 6, and the Scans screen shows 2 scans.
3. **Redaction.** The target sets a session cookie. Its value appears nowhere on the scan page:
   the evidence shows `set-cookie: sid=****; Path=/`, and the stored log line is masked too.
4. **Off-scope redirect.** A target whose front page redirects to `example.com` is scanned. The
   proxy log holds only requests to the registered host and no line mentions `example.com`.
5. **Cancel.** A scan of a target that never answers is cancelled while running. It ends as
   Cancelled and no container is left.
6. **A target that is down** fails with "The target did not answer at ... Check that it is running".
7. **A real Next.js app.** Qaphela scanned its own dashboard at `localhost:4310` and found
   `X-Powered-By: Next.js`, with the fix (`poweredByHeader: false`).
8. **Small screens.** No screen with data on it scrolls sideways at 1280, 820 or 360px.
9. **Edit and remove.** A target is renamed, then removed, and its scans are gone.
10. **Audit.** The audit log holds the expected row counts for every action above.

Also checked by hand: a target registered under a hostname the scanner container cannot resolve
itself (`host.docker.internal`) scans correctly, because the proxy does the resolving. A container
on an internal network plus the bridge can resolve public names (`example.com` resolved), which
closes the open DNS question from Phase 0.

Screenshots: `screenshots/phase-1/` (on this machine only, not in git) (projects, target form, targets, scan done, scan cancelled,
scan failed, the Next.js scan, scans, findings in light and dark, dashboard, the scan page at 360px).

## Bugs the tests caught, now fixed

- **A target that was down was reported as Done.** The proxy answers 502 on behalf of an
  unreachable host and httpx recorded that as the target's response. The runner now asks the
  proxy log, which the target cannot forge, whether the target itself ever answered.
- **The Projects table pushed the page sideways at 360px.** A screen-reader-only label escaped the
  table's scroll box. The table wrapper is now a positioning context.

## What was not proven, and what is known

- **Your own app at `localhost:3000` was not scanned.** I did not know whether it was running. The
  Qaphela dashboard stood in as the real Next.js app. Registering yours takes a minute.
- **No tool has yet tried to leave scope during a real scan.** httpx does not follow a redirect to
  another host, so in the redirect test the proxy never had to refuse anything. The refusal itself
  is covered by the proxy's unit tests and by the self-test. Phase 2's crawler is the first tool
  that will really push on it.
- **An HTTPS target has not been scanned end to end.** The CONNECT path is unit tested only.
- **No target outside this machine has been scanned.** Only name resolution was checked.
- **Path scope is not enforced inside HTTPS.** For an HTTPS target the proxy sees only the host and
  port, so a tool could request a path outside the prefixes. The runner still drops any result
  outside them. Host and port are always enforced.
- **A target has one host.** The scope is the base URL's host and port. Extra hosts for one target
  are not on the form yet.
- **Recon and Standard run the same thing today:** httpx. The form says so.
- **The Findings screen is a plain list.** Filters, search, the finding page and the status control
  are Phase 2. Nothing can change a finding's status from the interface yet.
- **The dashboard's own `X-Powered-By` finding was left in place** as the worked example when
  this phase shipped. It was fixed after Phase 2 (2026-12-15), and the test now checks that a
  scan no longer reports it.
- **CI has still not run.** There is no remote yet.

## Running it

```
npm run db:migrate       # applies 0001 (scan summary and cancel columns)
npm run build
npm run start            # the dashboard, http://localhost:4310
npm run worker           # in a second terminal
```

Create a project, register a target, press Scan.
