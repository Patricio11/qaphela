# Phase 0 complete: Foundations

Shipped 2026-12-15. Roadmap v0.2.

## What shipped

**Project.** Next.js 16 (App Router, no `src`), React 19, TypeScript 6 strict with
`noUncheckedIndexedAccess` and `erasableSyntaxOnly`. Tailwind v4 with the `DESIGN.md` tokens in
`app/globals.css`, both themes, set before first paint. The `components/ui/` primitives: button,
input, select, dialog, tooltip, toast, table, tabs, panel, local time. Two lint rules: no raw form
element outside `components/ui/`, and no reading the time outside `lib/clock.ts`.

**The spine.**

- Eleven tables in one migration (`db/migrations/0000_init.sql`): `users`, `projects`, `targets`,
  `scans`, `scan_steps`, `scan_step_logs`, `findings`, `observations`, `finding_links`,
  `finding_status_history`, `audit_log`. Timestamps come from the injected clock, never a database
  default. `project_id` is on every project-scoped table.
- `lib/engine/fingerprint.ts`: the four fingerprint rules (url, file, package, host).
- `lib/scope/`: `inScope()`, `scopeFromBaseUrl()`, `egressAllowlist()`.
- `scanner-images/egress-proxy/proxy.ts`: the egress proxy. One file, no dependencies, run directly
  by Node in its container and imported by the unit tests. It forwards plain HTTP and CONNECT only
  to allowlisted hosts and ports, enforces path prefixes on plain HTTP, never follows a redirect,
  maps `localhost` to the Docker host, and writes one JSON line per request.
- `lib/docker/`: image pins by digest, the engine and image health check, the sandboxed runner
  (non-root, read-only root filesystem, all capabilities dropped, no new privileges, memory, CPU
  and process caps, no network unless a scan network is given), internal scan networks, and a
  cleanup that removes everything carrying a scan's label.
- `lib/scan/`: the step runner with batched live logs, the egress proxy starter, the self-test.
- `worker/index.ts`: the worker, its own process. On start it fails any scan a dead worker left
  running and removes leftover containers and networks.
- `lib/audit/`: `logAction()`, called when a self-test starts, passes or fails, and on an image pull.

**The shell.** Rail (collapses at 820px, bottom tab bar at 640px), top bar, theme switch, Docker
dot and banner. A Dashboard that reads from the database. The Integrations screen with the Docker
health panel (engine version, each pinned image, its digest, present or missing, a Pull button)
and the self-test with live step logs. Screens that are not built say so and name their phase.

## How it was proven

All on a production build (`npm run build && npm run start`) with the worker running, on Windows 11
with Docker Desktop 28.3.3 (WSL2).

| Check | Result |
|-------|--------|
| `npm run typecheck` | clean |
| `npm run lint` | clean |
| `npm test` (Vitest) | 129 tests in 7 files, all passing |
| `npm run build` | compiles |
| `npm run test:e2e` (Playwright, Chromium) | 7 tests, all passing |

**The self-test, started from the Integrations screen and run by the worker** (about 9 seconds):

1. `hello-world` ran in the sandbox with no network; its output was captured (exit 0).
2. An internal network was created and the egress proxy started on it, allowing only
   `localhost:4310` under `/api/health`.
3. `httpx` on the scan network, with no proxy, asked for `http://example.com/` and got no
   response: the network has no route out.
4. `httpx` through the proxy asked for the dashboard's health endpoint and for
   `http://example.com/`. The health endpoint answered 200 (the request arrived with
   `Host: localhost:4310`, so the localhost mapping works). The proxy log shows both requests to
   `example.com` (a CONNECT to 443 and a GET to 80) refused, and no allowed request to any other host.
5. After cleanup, zero containers and zero networks carried the scan label.

The unit tests cover the same ground without Docker: the proxy refuses an off-scope host, a wrong
port, a redirect that leaves scope, a URL with credentials and a malformed CONNECT, and the
off-scope server in the test records zero connections.

Screenshots: `screenshots/phase-0/` (on this machine only, not in git) (`dashboard-light.png`, `dashboard-dark.png`,
`integrations-360.png`, `selftest-passed.png`).

## What was not proven, and what is known

- **CI has not run.** `.github/workflows/ci.yml` exists, but the repository has no remote yet. The
  same four commands pass locally as `npm run check`.
- **The end-to-end self-test is not in CI.** It needs Docker and the worker; it runs locally.
- **The proxy has only been exercised against a `localhost` target.** Reaching a named external
  host from the proxy container (DNS from a container on two networks) is first tested in Phase 1.
- **The proxy speaks HTTP and CONNECT only.** The scoped TCP relay that `testssl.sh`, `naabu` and
  `nmap` need is Phase 2 and Phase 8 work. Hosted-mode rules (private ranges, address pinning) are
  Phase 14.
- **A refused request looks like a 403 to the tool.** `httpx` reports the proxy's refusal of
  `example.com` as a result with status 403. The Phase 1 runner must drop any result whose URL is
  not in scope before it becomes an observation. Refusals carry the header `x-qaphela-egress: denied`.
- **Scans cannot be cancelled yet.** The runner accepts an abort signal; the control is Phase 1.
- **The worker uses the raw Docker socket.** Fine on your own machine; the restricted socket proxy
  is Phase 14.
- **Two design tokens changed.** `--ink-3` and `--sev-medium` were under AA as specified and were
  darkened; `DESIGN.md` records the old and new values.
- **A Windows quirk.** Vitest fails to load when the shell reports the working directory with a
  lower-case drive letter. `npm test` goes through `scripts/vitest.mjs`, which corrects it. Running
  `npx vitest` directly from such a shell will still fail.

## Running it

```
npm install
copy .env.example .env
npm run db:up            # Postgres in Docker, port 5433
npm run db:migrate
npm run images:build     # builds the egress proxy image
npm run build
npm run start            # the dashboard, http://localhost:4310
npm run worker           # in a second terminal
```

Then open Integrations, pull any missing image, and run the self-test.
