# Phase 3 in progress: identities, access control and session testing

Phase 3 ships in four parts (ROADMAP.md). This page records each part as it is built. It becomes
`PHASE_3_COMPLETE.md` when 3D ships.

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

**Signed-in steps** run last: sign in, crawl, and on Standard and Deep a passive ZAP pass over only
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
