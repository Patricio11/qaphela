# Phase 5 in progress: verification, attack paths and risk scoring

Phase 5 is built after Phase 4A and before 4B (ROADMAP.md). Its goal: turn what many tools say into one clean,
proven, ranked list, and show how the findings connect. This page records each item as it is built.

## One weakness that several tools reported (built 2026-12-18, waiting for review)

ZAP, nuclei, httpx, testssl and our own checks each report some things in their own words and at their own place.
ZAP names the cookie, nuclei says "a cookie" at the front page. testssl speaks of the host, ZAP of an address. No
fingerprint can be the same for those, so the list showed one weakness two or three times. Now it shows it once.
One migration (`0016_same_weakness`): a column `about` and an index on `finding_links`. No new step, no new image,
and nothing more is sent to a target.

### What was decided

- **A table that a person wrote, and nothing else.** Two findings are the same weakness only when the rules that
  reported them stand in one line of `LINES` (`lib/engine/same-weakness.ts`). Nothing is worked out from titles, from
  CWE numbers or from words that look alike. A rule that is not in the table is joined to nothing.
- **Nothing is merged, removed or changed.** Each tool's finding stays a finding, with its own words, severity,
  status and evidence. One of them stands in front, and the others are shown under it. A link that turns out wrong
  costs nothing: take the rule out of the line, and the next scan takes the link away.
- **Who stands in front.** Our own check, because it says what it asked, what came back and why the severity is
  what it is. Then ZAP, which names the address and the parameter. Then httpx and testssl. Then nuclei. Of two that
  say it equally well, the older.
- **No severity moves.** The finding in front keeps its own. What the other tool rated it is shown beside its name.
  Weighing signals is a later item of this phase.

### What was built

- **The table** has eight lines:

  | Weakness | Rules | What must also be equal |
  |----------|-------|-------------------------|
  | A cookie that scripts can read | `headers:cookie-httponly`, `session:cookie-httponly`, `zap:10010`, `nuclei:cookies-without-httponly` | the name of the cookie |
  | A cookie that is also sent without encryption | `headers:cookie-secure`, `session:cookie-secure`, `zap:10011`, `nuclei:cookies-without-secure` | the name of the cookie |
  | A cookie that other sites can send along | `headers:cookie-samesite`, `session:cookie-samesite`, `zap:10054`, `nuclei:missing-cookie-samesite-strict` | the name of the cookie |
  | No Strict-Transport-Security header | `headers:hsts`, `zap:10035`, `testssl:HSTS` | nothing more |
  | The Server header gives the exact version | `zap:10036`, `httpx:server-header` | nothing more |
  | The `.git` folder can be downloaded | `config:git-folder`, `zap:40035`, `nuclei:git-config` | the folder that holds `.git` |
  | A file of settings can be downloaded | `config:env-file`, `zap:40034`, `zap:40035` | the route |
  | A folder lists its files | `config:directory-listing`, `zap:10033`, `zap:0` | the route |

  The server (host and port) must be the same in every line. A ZAP rule also stands for its numbered forms
  (`zap:10054-1`).
- **A finding that names no cookie stands behind every one that names one.** Two findings that name two cookies
  are two weaknesses and are not joined.
- **A finding never stands behind one that the last scan did not see any more.** So a weakness that one tool still
  reports does not go out of sight behind a finding that is no longer there.
- **No chains.** What stands behind another leads nothing.
- **After every scan** the findings of the target are compared again, also after a scan that failed or was stopped
  (`lib/scan/same-weakness.ts`). The links are written new each time, in one transaction.
- **The list, the scan's page and every count** leave out a finding that stands behind another (`standsBehind` in
  `db/queries.ts`). The row in front has a tag for each tool that reported the weakness. A filter by a tool finds
  the row in front too. On the page of an older scan a finding is left out only when the one in front was seen by
  that scan as well.
- **The finding page** of the one in front has a panel "The same weakness, as other tools reported it", with each
  other finding's title, tool, severity, the reason and the evidence. The page of the other says under its title
  where it went.

### How it was proven

- 31 unit tests of the rule (`tests/unit/same-weakness.test.ts`): each line of the table, and what must not be
  joined: two cookies, two servers, two ports, two folders, a `.git` folder reached through a fault of the server's
  paths, a file named `.gitignore`, a rule that only begins like one of the table, a tool without a rank.
- Safeguards were broken on purpose, one at a time. Of the first 35, a test failed for 24. Of the other 11, eight
  were checks that did nothing another check did not do, and were removed. Two were real gaps and got a test (a
  file whose name begins with `.git`, a host written with capitals). One was a choice that the tests did not pin
  down, and it was made simpler: a finding that names no cookie stands behind every finding in front, not only
  behind those of the best tool. After that: 29 broken, 29 caught.
- `tests/e2e/phase5-same-weakness.spec.ts`: whole Standard scans of the planted app, 3 tests. The first run failed
  on what the test took for granted about the site, not on the joining. It passes now:
  - nuclei's finding of the cookie's SameSite stands behind the one of our own check and ZAP, httpx's finding of the
    Server header behind ZAP's, and nuclei's finding of the `.git` folder behind our own.
  - The other weakness of the same cookie is joined to nothing, and nothing leads that stands behind another.
  - The list, the scan's page and the count show each weakness once. A filter by nuclei still finds the row.
  - Both pages say what they should (`screenshots/phase-5/p5-same-weakness.png`).
  - A second scan writes the same links, none twice.
- **The older whole-scan tests whose lists this touches** were run again: Phase 2, Phase 3 and the two last of 4A.
  One line of the Phase 2 test had to change, and for the right reason: on a Deep scan ZAP asks for `.git/config`
  too ("Hidden File Found"), so nuclei's finding now stands behind ZAP's and the list shows the file once. That is
  the very case the roadmap names.
- **Found on the way, and not changed:** our own check of the `.git` folder asks for `.git/HEAD` only. The planted
  app hands out `.git/config` and not `HEAD`, so only nuclei finds its folder. The test puts a `HEAD` in front.

### What it still cannot do

- **Only the eight lines.** Everything else that two tools say twice is still listed twice. Each new line needs a
  person to say that the two rules mean the same.
- **nuclei's one finding of all missing headers is not joined.** It names more headers than any other finding
  covers, so no finding can stand in front of the whole of it.
- **nuclei's SameSite template also matches a cookie that is set to "Lax".** Where one cookie has no SameSite and
  another has "Lax", nuclei's finding stands behind the first, and what it said of the second is only on its own
  page.
- **A status is not carried over.** When a person marks the finding in front as a false positive, the ones behind
  it stay behind it and keep their own status.
- **An error page and what a visitor is handed are not joined** to ZAP's findings of the same kind. They are often
  about another page, and joining them needs more than a rule name.
- **The numbers of ZAP's rules for a file of settings and a folder that lists its files** (40034, 10033, and 0 for
  the active form) were checked against ZAP's own pages of alerts on 2026-12-18. No scan here has reported one of
  them yet beside our own check, so those two lines are proven by unit tests only. ZAP's rule for a hidden file
  (40035) was seen in a whole scan.
