# Phase 5 in progress: verification, attack paths and risk scoring

Phase 5 is built after Phase 4A and before 4B (ROADMAP.md). Its goal: turn what many tools say into one clean,
proven, ranked list, and show how the findings connect. This page records each item as it is built.

## One weakness that several tools reported (built and approved 2026-12-18)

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
  *(Changed 2026-12-19 with the second part of attack paths: the check asks for `.git/config` when `HEAD` is not
  handed out, and the test no longer puts anything in front.)*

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

## The verification stage, first part (built 2026-12-18, approved 2026-12-19)

A scanner matches a text. "A script that I sent came back in the page." "This address answered with a git
configuration." Before anyone calls that confirmed, a second method tests the claim itself: is the answer really such
a file, did the script really run in a browser. No migration, no new image, and no new tool.

### What was decided

- **Three answers, kept apart.** Verified: the second method saw it too. Refuted: it asked and saw that it is not
  so. Could not tell: no answer, a fault of the server, no page in the browser, or a script that is in the page
  and waits for a person to click. "Could not tell" is never called
  refuted, and it takes an older verdict back to "not verified".
- **A refuted finding stays.** It keeps its place in the list, its severity, its confidence and every word the
  scanner wrote. Only the verdict changes, and the stage adds what it asked and saw as an observation of its own. A
  person decides what it is. Weighing the verdict into the severity is the item "risk scoring".
- **Which rule is tested how is a table that a person wrote** (`LINES` in `lib/engine/verify.ts`), as for the same
  weakness. A rule that is not in it is not tested, and its finding says "not verified".
- **As a visitor, with reads only.** A finding that was seen signed in only, or found with another method than GET,
  is left alone, and the log says so.
- **A page is loaded in a browser on Deep only.** An address with a script in it is a crafted request.
- **The browser is the Chromium of the crawler's image,** which is pinned by digest already. So there is no new
  image and nothing new to trust.

### What was built

- **One step, the last on Standard and Deep,** "Test again, by a second method, what the scanners reported"
  (`lib/scan/tools/verify.ts`). It comes after every scanner and before the templates that change the target. It
  takes what this scan reported, never what an older scan did.
- **A file, fetched again** and judged by its form, never by a status of 200 or by the scanner's word in it:

  | Rules | The form that is asked for |
  |-------|----------------------------|
  | `nuclei:git-config`, `zap:40035` at `.git/config` | a section as git writes it, with a setting under it |
  | `zap:40035` at `.git/HEAD` | one line, a reference or a commit |
  | `zap:40034`, `zap:40035` at `.env` | lines of `NAME=value`, as the config check asks |
  | `nuclei:openapi`, `nuclei:swagger-api` | JSON or YAML with a version and with paths |
  | `nuclei:prometheus-metrics` | a line of `# TYPE` or `# HELP` and a metric with a value |

  Nothing of the file is kept: the evidence says the address, the status, the content type and "Content: not kept".
  Another status than 2xx refutes, but 429 and 5xx cannot tell. 60 files at most.
- **A script, in a browser** (`zap:40012`, reflected cross-site scripting):
  - The scanner's own address is used, and its `alert(...)` is changed into
    `document.documentElement.dataset.qaphela=A*B`. A and B are two numbers made for that one page. The page holds
    the two numbers, and only a script that ran can have multiplied them. There is no quote in it, so it fits where
    the `alert(1)` fitted. A script without such a call is not sent at all.
  - The page is loaded in Chromium, without a window, in a container that is nobody, has no capabilities and no way
    out but the scan's proxy (`lib/runners/chromium.ts`). The browser prints the page as it was after its scripts
    ran. The mark counts only on the page's own `<html>` tag and only with the right product.
  - When the mark is not set and the script sits in a handler other than `onload` and `onerror`, or in a link or
    the address of a form, the answer is "could not tell": the step loads the page and touches nothing, so that
    script did not get its chance.
  - The page is the target's and is read by nothing but that check. It is not written to a log.
  - 20 pages at most.
- **The screens.** A tag "Verified" or "Not found again" on the row. The words under "Details". The stage's
  evidence as one more block under "Evidence". The sentence "Verification arrives in Phase 5" is gone.

### How it was proven

- 34 unit tests (`tests/unit/verify.test.ts`), with the planted false positives of both kinds: a page of notes with
  `[core]` in it, a page that shows the script as text.
- 59 safeguards were broken on purpose, one at a time. A test failed for 54. For four a case was missing and was
  added (a rule with a number that is no number, a rule of nuclei with a number, a git section inside a page, a YAML
  file with a version and no paths). One was a check that another check already makes. Then: 59 broken, 59 caught.
  The answer for a script that waits for a person came after that: 11 more broken, 11 caught.
- `tests/e2e/phase5-verify.spec.ts`, a whole Deep scan of a small site (`tests/fixtures/verify-app.mjs`) that has of
  each kind one thing that is so and one that only looks so:
  - **`/search` puts a script into the page.** ZAP reported it, the browser ran the mark: verified.
  - **`/notes` does the same and sends a Content-Security-Policy that lets no script run.** ZAP reported it with
    the same words and the same severity. The browser showed the page and the mark was not set: refuted. This is
    the planted false positive of the roadmap.
  - **`/.git/config` is the configuration of a git repository.** nuclei and ZAP each reported it, and both findings
    are verified.
  - **A page of words about metrics** took no scanner in, so a whole scan had nothing to refute there. That a file
    is refuted is proven by unit tests only.
  - The scan's own words: "Tested 4 findings of the scanners again by a second method: 3 verified, 1 not found
    again, 0 could not be told."
  - The site got the mark twice and nothing else of the kind, and the proxy let nothing through to another host.
  - The first run failed on what the test took for granted about nuclei, not on the stage.
- **Every other whole-scan test, with the new step in each Standard and Deep scan:** 137 of 138 pass, in 3.0
  hours. The one that failed is "Standard: every template loads" in `phase3f-nuclei.spec.ts`. It runs nuclei alone,
  without a plan and without this step, and one request of some thousands did not arrive. Run again by itself it
  passes. It is a test that can fail by chance, and was not changed.
- `npm run check` passes: 1130 unit tests in 53 files, and a clean build.
- **Not run again on this code:** Juice Shop and crAPI.

### What it still cannot do

- **Only the rules of the table.** Every other finding says "not verified".
- **Stored cross-site scripting, `dalfox` and SQL injection with `sqlmap` are not built.** They are the rest of
  this item of the roadmap.
- **A script that is not in a parameter of a GET address is not tried:** one in a form that is posted, in a header
  or in the path.
- **A script without `alert(...)` is not tried,** because nothing else can be changed safely into the mark.
- **One browser.** A page that stops the script in Chromium may run it in another one, and the sentence says so. A
  script that needs a click or a pointer does not run here either. The finding then says "not verified", with the
  attribute the script is in. Nothing clicks for the person.
- **A file can change between the scanner and the second fetch.** Then a finding that was true is refuted. The
  sentence says "it may have changed since".
- **A verdict is as old as the last scan that tested it.** A Standard scan after a Deep one does not see ZAP's
  finding again and so does not test it: the verdict of the Deep scan stays, with the date of its evidence.
- **The forms are narrow on purpose.** A git configuration without one of the usual settings, or a specification
  in a form the check does not know, is refuted though it is real.

## Attack paths, first part (built and approved 2026-12-19)

A list of findings does not say that one of them is what makes another one usable. crAPI showed it in Phase 3: a
vehicle opens for whoever names it, its identifier is hard to guess, and the forum hands that identifier to every
customer. Two facts, and the scan did not join them. Now a check says what its finding gives and what it needs,
and a path is the one joined to the other. One migration (`0017_attack_paths`): a column `facts` on `observations`
and a column `state` on `finding_links`. No new step, no new image.

### What was decided

- **The checks declare, the engine only compares.** A check writes with its finding what the finding gives an
  attacker and what it needs from one (`facts`). `lib/engine/paths.ts` joins a gain to a need when both are the
  same kind of thing with the same value, and for no other reason: not the same target, not the same category,
  not addresses that look alike. No AI decides a link.
- **Three states, kept apart.**
  - Proven: both findings are verified, one scan saw both, and the reader who was handed the thing is the one
    who used it. What a visitor is handed, everybody has.
  - Supported: both findings are verified, and the join was not seen. Another reader used it, or another scan
    saw it.
  - Unproven: one of the two findings is not verified.
- **No severity moves.** A finding keeps its own severity whether it is in a path or not. A path is rated by the
  highest severity among the findings that its proven links join. A path without a proven link has no rating.
  No CVSS score is made up for a path.
- **An identifier by itself is no finding.** That an answer shows the identifier of somebody's record is reported
  only when that record opens for whoever names it. Then it is rated low, on its own merit: it is no secret, and
  here it is all that a reader needs.
- **Only identifiers that are hard to guess.** A counting number needs no answer to hand it out.
- **Compared, never tried.** The check looks for the identifier in answers it already has. It asks for nothing
  with an identifier that it was handed, so the record of a real customer is never asked for.
- **A value shorter than 8 characters joins nothing.** It is too likely to be the same by chance.

### What was built

- **`facts` on an observation:** `gives` and `needs`, each a list of `{ kind, value, of }`. One kind so far,
  `identifier`. Who held or used it is the reader of the observation.
- **The access check declares both ends** (`lib/engine/access.ts`, `access-findings.ts`):
  - A record that opened for somebody it does not belong to (`access:object`) needs the identifier that named it.
  - New, `access:identifier`, "An answer hands out the identifier that opens another account's record". After the
    table is made, each such identifier is looked for in what the same reader, and a visitor, were already
    given at other addresses. It has to be there twice, and an address that does not exist must not show it.
    The evidence keeps the identifier and masks every other value of the answer.
  - Not looked at: an answer that repeats its own address, and a record that was itself opened without a right.
    *(The second is looked at since the second part, below.)*
- **The links** (`lib/scan/paths.ts`): after every scan, rows of the kind "leads_to" in `finding_links`, with the
  state and a sentence. Worked out again from every finding of the target, from what the scan that saw each one
  last declared.
- **The paths** (`pathsOf`): each chain of links as long as it goes, no finding twice, the surest first. 50 paths
  and 6 steps at most.
- **The screens.** `/findings/paths`: each path with its steps, the evidence of each first, the sentence of each
  link, and a drawing beside it. A panel "What it leads to" on the page of a finding in a path.
  - The evidence under a step is the observation that the sentence of the link is about (`witness`): when the
    sentence says "Bob was handed", the request shown is Bob's. Of several readers that are as sure, a visitor
    comes first and then the first by name, so the page shows the same two every time.
  - The first run of the whole scan showed the sentence of one reader over the evidence of another. Both were
    true. It was changed all the same, and that is why the pair is chosen in one place now.

### How it was proven

- 27 unit tests (`tests/unit/paths.test.ts`), on a planted app (`tests/fixtures/paths-app.mjs`):
  - **The board hands out each writer's locker, and the locker opens for whoever names it.** The board is one
    route with two answers, and the table asks for the one without lockers: the other is found all the same,
    because the reader got it in the crawl. One finding of the
    identifier, joined as proven to the locker and to its log, which the same identifier opens: two paths.
  - **The key opens too, and nobody is handed its identifier.** It is joined to nothing. This is the pair of
    unrelated findings of the roadmap.
  - **The shelf opens by a number that the board also shows.** A number is easy to guess: no finding of it.
  - **A card is shared on purpose,** and the hours of a locker repeat the address they were asked at: no finding.
  - **Three other copies:** the locker asks whose it is (nothing is handed out that matters), the board shows
    nobody's locker but the reader's (the locker is joined to nothing), a visitor may read the board (said of a
    visitor too).
  - An identifier that is gone at the second look, an address that does not exist and shows it too, and a
    control that could not be asked: no finding.
  - The app counted no request for the locker, the key or the shelf of the customer who is not a test account.
  - Where an identifier is found, the check sends two requests more for each reader: the second look and the
    control. A reader who never got an address is not asked for it.
- 51 safeguards were broken on purpose, one at a time. A test failed for 42 at first.
  - Two were checks that did nothing and are gone: a limit of 20 findings beside the request limit of the step,
    and "the same route" beside "an answer that repeats its own address".
  - For six a case was missing and was added: the surest link when it is looked at first, the longer path
    first, the shelf with its number, the hours that repeat the address, an empty value, and which of two
    readers is shown when both are as sure.
  - One showed a gap. An answer that a reader got in the crawl, and that the table did not ask for again, was
    not searched. It is now, and the board with two answers is its case.
  - Then: 51 broken, 51 caught.
- `tests/e2e/phase5-paths.spec.ts`, whole Standard scans of two copies of the planted app, signed in as two
  customers: 4 of 4 pass.
  - The open copy: the same findings as the unit test, two links, both proven, and the key joined to nothing.
    The identifier is rated low and what it opens high, as each check said by itself. The app counted no request
    for anything of the customer who is not a test account, and nothing of that customer was kept.
  - The open copy again: the same two links, none twice.
  - The checked copy: no finding of an identifier and no link.
  - The first run failed on the planted app, not on the scan: its sign-in check answered a visitor with 200, and
    the sign-in step refused it, as it should.
- **crAPI** (`tests/e2e/crapi.spec.ts`, 3 of 3 pass). The scan's own words: "/community/api/v2/community/posts/recent
  > /identity/api/v2/vehicle/{id}/location proven. [The customer] was handed the identifier of a record (vehicle)
  and used the same one in the next step, in one scan. Nothing else was needed." This is challenge 4 joined to
  challenge 1, which Phase 3 had missed, and the line "crAPI's leaked vehicle id" of the roadmap.
- Phase 3B's whole scans (`tests/e2e/phase3b.spec.ts`) pass 7 of 7 on the second run. In the first run the crawl
  as the third account hung for 30 minutes, before the access check started, and the test gave up.
- `npm run check` passes: 1157 unit tests in 54 files, and a clean build.
- **Not run again on this code:** the other 24 files of whole-scan tests, and Juice Shop.
- The 25 unit tests of the access check pass unchanged: no finding of an identifier on the app of Phase 3B, whose
  records are named by numbers and words.

### What it still cannot do

- **One kind of thing.** Only an identifier that the access check itself saw handed out and used. A session, a
  role, a secret in a file, a reachable inner address: none declares anything yet.
- **Nothing that the scanners of others report is in a path.** ZAP, nuclei and the rest declare nothing.
- **A missing link is not sent back to verification as a test.** A supported link stays supported until a scan
  happens to see the same reader at both ends.
- *(Gone with the second part, below:)* a chain through a record that was itself opened without a right was not
  followed.
- **Only where test accounts are signed in.** The access check runs with identities and their private texts.
  Without them there is no path.
- **An identifier that is easy to guess is never said to be handed out,** though an answer that lists the
  numbers of others still saves an attacker the guessing.
- **Only answers that the table or the crawl gave the reader are searched.** A page that nothing links to is not.
- *(Changed with the second part, below:)* a finding that a later scan did not see again kept its links, as
  supported.
- **The paths of a project are on one page,** not yet on the scan's page or in a report.

## Attack paths, second part: the limits (built 2026-12-19, waiting for review)

The first part ended with a list of what a path could not do. Three lines of it were things the product said
wrongly or not at all, and they are gone. The rest are still true and are listed again at the end. No migration, no
new step, no new image.

### What was decided

- **A finding can need one thing and give another.** A record that opens for whoever names it, and whose answer
  holds the identifier of the next record, is the middle of a path. The check declares both ends on the one
  finding. The engine got no rule for chains: it joins as before, and three findings stand in a row.
- **Only a reader who had to take the first step is said to need it.** Somebody who reads their own record and
  finds a neighbour's identifier in it needed nothing. The need is declared only where the reader opened the
  record without a right.
- **A path that a scan no longer sees is not called proven.** When a later scan ran the same check to its end and
  did not see a finding, every link of that finding is unproven, the sentence says which side is gone, and the
  path has no rating. It is not deleted: the finding is still open, and a person closes it or a scan sees it
  again.
- **A scan that did not look says nothing.** Only a later scan that finished the step of the same tool counts. A
  scan without that step leaves the links as they were.
- **Of a git configuration nothing is kept.** The file can hold the address of the repository with a name and a
  password in it. The evidence says that the answer has the form of such a file, and no more.

### What was built

- **The chain** (`lib/engine/access.ts`, `access-findings.ts`): the answers of records that were opened without a
  right are searched too. Where one hands out an identifier, the finding of that identifier declares what it
  gives and, for the reader who opened the record, the identifier that the record itself needed. Its description
  says that a reader has to name that record first.
- **Gone** (`lib/engine/paths.ts`, `lib/scan/paths.ts`): `reportedFindings` reads the findings of a target once,
  for the links and for the page, and marks a finding that a later finished step of the same tool did not see.
  `judge` looks at that before anything else.
- **The page takes the evidence from the same reading** (`db/queries.ts`): the sentence of a link and the request
  shown beside it come from one function (`witness`), so they cannot be about two readers.
- **The `.git` folder** (`lib/runners/config.ts`): when `.git/HEAD` is not handed out, `.git/config` is asked for,
  once. It counts only with a section and a setting as git writes them, never as a page, and only with a
  status that says the file is there. The verification stage uses the same test of the form (`looksLikeGitConfig`), so the two cannot disagree.

### How it was proven

- 28 unit tests of the paths (`tests/unit/paths.test.ts`), on the planted app, which got three things more:
  - **The shelf opens by a number and its answer holds the key's identifier. The key opens and names the
    locker.** Three findings in one path, shelf to key to locker, every link proven, and the same to the
    locker's log. The key, which was joined to nothing in the first part, is now the middle of a path.
  - **A locker's log names the locker beside it.** Each test account reads its own log and is handed the
    other's locker. That finding declares no need, though the other account also opened that log without a
    right: the reader who was handed the identifier needed nothing. This case was missing, and a break
    showed it.
  - **A finding that is gone** makes its link unproven on either side, before anything else is looked at, and
    the sentence says which side.
  - The open copy now has 8 links and 7 paths, the two of three steps first.
- 57 safeguards of the paths were broken on purpose, one at a time. At first 54 of 55 were caught, two breaks no
  longer matched the code, and one was missed: the need was declared for any reader of an opened record. The
  locker's log is its case. Then: 57 broken, 57 caught.
- 9 safeguards of the `.git/config` check were broken. 8 were caught at first. Missed: an answer with the form of
  the file under a status that says it is not there. A case was added. Then: 9 broken, 9 caught.
- `npm run check` passes: 1162 unit tests in 54 files, and a clean build.
- `tests/e2e/phase5-paths.spec.ts`, whole Standard scans, 5 of 5 pass:
  - The open copy: 8 links, all proven, and the page shows the two paths of three steps first.
  - The open copy again: the same links, none twice.
  - The checked copy: the locker does not open, so one link is left, shelf to key.
  - **The open copy, repaired while the app runs, and scanned again:** every link to the locker and its log is
    unproven, the six paths through them say "Not rated", and shelf to key stays proven. The evidence of the
    older scan is still shown (`screenshots/phase-5/p5-paths-gone.png`).
- **The planted app of Phase 2 hands out `.git/config` and not `HEAD`.** Until now only nuclei, and ZAP on Deep,
  found its folder. Now our own check finds it, rated high, and the two others stand behind it.
  - `tests/e2e/phase5-same-weakness.spec.ts` no longer puts a `HEAD` in front of the app: 3 of 3 pass.
  - `tests/e2e/phase2.spec.ts` expected nuclei's finding on Standard and ZAP's on Deep as the row of the list.
    Four expectations were changed to our own finding, with the other tools named on its row: 10 of 10 pass.
  - `tests/e2e/phase4a-config.spec.ts` 3 of 3, `tests/e2e/phase3.spec.ts` 7 of 7, `tests/e2e/phase5-verify.spec.ts`
    1 of 1, unchanged.
- **crAPI** (`tests/e2e/crapi.spec.ts`, 3 of 3 pass): the same one path as before, forum to vehicle, proven, and
  no new one. Nothing that crAPI opens without a right hands out the identifier of a further record that the
  check saw open.
- **Not run again on this code:** the other 21 files of whole-scan tests, and Juice Shop.

### What it still cannot do

- **One kind of thing.** Only the identifier of a record. A session, a role, a secret in a file, a reachable inner
  address: none declares anything yet.
- **Nothing that the scanners of others report is in a path.** ZAP, nuclei and the rest declare nothing.
- **A missing link is not sent back to verification as a test.** A supported link stays supported until a scan
  happens to see the same reader at both ends.
- **Gone is said of the step, not of the reader.** A later scan that ran the access check with fewer test accounts
  could not have seen what the missing account saw. Its findings are still called gone, and the sentence says
  "may be closed", not "is closed".
- **A chain is as long as the records the check itself opened.** 6 steps at most are drawn.
- **Only where test accounts are signed in,** only identifiers that are hard to guess, and only answers that the
  table or the crawl gave the reader. As in the first part.
- **The paths of a project are on one page,** not yet on the scan's page or in a report.
- **Of the `.git` folder two files are asked for and no more.** A server that hides both and hands out another
  file of the folder is not found by this check.
