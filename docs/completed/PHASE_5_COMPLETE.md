# Phase 5 complete: verification, attack paths and risk scoring

Completed 2026-12-20. Phase 5 was built after Phase 4A and before 4B (ROADMAP.md). Its goal: turn what many tools
say into one clean, proven, ranked list, and show how the findings connect. This page records each item as it
was built, in that order. The last section, "Where Phase 5 ends", says what was decided at the end, what was run
on the final code, and every limit that is left.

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

## Attack paths, second part: the limits (built and approved 2026-12-19)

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

## Risk scoring (built and approved 2026-12-19)

Until now a finding's severity was what its tool said, and nothing else that was known of it weighed in. A flaw
that is used in attacks today stood beside one that nobody uses, with the same word. Now the severity is rated
from the signals the scan has, in one place, and every move is a sentence on the finding. Two migrations
(`0018_risk`, `0019_rests_on`): `base_severity`, `base_severity_reasons`, `epss` and `rests_on` on `findings`. No
new step, no new image.

### What was decided

The owner decided what may move a severity, on 2026-12-19. Nothing else does.

- **A CVSS vector raises and never lowers.** When a 3.0 or 3.1 vector came with the finding and the CVSS
  specification gives its base score a higher word than the tool did, the finding gets that word.
  - It was first decided as "up or down". The first real scan changed that. The advisory GHSA-gv7v-rgg6-548h
    (CVE-2024-52301, Laravel) is rated High by its authors and carries a 3.1 vector without any impact, whose
    score is 0.0. The rule made the finding Info. The owner was shown this and chose "raise only".
- **EPSS of 0.5 or more raises one step.** FIRST publishes the scores and no threshold. This number is ours:
  from 0.5 on, use in an attack within 30 days is more likely than not. The sentence on the finding says that
  the threshold is Qaphela's own.
- **A CVE in CISA's catalogue of known exploited vulnerabilities makes a finding at least High,** and no higher
  for it.
- **A finding that the verification stage refuted is Info,** whatever else is known of it. What the first tool
  said is kept and shown.
- **The order is vector, EPSS, catalogue,** each starting from what the one before left. So a Medium that both
  EPSS and the catalogue speak of is High, not Critical. Nothing is counted twice to look worse.
- **A lead is not raised** (my choice, which the owner read in the report and approved on 2026-12-19). The vector, EPSS and the catalogue are
  about a CVE. They raise a finding only when a check saw the flaw.
  - ZAP reports "nginx version with known vulnerabilities" from a version number in a header, with the list of
    CVEs of that version. Its normaliser has rated that Medium and not High since Phase 2, with the sentence
    "it rests only on a version number".
  - The first whole scan with the rating raised it to High again, because EPSS gives one CVE of the list 0.70.
    Nothing had shown that the flaw is there.
  - Such a finding now says what it rests on, and the three signals are shown under "Also looked at" and raise
    nothing. It is still listed first when one of its CVEs is in CISA's catalogue, as decided in Phase 4A.
- **Shown, and moving nothing:** that a finding is verified, who reached it, and that it stands in an attack
  path.
  - A sign-in lowers nothing. No rule here knows what a sign-in is worth on a target where anybody can make
    an account.
  - A path moves nothing, as decided with attack paths.
- **The EPSS file may be fetched** from FIRST once a day, as CISA's catalogue is.

### What was built

- **The base score of a vector** (`lib/engine/cvss.ts`, pure): the formula of section 7 of the CVSS 3.1
  specification, with its rounding, and the words of section 5. Only the base metrics are read.
- **EPSS** (`lib/engine/epss.ts`, `lib/runners/vuln-db.ts`, `lib/scan/vuln-db.ts`): the daily file is kept in the
  volume of the advisory databases. The one container that reaches the internet fetches it, with nothing of the
  project in the request. A container without a network searches it for the CVE numbers of a step, and only
  those lines leave it. With several CVEs on a finding the highest score is given.
  - The file "current" of FIRST's server sends on in a way that the `wget` of the pinned image does not
    follow. The file is asked for by its date, and by the days before when today's is not out.
- **The rating** (`rate` in `lib/engine/risk.ts`, pure): the four moves above. It returns the severity, the
  tool's reasons with one sentence for each move, and what was looked at and moved nothing.
- **What a finding rests on** (`restsOn` on a draft, `rests_on` on `findings`, migration `0019_rests_on`): set by
  ZAP's normaliser for its two rules that read a version from a header.
- **Rated where a finding is stored** (`lib/scan/persist.ts`): from what the report says and, for each signal
  the report says nothing of, from what the finding already holds (`signalsOf`). A scan that could not fetch a
  list takes no rating away. What the tool said is kept in `base_severity` and `base_severity_reasons`, and
  every rating starts from it, so a second scan adds no sentence twice.
- **The verification step reports on the base** (`lib/scan/tools/verify.ts`), not on the rating: otherwise a
  refuted finding that is found again later would start from Info.
- **The page of a finding:** under "Why this severity" the moves, then "Also looked at, and it changed nothing"
  with a sentence for each signal that was read. The panel of CISA's catalogue no longer says that the severity
  does not change.
- **The order of the list:** known to be exploited first, unless refuted. Then severity. Within a severity: a
  package the source does not import last, then the higher EPSS score, then what a visitor reached.

### How it was proven

- 54 unit tests of the rating (`tests/unit/risk.test.ts`), and one more case in the tests of CISA's catalogue:
  - **The base score, checked two ways.** 16 vectors, from 0.0 to 10.0, with the scores that the `cvss`
    library of Red Hat gives them. And the 40 pairs of a vector and a score that NVD, GitHub and Red Hat
    published in Trivy's report of the planted repository: 38 agree. The two that do not are 0.1 above what
    the specification gives their own vectors, and Red Hat's library says the same as the code here.
    Version 3.0, metrics in another order, and the temporal metrics beside them. A vector of version 4.0 or 2,
    one with a metric missing, twice or unknown: no score.
  - **The EPSS file:** a fixture of 8 lines of the file of 2026-12-18, as FIRST wrote them. A line that is not a
    CVE with two numbers from 0 to 1 is left out.
  - **Each move alone, and all together:** the order, nothing above Critical, the catalogue raising to High
    and no further, refuted over everything, verified raising nothing.
  - **A vector lowers nothing,** with the vector of the Laravel advisory as the case.
  - **A lead is not raised** by the vector, by EPSS or by the catalogue, each alone and all three. The same
    finding without the mark is raised to Critical.
  - **What a report is rated from:** what it says nothing of comes from the finding, what it says stands also
    when it says "nothing", and a stored null is not a list that was asked.
  - **The search script** holds CVE numbers and nothing else of what it was handed: a quote, a line break
    with a command and `$(id)` are left out.
- 93 safeguards were broken on purpose, one at a time. At first 79 of 82 were caught.
  - Two overlapped, the form of a number and its range: one check is left, and it is stricter.
  - For two a case was missing and was added: a name with a letter before the CVE number, and a lead whose
    vector says less than the tool.
  - Then: 93 broken, 93 caught.
- `npm run check` passes: 1216 unit tests in 55 files, and a clean build.
- **The fetch and the search were run in the pinned image** against the real file of FIRST: 430,243 scores for
  2026-12-18. Asked for four CVE numbers and one text with a command in it, the search gave back the four
  lines. `CVE-2021-4422` did not give back `CVE-2021-44228`.
- **Whole scans, on the final code:**
  - `tests/e2e/phase4a-deps.spec.ts`, 3 of 3. Of 70 findings of packages, 62 have an EPSS score. One moved:
    `laravel/framework: CVE-2018-15133`, High by its advisory, EPSS 0.77, now Critical. Its page shows the
    sentence, and that the catalogue had nothing to add (`screenshots/phase-5/p5-risk.png`). Every finding
    keeps the tool's reasons first, and no severity is below what the tool said.
  - `tests/e2e/phase5-verify.spec.ts`, 1 of 1. The script that the page's policy stops is refuted: said High,
    rated Info, with the sentence. The one that ran is verified and stays High.
  - `tests/e2e/phase2.spec.ts`, 10 of 10. ZAP's finding of the nginx version stays Medium on both targets,
    though EPSS gives one CVE of that version 0.70, and its page says so
    (`screenshots/phase-5/p5-risk-lead.png`).
  - `tests/e2e/phase5-same-weakness.spec.ts`, 3 of 3 on the second run. In the first run one click on the list
    did not open the finding's page in five seconds. The list was right. It did not happen again, and I do not
    know the cause.
  - The scores of FIRST change every day. The two tests that read them follow the score that was stored: they
    pass on a day when EPSS gives less than 0.5 too, and then prove less.
- **Not run on this code:** the other 24 files of whole-scan tests, crAPI and Juice Shop.

### What it still cannot do

- **Findings are rated when a scan stores them.** A finding that no scan has seen since keeps its old severity,
  and a score of EPSS is as old as the last scan that looked it up.
- **CVSS 4.0 and 2.0 vectors are not worked out.** The page says so, and the tool's severity stands. OSV gives
  more and more advisories a 4.0 vector only.
- **One score for a finding with several CVEs:** the highest. The others are not shown.
- **Only ZAP's two rules that read a version from a header are marked as leads.** Another tool that lists the
  CVEs of a version it only read would be raised until its normaliser says the same.
- **A refuted finding stays Info until a second method finds it again.** When the scanner reports it again in a
  scan that does not test it, the older verdict holds, as said under the verification stage.
- **Who reached it is read from the evidence shown,** the latest of each tool. It says who saw it, not who
  could.
- **What matters on the target does not weigh in:** a route that a person labelled as payments or personal data.
  That is the item "Impact" of the roadmap.
- **Nothing learns.** The four rules are fixed, and a person's triage does not change them.

## A scan compared with the scans before it, and the Dashboard (built and approved 2026-12-19)

Until now every scan stood alone. A person who scanned a target again could not see what the second scan
found that the first had not, or what it no longer saw. And the Dashboard showed the open findings of the
project and the last scans, with nothing about one target over time. Now a scan has a page that compares it
with the scans before it, and the Dashboard shows each target with its last result and a line of counts. No
migration, no new step, no new image: the comparison is worked out from what the scans already stored.

### What was decided

These were my choices. The roadmap says "compared to the previous one: new, still open, resolved". Three
things are built differently. The owner read them in the report and approved them on 2026-12-19.

- **Each finding is followed back to the last scan that saw it,** through the finished scans of the target
  before this one, at most 20.
  - The first design compared with the one scan before. A shorter scan in between broke it: everything the
    full scan before had found and the shorter one had not looked for would be "new" again in the next full
    scan, or would be in no list at all.
- **Nothing is called resolved.** A scan that did not see a finding has shown that it did not see it. So the
  word is "not seen again", and the comparison changes no status. A person marks a finding fixed, on its page.
- **"Not seen again" is said only when the scan looked.** A scan looked for a finding when every step that
  reported it in the last scan that saw it ran to its end in this one, signed in as each identity that saw it
  then. Otherwise the finding is under "Not looked for", with the reason as a sentence: which step, which
  identity.
  - The second look of the verification stage is no step that finds. A finding that only it reported, or
    whose step is not known any more, is "not looked for", and the sentence says that nothing is known.
- **Five groups, and each finding is in at most one:**
  - *New:* this scan saw it first.
  - *Came back:* an earlier scan saw it, a scan since looked for it and did not see it, and this one saw it.
  - *Still there:* an earlier scan saw it, no scan since found it gone, and this one saw it.
  - *Not seen again:* this scan is the first that looked for it and did not see it.
  - *Not looked for:* no scan since the last sighting has looked, and this one did not either.
  - A finding that an earlier scan already found gone, and that is still gone, is in no list. It was said once.
- **A finding behind another of the same weakness is left out,** as in the list, when the scan that saw it saw
  the one in front too.
- **The trend is a count, not a score:** how many findings each of the last ten finished scans of a target
  saw. One line in the ink of the text, from zero, with no severity colour. The same numbers are a table under
  it.
- **Under "Needs attention":** a sentence when the last finished scan of a target found something at High or
  above that no scan had seen, and one when such a finding came back. I added the second after reading the
  first screenshot: two High findings had come back, and the Dashboard said "Nothing needs attention".

### What was built

- **The comparison** (`compareScans`, `whyNotLooked`, `sayCompared`, `sayNeedsALook` in `lib/engine/diff.ts`,
  pure): what each scan saw, which steps ran to their end and who was signed in go in. The five lists, the
  reasons and the sentences come out.
- **What the scans saw** (`lib/scan/diff.ts`): the observations of each scan with the tool of the step that
  stored them, the steps that are done, and the labels of the identities of the scan. It also reads which
  findings the scan reopened: marked fixed by a person, found again, set back to New when the scan stored
  them (that rule is older, `lib/scan/persist.ts`).
- **The page of the comparison** (`/scans/[id]/compare`): one sentence with the numbers, how to read it, and
  the groups. Each row has the title as a link, the severity, the place, the status, and for "Not looked for"
  the reason. A row that a person had marked fixed says so. A running scan and a first scan each have their
  own sentence.
- **The page of a scan:** one line, "Compared with the scans before: ...", with a link to the comparison.
- **The Dashboard:**
  - *Targets:* each with the last scan of it that finished, that scan's comparison as the same sentence, and
    the line of counts (`trendShape` in `lib/findings/trend.ts`, pure, and `components/findings/trend.tsx`).
    Each point can be pointed at for the time, the profile and the numbers.
  - *Open findings by category,* each a link into the list with that category and "open" set.
  - *Needs attention:* the two sentences above, with a link to the comparison.
  - The strip of severities is as before: the open findings of the project.

### How it was proven

- 21 unit tests of the comparison and 5 of the shape of the line (`tests/unit/diff.test.ts`,
  `tests/unit/trend.test.ts`). Among them: a shorter scan in between, a finding gone and back, gone and still
  gone, two scans that did not look and a third that did, a step that did not run, an identity that was not
  signed in, a finding that only the second look reported, and a line of one point, of zeros and of a number
  that is not one.
- 37 safeguards were broken on purpose, one at a time. At first 30 of 33 were caught.
  - One break changed nothing and was no safeguard: it was taken out.
  - One showed a check that could never fail: the check was taken out of the code.
  - For one a case was missing and was added: comparing with only the scan before.
  - Six more were added with the sentences for the Dashboard and the new wording of the reason.
  - Then: 37 broken, 37 caught.
- `npm run check` passes: 1242 unit tests in 57 files, and a clean build.
- **Whole scans** (`tests/e2e/phase5-diff.spec.ts`, 5 of 5, three times with the same numbers): one small
  site, scanned five times while it changes.
  1. Careless, without its file of settings: 9 findings. "Nothing to compare with."
  2. The file of settings opens: it is the one new finding, the other four of our own checks are still there,
     nothing is gone. The Dashboard asks for attention for one new finding at High or above. The findings in
     the lists are the findings the scan saw, each once.
  3. The site is fixed, and the scan is the shorter profile, which does not run our own checks: 0 new, 3 still
     there, 0 not seen again, 7 not looked for, each with its reason. None of the five is called gone.
  4. The full scan of the fixed site: the five are "not seen again", and still have the status New. A person
     marks one fixed.
  5. Careless again: 0 new, 6 came back, 4 still there. The one that was marked fixed says so. The Dashboard
     says that 2 findings at High or above came back, and its table has the five scans with 9, 10, 3, 4 and
     10 findings, the same as the database gives.
  - Screenshots: `screenshots/phase-5/p5-diff-new.png`, `p5-diff-not-looked.png`, `p5-diff-gone.png`,
    `p5-diff-back.png`, `p5-diff-scan-page.png`, `p5-dashboard.png`, `p5-dashboard-dark.png`,
    `p5-dashboard-narrow.png`. I looked at each.
  - After the first run two things were changed. The reason said "the step config did not run to its end"
    for a profile that has no such step, which reads like a failure: it now says "its step config did not
    run, or not to its end". And the picture named "dark" was light, because the theme follows the
    application's own switch and not the browser's setting: the test now uses the switch.
- **Older whole-scan tests that open the Dashboard and the page of a scan,** on the final code:
  - `tests/e2e/phase2.spec.ts`, 10 of 10.
  - `tests/e2e/phase0.spec.ts`, 6 of 7 at first, then 7 of 7. Its test of the Dashboard looked for the text
    "Open findings" and now found two, the heading of the strip and the new panel "Open findings by
    category". The page was right. The test now names the heading of the strip.
- **Not run on this code:** the other whole-scan test files, crAPI and Juice Shop.

### What it still cannot do

Four of these are gone since. The next section says which, and what is left.

- **"Looked for" is judged by step and identity, not by place.** A step that ran to its end without reaching
  the page (the crawl did not find it this time, the scope was made narrower, the page now needs a sign-in)
  counts as having looked, and the finding is called "not seen again". That is why the word is not "fixed".
- **Only finished scans are a base.** A scan that failed or was cancelled is compared with the ones before it,
  and most of what they saw is then "not looked for". No later scan is compared with it.
- **At most 20 scans back.** A finding whose last sighting is older than that is in no list when this scan
  did not see it, and is "still there" when it did, also if a scan in between had found it gone.
- **Two scans of one's own choice cannot be compared.** It is always a scan with those before it.
- **The comparison is not in a report or an export.**
- **The line counts what a scan saw, at the severity of today.** It does not say how many were open then, and
  a finding that was rated again later is counted with its new word in old scans too. *(Changed later: a
  scan keeps its counts when it ends. See "The counts of a scan are kept" below.)*
- **A shorter scan makes a dip in the line.** The table names the profile of each scan. The line does not.
- **The Dashboard works out one comparison for each target every time it is opened.** With many targets and
  long histories that will be slow. Nothing is cached.
- **An identity is known by its label.** One that was renamed counts as another person.
- **The strip of severities is of the open findings of the project,** not of the last scan, as it has been
  since Phase 2.

## The comparison, second part: the limits (built and approved 2026-12-19)

The owner asked for the limits of the comparison to be handled. Four are gone, one turned out to be no
limit, and the rest are said again at the end with the reason they stay. One migration (`0020_scan_places`):
the table `scan_step_places` and the column `places` on `scan_steps`. No new step, no new image.

### What was decided

These were my choices. The owner read them in the report and approved them on 2026-12-19.

- **A scan keeps where each of its steps asked.** After a step, every request of its turn that the egress
  proxy let through is kept as a place: host, port and path, once each. The query is left out, and nothing
  of an answer is kept.
  - A step that asked at more than 20,000 places keeps none. Its count stays empty, and empty means "not
    known", never "asked nowhere".
- **A step that asked at the place of a finding then did not look now when it asked for nothing there and
  the crawl did not reach the place either.** The finding is "not looked for", and the reason names the step
  and the place.
  - A place that the crawl reached was looked at. Every later step is handed what the crawl found, with the
    answers, so a step that did not ask there chose not to. The second whole run showed why this is
    needed, and it is said below.
  - It is concluded only when it is known of both scans what the step asked for, and of this scan what its
    crawl asked for, and the step did ask at that place in the scan that saw the finding. The place of a
    finding is not always an address that was asked for. Then the older rule stands: step and identity.
  - Scans from before this change have no places. For them the older rule stands too.
- **A scan that failed or was cancelled is read** for what its finished steps saw, both as the scan that is
  compared and as one of the scans before. The page names how it ended.
- **A scan can be compared with one earlier scan alone.** Then "new" means "that scan did not see it", nothing
  can have "come back", and the page says that the scans between are left out.
- **A scan of another profile than the last one is a hollow point on the Dashboard,** with a sentence that says
  it looked for other things.
- **No cache for the Dashboard.** It was measured instead, and the queries were made fewer.

### What was built

- **Places** (`placeOf`, `placeAsked`, `placesAsked` in `lib/engine/diff.ts`, pure): the address of a finding
  and a line of the proxy are written the same way, so that one path is one text.
- **Kept after each step** (`keepPlaces` in `lib/scan/run-scan.ts`). A scan does not fail when this fails:
  the count stays empty.
- **The rule** (`whyNotLooked` and `compareScans`): the place is weighed for the scan that is compared and
  for every scan in between, so a scan that did not ask at a place is not taken for the one that found the
  finding gone.
- **The reader** (`lib/scan/diff.ts`): what all the scans saw is read in three queries together, where it was
  two for each scan. Only the places of the findings in question are read.
- **The page:** "Compare with another scan" lists the earlier scans, each a link (`?with=`). An address that
  names anything but an earlier scan of the same target is not taken, and the page compares with all of
  them.
- **The line on the Dashboard:** the hollow point, the sentence, and the same in the text for a screen
  reader.

### How it was proven

- 12 more unit tests, 33 in `tests/unit/diff.test.ts`: how an address and a request are read, the cap, each
  case where nothing is concluded from the place, a place the crawl reached, a crawl that is not known, the
  reasons said together, and a comparison of three scans where the middle one did not ask.
- 65 safeguards were broken on purpose, one at a time, 28 of them new. At first 52 of 53 were caught.
  - One check could never fail: lower case for the host of an address, which the parser already gives. It
    was taken out.
  - Five older breaks no longer matched the code after the change and were written again.
  - Seven more came with the crawl.
  - Then: 65 broken, 65 caught.
- `npm run check` passes: 1254 unit tests in 57 files, and a clean build.
- **The rule told the truth on the first whole run, against my own test.** On the fixed copy of the small site
  the script no longer names a source map. The step ran to its end and never asked for the file of the map.
  The first part called that finding "not seen again". Now it is "not looked for", with the place, and when
  the careless copy is back it is "still there", not "came back". The test expected the old answer and was
  changed.
- **The second whole run showed that the rule was too strict.** When the page of the customers asks for a
  sign-in, our check of what a visitor is handed does not ask there: the crawl already got the refusal, and
  the check reads only what a visitor reached. The rule as first written said "not looked for". So a page
  that was fixed in the most usual way would never be called "not seen again". The crawl was added to the
  rule, and the test now says who asked at the closed page: the crawl and ZAP, and not our check.
- **Whole scans** (`tests/e2e/phase5-diff.spec.ts`, 8 of 8, twice, the second time on the final build), the
  five of the first part and three new ones on a second small site that hands a visitor its customers:
  1. The page is found through a link. Every step that ran to its end has a count of places that equals its
     rows. No place has a query, none is outside the target, and no made-up value of a customer is in one.
  2. The link is taken away and the page stays. The step ran to its end and did not ask there: "not looked
     for", with the step and the place (`screenshots/phase-5/p5-diff-place.png`). The first part would have
     called it gone while the page was still open.
  3. The link is back and the page is closed: "not seen again". The same against the first scan alone
     (`p5-diff-chosen.png`). An address with another scan in it is not taken. With the middle scan set to
     "failed" by hand, it is still read, and the page says that it failed.
- **How long it takes,** on the four targets of the development database with the most scans: 60 to 300
  milliseconds for one comparison, the first with the connection. About eight queries for a target, however
  long its history. None of these targets has more than three scans, so a long history was not measured.
- **Older whole-scan tests,** because every scan now writes places:
  - on the final build: `tests/e2e/phase2.spec.ts`, 10 of 10, with a Deep scan, and
    `tests/e2e/phase5-paths.spec.ts`, 5 of 5, with scans that sign in as two people;
  - on the build before the last sentence of the page was changed: `tests/e2e/phase0.spec.ts`, 7 of 7,
    `tests/e2e/phase4a-exposure.spec.ts`, 3 of 3, and `tests/e2e/phase4a-config.spec.ts`, 3 of 3.
- **What the places cost:** the 11 Standard scans of the last run kept 13,034 places together, about 1,200
  for a scan, and at most 1,107 for one step. No step that ran to its end was left without a count.
- **Not run on this code:** the other whole-scan test files, crAPI and Juice Shop. How many places a Deep scan
  of a large target keeps was not measured.

### What it still cannot do

- **A check that asks only when something points to a place stays "not looked for" when the pointer goes.**
  The source map above is the case. No scan asks at the old place again. A retest of the finding does (see
  "Retest" below).
- **The place is host, port and path.** A step that asked at the path with another parameter, another method
  or as another person has asked there.
- **A place the crawl reached counted as looked at for every step.** That was wrong for a step that goes by a
  list of its own, as nuclei does by its templates. It is corrected in the next section.
- **Scans from before this change have no places,** and a step with more than 20,000 has none.
- **A scan set to failed by hand stood in for one that failed.** No whole scan was made to fail for the test.
- **Against a chosen scan only two scans are read.** What was found gone in between is not said.
- **Not in a report or an export.** Reports are Phase 9.
- **The line counts at the severity of today,** and does not say how many findings were open then. The
  severity of a finding at the time of an old scan is not kept. *(Changed later: see "The counts of a scan
  are kept" below.)*
- **At most 20 scans back,** as before.
- **An identity is known by its label,** as before. An observation keeps the label and not the identity.
- **One comparison for each target each time the Dashboard is opened,** as before. It is cheap now and was not
  measured with many targets.

## The comparison, third part: which steps work from the crawl (built and approved 2026-12-19)

The second part left one thing that was not a limit but an error. A place that the crawl reached counted as
looked at for every step. That is true of a step that is handed what the crawl reached. It is not true of
nuclei, which goes by its templates: a finding of nuclei at a place the crawl reached was called "not seen
again" though nuclei had asked for nothing there. No migration.

### What was decided

My choice. The owner read it in the report and approved it on 2026-12-19.

- **Only the steps that work from the crawl are named** (`HANDED_THE_CRAWL` in `lib/engine/diff.ts`): access,
  config, exposure, gitleaks-scripts, headers, oob, schemathesis and zap. For them a place the crawl reached
  was looked at.
- **Every other step looked at a place only when it asked there itself,** whatever the crawl reached, and it
  does not wait for the crawl to be known. A step that nobody has named yet is read this stricter way, so a
  new step can make a list say too little and never too much.

### How it was proven

- 3 more unit tests, 35 in `tests/unit/diff.test.ts`. One of them reads the code of the steps: the names in
  the list are the steps whose file reads `state.siteMap` or `state.reached`, no more and no fewer. A step
  that starts to read the crawl, or stops, fails that test until the list is right.
- 72 safeguards were broken on purpose, one at a time. 71 were caught at first. For one a case was missing
  and was added: two steps with a list of their own that both asked for nothing. Then that one was caught.
- `npm run check` passes: 1256 unit tests in 57 files, and a clean build.
- Whole scans: `tests/e2e/phase5-diff.spec.ts`, 8 of 8 on the final build. Nothing in them changed, as expected: their findings are of steps that work from the crawl.

### What it still cannot do

- **No whole scan shows the stricter rule at work.** The findings of nuclei on the two small sites are at the
  front page, which nuclei always asks for. The rule is proven by the unit tests only.
- **The list is tied to the code by the names of two fields.** A step that is handed the crawl in another way
  would not be seen by the test.

## Retest: the checks of one finding run again (built and approved 2026-12-19)

Somebody fixes a finding and wants to know whether it is still there. Until now the only way was a whole scan,
which takes minutes to hours and looks for everything. Now the page of a finding has "Test this finding again".
No migration: the kind of a run is text, and the plan of a retest is in the settings of the run.

### What was decided

All of it is my choice. The owner read it in the report and approved it on 2026-12-19.

- **A retest is a run of its own kind.** It is in the table of scans with the kind "retest". It is in no
  comparison, no trend, no count of scans and not in the list of scans. A comparison would read it as a scan
  that looked for almost nothing.
- **It crawls first, as a visitor, and then runs only the steps that reported the finding.** The crawl also
  starts from the address of the finding, when the scope has that address and it does not look like it
  changes something. So a page that nothing links to any more is still asked for.
- **All the steps that reported the finding, or none.** A retest that ran half of them could not say "not
  seen". What reported it is read from the last run that saw it.
- **Only steps that run whole can run alone:** `config`, `exposure`, `gitleaks-scripts` and `headers`
  (`RETESTED_ALONE`). Each is our own, reads only and needs nobody signed in. ZAP and nuclei are not in the
  list on purpose. Run on one rule or one template they would end "done" without having looked for their
  other findings, and the comparison and every later retest would read that as "looked for and not seen".
  Running them whole is a scan.
- **As a visitor only.** A finding that was seen signed in cannot be retested yet. The page says so.
- **It says one of three things, by the rules of the comparison** (`whyNotLooked`): seen again, looked for
  and not seen, or not looked for with the reason. A retest that failed or was cancelled says that and
  "It says nothing about the finding." It never says "fixed".
- **It changes no status but one,** which a scan changes too: a finding that a person marked fixed and that
  is seen again is opened again.
- **One run of a target at a time.** A retest is refused while a scan or a retest of the target is queued or
  running, and the other way round.

### What was built

- `lib/engine/retest.ts`, pure: `planRetest` (which steps, or the sentence that says why not), `retestSeed`
  and `retestOutcome`.
- `lib/scan/retest.ts`: `createRetest` (the scope is checked, one run at a time, the audit entry
  `retest.started` with the steps and the address it also starts at), `retestPlanOf` and `retestsOf`.
- The plan (`planFor` and `imagesFor` in `lib/scan/plan.ts`): for a retest, the crawl and the named steps in
  the order of a scan, no sign-in, no write test, and only the images of those steps.
- The source map check (`lib/runners/config.ts`) asks again for a map that no script names any more, when
  the retest starts at it and it is of the same site. A finding of it then says "can be downloaded, though
  no script of the pages names it any more."
- The page of a finding has the panel "Retest". The page of a run shows a retest as one. The targets page
  shows the last scan of a target and never a retest, and its Scan button is disabled while a retest runs.

### How it was proven

- 21 unit tests in `tests/unit/retest.test.ts`, and 6 more in `tests/unit/config-checks.test.ts` for the
  source map asked for again.
- 34 safeguards were broken on purpose, one at a time. 33 were caught at first. For one a test was not exact
  enough and was tightened. Then that one was caught.
- Whole scans, `tests/e2e/phase5-retest.spec.ts`, on two small sites made for it. A `.env` file is taken
  away: the retest runs the proxy, httpx, katana and config and nothing else, and says "looked for and not
  seen". A source map is taken away, then put back with no script naming it: "not seen", then "seen again".
  A finding marked fixed is seen again and is open again. A finding of ZAP has no button and the page says
  why. A page that nothing links to any more is seen again, and not seen once it is closed. A second retest
  of a target is refused while one runs, and a scan of another target is not.
- That test found an error in what was there before: the targets page showed a retest as the last scan of a
  target. It is fixed, and the test checks it.
- Looking at the screenshots found another: a retest asked for every image of the profile and listed them
  as "the images that ran". A retest of a `.env` finding would have refused to start without the image of
  ZAP. It is fixed, with a unit test.

### What it still cannot do

- **Most findings cannot be retested yet.** What ZAP, nuclei, the access check, the session check and the
  source steps reported has no button. Those are most of the findings of a Standard scan of a real target.
- **Nothing that was seen signed in.**
- **A retest is not one request.** It crawls first. On the small sites it took about 20 seconds. On a large
  target the crawl takes as long as it does in a scan, and that was not measured.
- **It looks for every finding of its steps, not only the one.** It can report a finding that is new, and a
  finding it sees again counts it under "Seen in" and "Last seen".
- **Only the source map check asks at the place of the finding by itself.** The other three are handed the
  address through the crawl, which starts there.
- **Not run on a real target:** crAPI, Juice Shop and the local copy of Callpay.

## The counts of a scan are kept (built and approved 2026-12-19)

The line on the Dashboard counted what each scan saw as its findings are rated and joined today. A finding that
was rated up later raised "High or above" in every old scan that saw it. Two findings joined later made an old
scan lose one. So the line showed a past that changed. Now a scan keeps its counts when it ends. No migration:
the counts are in the summary of the scan.

### What was decided

All of it is my choice. The owner read it in the report and approved it on 2026-12-19.

- **A scan keeps how many findings it saw at each of the five severities,** after its findings were rated and
  joined, in `summary.seen`. A finding behind another of the same weakness that the same scan saw is not
  counted, as in the list.
- **What was kept is never worked out again.** A scan that kept "nothing seen" saw nothing.
- **Old scans are not filled in.** Writing today's numbers into them would make them look like history. A
  scan without kept counts is counted as of today, as before, and the page says so: one sentence under the
  line, a star at its numbers in the table, and "as rated today" at its point.
- **By severity and not only "seen" and "High or above".** The reports of Phase 9 will want the five.

### What was built

- `lib/scan/counts.ts`: `seenCounts`, the one query, used when a scan ends and for scans that kept nothing.
- `lib/findings/trend.ts`, pure: `trendCount` (kept or today, and which) and `sayNotKept` (the sentence).
- `lib/scan/run-scan.ts` keeps the counts with the summary, also for a scan that failed or was stopped.
- `targetTrends` in `db/queries.ts` reads the kept counts and asks only for the scans that have none.

### How it was proven

- 7 more unit tests, 12 in `tests/unit/trend.test.ts`.
- 15 safeguards were broken on purpose, one at a time. All 15 were caught.
- The first screenshot showed a fault of the new sentence: it did not wrap and squeezed the name of the
  target into a sliver. The block of the line now has a widest width. The last screenshots are clean.
- Whole scans, in the last test of `tests/e2e/phase5-diff.spec.ts`: all five scans kept their counts and the
  table shows exactly those. A finding of the first scan is then rated down in the database: no number of
  any scan moves. Then the kept counts of the first scan are taken away: the sentence is there, its numbers
  carry a star, and its "High or above" is one lower.

### What it still cannot do

- **The scans from before today stay as of today.** Nothing can be done about that: what they were rated
  then was never kept.
- **Only the counts are kept, not which finding had which severity.** The page of an old scan lists its
  findings with the severity of today.
- **Only the line on the Dashboard reads the kept counts.** The comparison and the list of scans do not.
- **That the counts are kept, and that only scans without them are asked for, is proven by the whole scans
  only.** No unit test reaches the database.

## The verification stage, second part: how a page shows the text of a record (built 2026-12-19, approved 2026-12-20)

Stored cross-site scripting, by another road than a scanner's finding. Egress proxy 0.22.0, no migration, no new
image: the browser is the Chromium of the crawler's image, as in the first part.

### What was decided

- **No browser for ZAP's rule 40014,** "Cross Site Scripting (Persistent)". It was weighed and left out. The active
  scan sends GET requests only, and a real application stores what a form sends with POST, so the rule can only find
  a GET address that stores its query. And what it stores is ZAP's own script with `alert`: a dialog that blocks, at
  which a browser without a window waits until its time runs out.
- **A canary write test instead.** A confirmed write recipe can name a page that shows its record (`view`). The
  write step makes one more record of its own, and its owner loads the page in a browser. It runs where every write
  test runs and nowhere else: a disposable target, verified contained, approved for this one scan.
- **The mark is made from the marker alone** (`renderText()` in `recipes.ts`): the marker as plain words, and one
  `img` whose picture is empty, with a handler that multiplies two numbers of the marker and writes the product to
  one attribute of the page. No `alert`, no dialog, no request, nothing that waits for a person. The ledger makes the
  same text itself and lets nothing else through.
- **Four answers, kept apart.** The product is on the page: a finding, High, verified. The text is shown as text, or
  as HTML with the script taken out: held, no finding. The element is in the page with its script and the script did
  not run, or the page does not show the text, or the browser showed no page: "not known", never a finding and never
  "held".
- **The owner looks, and nobody else.** That is enough to see whether a script in a text runs.
- **A recipe with a page needs a delete.** A record that holds a script does not stay, however harmless.
- **The scan's page of a Deep scan says** that the test inputs of the active scan may still be in a target whose GET
  addresses store what they are sent.

### What was built

- `scanner-images/egress-proxy/recipes.ts`: `view` of a `WriteRecipe`, its rules in `recipeProblem`, `renderText`.
  `ledger.ts`: a create can say `render`, only for a recipe with a page, and its body is compared letter by letter.
- `lib/engine/render-check.ts`, pure: `judgeRender` reads what the browser made of the page.
- `lib/engine/write-tests.ts`: the test of the page, after the others of a recipe. `write-findings.ts`: the finding
  `writes:render`, with what was sent, what the server answered and what the browser showed.
- `lib/scan/tools/writes.ts`: the browser, in a container whose only way out is the owner's port of the proxy. That
  port only reads, on every profile.
- The recipe dialog has "Page that shows the text", the approval dialog says that a browser is used, and the table
  of write tests has the line "Show in a browser".

### How it was proven

- 24 unit tests in `tests/unit/write-render.test.ts`: the rules of a recipe, the mark, what is read from a browser,
  the ledger, and the test itself with a stand-in for the browser.
- `tests/e2e/phase5-render.spec.ts`, whole scans with the real browser against two copies of
  `tests/fixtures/write-app.mjs` in containers. The vulnerable copy: exactly two findings, one page built by the
  server and one by a script of the page. A page that takes the handler out is held, and a page whose policy stops
  the script is "not known". The fixed copy: not one finding. On both, every record is removed, by Qaphela's list and
  by the app's own count, and every change was saved before it was sent.
- `npm run check` passes: 1314 unit tests in 59 files, and a clean build.

### What it still cannot do

- **Only pages that a recipe names, and only the marker's field.** Nothing looks for such pages by itself.
- **Only the owner looks.** Whether another account is shown the record, and runs the script, is not tested.
- **One browser, and nothing clicks.** A script that a Content-Security-Policy stops in Chromium is "not known".
- **Text that is built into the page unescaped behind a policy is no finding.** It is a weakness all the same, and
  the line in the table says to look at it by hand.
- **A check that was loosened:** a record of a recipe with a page counts as the scan's own when its field holds the
  marker anywhere, not only when it is the marker. A server may clean the mark, and the record still has to be
  removed. The marker is 96 random bits.
- **The note on a Deep scan's page is proven by the build only.** No whole Deep scan was run for it.

## Send less: templates by technology, and a request budget (built 2026-12-19, approved 2026-12-20)

The item carried from Phase 2. Egress proxy 0.23.0, migration 0021 (one column on `targets`), no new image.

### What was decided

- **A template about a product runs only where the scan saw a sign of that product,** and on Standard only. Deep
  runs every reviewed template, as before.
- **The table of products is short, and a person wrote it** (`lib/runners/nuclei-technology.ts`): WordPress, Drupal,
  Joomla, Adobe Experience Manager and SharePoint. A product is in it only when it cannot easily hide: its pages link
  to paths of its own, or its answers name it. Spring Boot, Laravel and Symfony are left out on purpose. An API built
  on one of them shows nothing by which to know it, and their templates find real things on exactly such targets.
- **A sign is one of three things:** a technology that httpx named, a header of an answer httpx got, or an address
  in the site map.
- **What always runs:** a template about no product of the table, a template that fits two products, and every
  template with the tag `kev`, whatever product it names. A list that is out of date sends more and never less.
- **A budget on every scan, held by the proxy.** No tool can go past it, whatever it was told. The limit is 2,000
  requests on Recon, 12,000 on Standard and 40,000 on Deep, and a target can be given its own, from 100 to 1,000,000.
  The defaults are ceilings: of the scans stored on 2026-12-19 the largest had sent 1,010, 8,168 and 24,533.
- **At the limit the scan stops sending and ends as done.** The proxy refuses the request over the limit and every
  one after it. The step that was running ends with what it has, the later steps that send to the target do not run,
  and the steps that send nothing (the source steps and the look at what was stored) still run.
- **Never counted and never refused:** signing in, and reading back or removing a test record. A scan that has used
  its budget up can always tidy up. Making or changing a test record is a test like any other, and counts.
- **A request the proxy refuses for what it is takes nothing from the budget.**

### What was built

- `lib/runners/nuclei-technology.ts`, pure: the table, `signOf` and `chooseByTechnology`. `scripts/nuclei-families.ts`
  reads the tags of the templates out of the image and writes `lib/runners/nuclei-families.ts`
  (`npm run nuclei:families`, and `--check`): 176 templates of Standard, of which 101 are reviewed.
- `lib/scan/tools/httpx.ts` keeps what it saw in the scan's state, and `lib/scan/tools/nuclei.ts` chooses by it. The
  log of the step names each product, how many templates did not run for it, and the sign of each product that was
  seen. The summary of the step says it in one sentence.
- `scanner-images/egress-proxy/proxy.ts`: `budget` of a `ProxyConfig`, `createBudget`, one budget for the visitor's
  port, every identity's port, the change port and the relays. Checked last before a request leaves. `ledger.ts`: the
  ledger's own look at a record says that it is one.
- `lib/scan/budget.ts`: the defaults, what a person may type, and the steps that send nothing. `lib/scan/run-scan.ts`:
  the limit is fixed when the scan is queued (in its snapshot of the target), and the loop of steps skips what would
  send more.
- The target form has "Most requests in one scan (optional)". The scan page says the limit beside the count of
  requests, and has a note of its own when the limit was reached.

### How it was proven

- 31 unit tests in `tests/unit/send-less.test.ts`: the table and its signs, the choice, the written list, the budget,
  and the real proxy code over real sockets with a budget of one or two requests. One more in
  `tests/unit/nuclei-step.test.ts` for the step itself, on Standard, on Deep and with nothing known.
- `tests/e2e/phase5-send-less.spec.ts`, whole scans against three small applications. One says it is Express: 101
  templates about the five products did not run, and the log and the summary of the step say so. One answers with the
  header of WordPress: httpx named WordPress, its 77 templates ran, and it was asked for more than 50 paths of
  WordPress more than the first. Both ended far below their budget of 12,000.
- The third scan had a budget of 400. The proxy allowed exactly 400 requests and refused 762, all during the nuclei
  step. That step ended as done with what it had, the two steps after it did not run and say why, the scan ended as
  done without an error, and its page has the note. No container was left.
- `npm run check` passes: 1346 unit tests in 60 files, and a clean build.

### What it still cannot do

- **The choice saves little on a target of none of the five products:** about 183 of the roughly 1,544 requests
  that nuclei sends on Standard, counted from the paths in the templates. The Express app of the roadmap's example
  is no longer asked for WordPress's paths. It is still asked for everything else.
- **Deep is not chosen at all.** 1,865 of its 3,938 reviewed templates name a product in their metadata. Choosing
  among them needs a sign for each product, and a wrong sign is a missed finding.
- **A product behind a path of its own is not seen** when no page links to it and no header names it. Its templates
  do not run then. They would have asked at the root of the target, and found nothing there either.
- **The budget counts requests, not what they cost the target.** A relay counts one for each connection, because
  what it carries is encrypted. A tunnel counts each request inside it.
- **The recovery check and the checks of a session are sent like sign-ins,** and are not counted. They are a few
  dozen requests.
- **A step that meets the limit runs to its own end,** with every further request refused. Only then are the later
  steps skipped.
- **A scan that was queued before this was built has no limit.**

## Impact on the finding page (built 2026-12-20, approved 2026-12-20)

Migration 0022 (one table, `route_labels`). No change to the proxy, to a scanner or to a scan.

### What was decided

- **Only a person says what matters.** On the page of a target a route is labelled Payments, Personal data or Admin,
  with a note. Qaphela proposes no label and reads none out of a name: `/admin` is not Admin until a person says so.
- **A route is a path and everything under it, by whole parts.** `/admin` holds `/admin/users` and not
  `/administrator`. A part in braces, or a star, stands for any one part: `/orders/{id}/pay`.
- **A finding reaches a label in two ways and no other.** It is at the route. Or the links of attack paths lead from
  it to a finding that is, forward only and in at most six steps. Such a path is as sure as its weakest link, and of
  several paths the surest counts.
- **Nothing is reached by likeness.** Not by category, not by a word in a title, not by being on the same target.
  A finding of a file, a package or a host is at no route.
- **A finding that reaches nothing says so, and says that this does not make it harmless.**
- **No label moves a severity.** The rating (`lib/engine/risk.ts`) does not read the labels.
- **Nothing is stored but the labels.** What a finding reaches is worked out when the page is shown, so a label that
  is added or removed holds for every finding at once.
- **The new words come from tables a person wrote, or from the stored evidence.** How each tool comes to a finding
  (`HOW`), and what a weakness of each category allows in general (`ABUSE`). The second is about the kind and never
  about the target, and the page says so.
- **A command is given only for a request that reads** (GET, HEAD, OPTIONS, without a body), with the headers that
  are the request's own. Never a cookie, an authorization header or a key. None when a secret was redacted from the
  request, because the command would not be the same request. None for a request that can change something.

### What was built

- `lib/engine/impact.ts`, pure: `onRoute`, `reachOf`, `sayReach`, `foundLines`, `abuseLines`, `reproduce`,
  `checkFixLines`.
- `route_labels` and `lib/targets/labels.ts`: at most 50 labels on a target, each adding and removing in the audit
  log (`target.route_labelled`, `target.route_label_removed`).
- The page of a target has the panel "What matters on this target": the form, and of each label how many findings
  are at it and how many more lead to it.
- The page of a finding has five new panels: "How it was found", "How it could be abused", "What it reaches on this
  target", "How to reproduce it safely" and "How to check the fix". What was there stays: what it is, the evidence,
  why this severity, what it leads to, how to fix it.

### How it was proven

- 36 unit tests in `tests/unit/impact.test.ts`: what a route holds, the trace with one link, with several, with
  a surer way round and in a circle, every sentence, and the command for each form of request that is stored.
- `tests/e2e/phase5-impact.spec.ts`: a whole Standard scan of the app of the attack paths, signed in as two
  accounts. Before any label, the page of the locker that opened says how it was found, how it could be abused, and
  that nobody has said what matters. Its command is one `curl` of the locker's address, with no password, cookie or
  token in it.
- Then a person labels `/lockers/{id}` as Personal data. Three findings are at it and three more lead to it. The
  locker says that it is at the route, the notice board that it leads there in one step, the shelf in two, each by a
  path that is proven at every step, and the card that it reaches nothing and is not thereby harmless. What is no
  path is refused at its field, and the same label twice is refused. No severity moved. With the label removed, the
  locker reaches nothing again.
- `npm run check` passes: 1382 unit tests in 61 files, and a clean build.

### What it still cannot do

- **The list of findings and the Dashboard do not show the labels,** and nothing can be filtered or sorted by them.
  Only the page of a finding and the page of a target say what is reached.
- **Attack paths are joined only by the identifier of a record** (see above), so "leads to" is as narrow as they
  are. A script in a page that could act on a payment route is not traced to it.
- **A label is a path of the target's address.** A finding of the source, of a package or of a port reaches nothing,
  even when the file is the code of a labelled route.
- **The words on abuse are one paragraph for each of thirteen categories.** They do not know the rule that
  reported the finding. What the tool itself says is in "What it is".
- **The command is the request of one evidence,** a visitor's before one that needs a session. For a finding that
  showed only in the difference between two answers, one request does not show it: the evidence does.
- **Three kinds of label, and no more.** A project cannot add its own.

## Retest, second part: the scanners, the signed-in steps and the source (built 2026-12-20, approved 2026-12-20)

The first part ran four of our own checks alone, as a visitor. Most findings of a real scan had no button: what
ZAP, nuclei, the access check, the session check and the source steps reported. This part opens those.

### What was decided

- **Every step still runs whole.** ZAP and nuclei are not narrowed to one rule or one template. The stored scans
  showed that this costs little on Standard: ZAP's passive scan took 37 seconds on average and nuclei 28. On Deep,
  ZAP's active scan took about 12 minutes on average. So a retest of a ZAP finding on a Deep target runs the active
  scan, and the page says so before the button. The request budget of the target holds for a retest as for a scan.
- **A finding that was seen signed in is retested signed in as the people who saw it,** and as nobody else. When a
  scan of the target no longer signs in as one of them, nothing is started and the page says who is missing.
- **The access and session checks sign in as everybody** a scan signs in as. They compare people with each other.
- **A step runs too when another works from what it leaves.** OSV-Scanner rates a vulnerability no lower than Trivy
  did, so Trivy runs in front of it. The session check tests the second step of a sign-in on the pages where the
  access check saw the account's own text, so the access check runs in front of it. The page names the extra step.
- **A finding that only source steps reported has no crawl.** The source folder is read, nothing is sent to the
  target, and the target does not have to answer.
- **The address of the finding is handed to the crawl like an imported address.** Each identity's crawl starts
  there too, but the access check counts it as reached by nobody and does its own asking, as it does in a scan.
- **Still closed:** `schemathesis` and the out-of-band probe, which are not built for it yet, and the write tests,
  the recovery check and the templates that change the target. Those need a person's approval for one scan, and a
  retest asks for none.

### What was built

- `lib/engine/retest.ts`: `RETESTED_ALONE` now also names `access`, `gitleaks`, `httpx`, `nuclei`, `osv-scanner`,
  `session`, `testssl`, `trivy` and `zap`. New tables `READS_THE_SOURCE`, `RUNS_WITH` and `COMPARES_PEOPLE`. A plan
  now says `steps`, `also`, `signIn` and `crawl`. `sayRetest` gives the sentences for the page.
- `lib/scan/plan.ts`: the plan of a retest is the plan of a scan with only the identities it names, cut down to its
  steps, the crawl where it needs one and the sign-ins. No write recipe, recovery check or template is passed on.
- `lib/scan/retest.ts`: reads the identities that are switched on, stores `also` and `signIn` in
  `scans.config.retest` and the identities in `scans.config.identities`, and writes both to the audit log. The
  outcome now knows who the retest signed in as.
- `lib/scan/run-scan.ts`: one line, the address of the finding goes into `state.imported`.
- The page of a finding, the page of the run and "How to check the fix" say who is signed in, or that only the
  source is read. No migration and no image changed.

### How it was proven

- Unit tests: `tests/unit/retest.test.ts` has 12 more tests, for the plan, the order of the steps and the sentences.
  The whole suite: 1,394 tests in 61 files.
- `tests/e2e/phase5-retest-more.spec.ts`, through the real interface with the worker and Docker: one project with
  a source folder, two targets with two accounts each, a Standard scan of both, then eight retests.
  - **Access:** signed in as alice and bob, steps `httpx`, `katana`, two sign-ins with a crawl each, `access`.
    Seen again. With the locker repaired: looked for and not seen. 240 seconds and about 240 requests each. Nothing
    of the real customer of the app was asked for.
  - **ZAP signed in, together with our headers check:** signed in as the people who saw it, ZAP once as a visitor
    and once for each of them, `headers` once. Seen again. 303 seconds, 231 requests.
  - **nuclei:** the crawl and nuclei, nobody signed in. Seen again. 60 seconds, 1,052 requests.
  - **A package (Trivy and OSV-Scanner):** steps `trivy` and `osv-scanner` and no crawl. The app received no request
    at all. Seen again, and with the package taken out of the lockfile: looked for and not seen. 25 seconds each.
  - **Session:** signed in as carol and dave, `access` in front of two `session` steps. Seen again, and against the
    repaired copy: looked for and not seen. 88 seconds each. No password is in anything a retest stored.
- `tests/e2e/phase5-retest.spec.ts`: the test that said a ZAP finding cannot be retested now retests one as a
  visitor: the crawl and ZAP, seen again.
- The first run of the new file failed once in a test of its own: it looked for a finding that only ZAP saw signed
  in, and on this app the headers check saw each of them too. The test now takes such a finding.

### The limits, looked at again (2026-12-20)

The owner asked which of the limits of this part could be taken away. Three could.

- **A step is now judged by who it ran as.** Before, the comparison counted a tool as done when any step of it ran
  to its end. So when the sign-in of alice failed and ZAP as a visitor finished, a finding that ZAP saw as alice
  was "looked for and not seen", which reads like a repair. Now `scan_steps.identity` holds who a step runs as
  (migration 0023, one column, no data moved). `stepMissing` in `lib/engine/diff.ts` judges a sighting by the
  step of its reader, and a sign-in step that failed means nothing was looked for as that person, also by a step
  for everybody such as `access`. It holds for the comparison of scans, for a retest and for the attack paths
  (`ranAs`, read by `lib/scan/paths.ts`). Steps stored before the migration have no reader and are judged by
  the tool alone, as before. Six unit tests in `tests/unit/diff.test.ts`; the suite has 1,400 tests.
  Through the interface: the password of alice was changed at the target, and a retest of her locker, which bob
  can read, said "The retest did not look for it: it did not sign in as alice. It says nothing about the
  finding." The access step ran to its end with bob alone, so by the old rule it would have said "not seen".
- **Run on Deep.** New file `tests/e2e/phase5-retest-rest.spec.ts`. A reflected script that only ZAP's active scan
  finds, on a Deep target: the page says before the button that the active scan runs, the step is "passive, then
  active", the app received the crafted request, and the finding was seen again. 1.4 minutes on this small app.
- **Run for `gitleaks`, `testssl` and `httpx`.** In the same file. A key in the source: `gitleaks` alone, no
  request to the target, seen again, and not seen in a repository without the key; 7 seconds each, and the key is
  in nothing a retest stored. A certificate finding on a target over https: the crawl and `testssl`, seen again,
  2.3 minutes. A Server header that `httpx` reported: the crawl alone, since the probe is its first step, seen
  again, 1.2 minutes.

### What it still cannot do

- **A signed-in retest is slow.** Each identity is crawled again, which was most of the four to five minutes. It
  was left: a retest that crawls less hands its steps less than a scan does, and "not seen" would no longer mean
  what it means for a scan.
- **It still looks for every finding of its steps.** A retest of an access finding that no longer sees the other
  access findings changes what their attack paths say, as a scan would: a path can say that it may be closed. That
  is true of what the retest saw, so it was left. The sentence of the path says "the last scan that looked" where
  it was a retest.
- **A step with one run for everybody is judged as a whole.** When the access step ran with bob alone because the
  sign-in of alice failed, that is known from the sign-in step alone. Whether a session that was made held to
  the end of such a step is not read by the comparison.
- **A source retest reads the folder, not what is deployed.** The page says so.
- **Deep was run on a small app.** On Juice Shop the active scan took up to 17 minutes in a scan, and a retest
  there was not run.
- **Not run on a real target:** crAPI, Juice Shop and the local copy of Callpay.

## API documentation pages (built 2026-12-20, approved 2026-12-20)

On Juice Shop the API test was skipped: its specification is not a file of its own, it stands in a script of
the page `/api-docs`. This part reads it out of such a page.

### What was decided

- **A page is read, not run.** No browser loads the page. The step fetches the page as a visitor, the scripts
  that set the page up (four at most) and the links the page names, and reads the text. A specification that a
  script builds at run time is not found, and the step says so.
- **Only JSON is taken out of a script.** After one of the names that Swagger UI and its relatives use
  (`swaggerDoc`, `spec`, `definition`, `openapi_spec`, `apiSpec`), the braces are matched with their strings
  respected, and the text must parse as JSON and be a specification (`isSpecification`). A JavaScript object
  that is not JSON is left.
- **A link out of a page stays in scope.** A link to a specification on another host is logged and not fetched.
- **The base comes from the specification, on the registered origin only** (`baseOf`): Swagger 2 `basePath`,
  OpenAPI 3 the first server on that origin. A server on another host is never used.
- **A specification out of a page is handed to schemathesis as a file.** It is written to a temporary folder,
  mounted read-only at `/spec`, and removed when the step ends, also when it fails.
- **An answer that is a script or a page is not a specification.** The old probe matched on the text of the
  body, so it took `/api-docs/swagger-ui-init.js` for one. It now leaves answers whose content type is
  JavaScript or HTML to the reader of pages.

### What was built

- `lib/engine/api-docs.ts` (new, pure): `looksLikeDocsPage`, `DOCS_WELL_KNOWN`, `readDocs`,
  `inlineSpecification`, `isSpecification`, `baseOf`, `getOperations`.
- `lib/runners/schemathesis.ts`: a run takes the address of a specification or, new, a base address with the
  specification as a file. Both or neither is an error.
- `lib/scan/tools/schemathesis.ts`: `docsCandidates`, `specFromDocs`. The step is skipped with "no OpenAPI
  specification was found on the target. The crawl, the usual paths and the pages that show an API were
  checked.", and also when the specification of a page has no GET operation.
- `tests/fixtures/docs-app.mjs`: an API with its specification in a set-up script, behind a link, or nowhere.

### How it was proven

- `tests/unit/api-docs.test.ts`, 15 tests: braces in strings, a script that is not JSON, a link out of scope,
  a server on another host, a page that only looks like documentation.
- `tests/e2e/phase5-api-docs.spec.ts`, 3 tests, 5.8 minutes, through the interface with the worker and Docker:
  the specification in a script is found and the API test runs against it, the one behind a link too, and the
  target with none is skipped with the sentence above. The first run failed and showed the fault of the old
  probe that is named above.

### What it still cannot do

- **A specification that a script builds or fetches at run time.** That needs a browser.
- **YAML inside a script.** JSON only. A linked YAML file is handed to schemathesis by its address as before.
- **Not run on Juice Shop again.** The fixture has the same shape as its page. A scan of Juice Shop itself was
  not run in this part.

## One normaliser per tool: the gaps (built 2026-12-20, approved 2026-12-20)

Every tool had its normaliser, its fixture and its test. This part looked at what the stored scans hold for what
the normalisers said badly, and closed what it found.

### What was decided

- **The identity of a finding does not move.** The fingerprint hashes the category, so `zapCategory` is a closed
  table: a new line in it would orphan every stored finding of that kind. What a finding is *shown* as is a
  second table, `SHOWN_AS`, that the fingerprint never reads.
- **Left as they are, on purpose.** nuclei's robots.txt and security.txt stay in "other". A schemathesis
  finding stays "other" with no CWE, and so does a trivy configuration finding that names none: no CWE is
  invented. CWE-20 stays "other", since it says too little to be a kind.

### What was built

- `lib/engine/normalisers/testssl.ts`: an id such as `cert_trust <cert#2>` is read as its check (`checkOf`), so
  the second certificate of a server gets the same title and fix text as the first, with "(certificate 2)". The
  dates of a chain certificate are no finding. Titles for the wildcard, the expiry of a chain certificate and
  its OCSP answer. A date inside an unknown title becomes "a date", so the title does not change every day. The
  rule id and the fingerprint keep the full id.
- `lib/engine/normalisers/zap.ts`: `zapShownCategory`: CWE 550, 1295, 215, 210, 211 and 756 are shown as
  information leaks, 598 as authentication, 345 as headers.

### How it was proven

- `tests/unit/normaliser-gaps.test.ts`, with the existing tests of the runners: for each line, the shown
  category changes and the fingerprint is the one it was before.

### What it still cannot do

- **It closes what the stored scans showed.** A check of a tool that no stored scan holds may still be said
  badly. The stored scans are of the fixtures, Juice Shop and crAPI.

## Wider attack paths: a script and a session (built 2026-12-20, approved 2026-12-20)

A path could be joined through one kind of thing, the identifier of a record. This part adds two: a script that
runs in a page of an origin, and a session of an origin that stands in a cookie.

### What was decided

- **Findings of scanners can stand in a path, by a table a person wrote** (`lib/engine/path-facts.ts`). ZAP's
  reflected and stored script rules and our stored-script check give "a script in a page of this origin". A
  session cookie without HttpOnly needs that script and gives the session. A session that signing out does not
  end needs the session. No rule guesses: a rule that is not in the table declares nothing.
- **Proven means seen, in one scan.** The link from the script to the cookie is proven only when the browser
  of the verification stage ran the script and that script read that very cookie. So after a verified script
  the page is loaded once more with a script that writes `document.cookie` into the page, and the step keeps
  the names of the cookies. No value is kept.
- **A link into a session is at most supported.** No check takes a session from one browser to another, and
  none will without a person's approval. The page says so.
- **A check that proved a finding signed in has proved it.** A visitor's check that saw the same finding first
  in the scan kept its own words, and the "verified" of the signed-in check was dropped with them. It is kept
  now (`lib/scan/persist.ts`). The words still stay those of the first check.

### What was built

- `lib/engine/types.ts`: the kinds `script` and `session`, and `shown` on the facts of an observation: what a
  check saw being used.
- `lib/engine/path-facts.ts` (new, pure): `RUNS_A_SCRIPT`, `COOKIE_SCRIPTS_READ`, `declaredBy`, `sessionNeeds`,
  `cookieProbeUrl`, `cookiesRead` (names only, 20 at most).
- `lib/engine/paths.ts`: `judgeHeld` for the new kinds. `lib/engine/session-findings.ts`: the sign-out finding
  declares the cookies it needs. `lib/scan/tools/verify.ts`: the second load and its line of evidence.
  `lib/engine/verify.ts`: `verdictDraft` carries facts. `app/(app)/findings/paths/page.tsx`: the wording.
- `tests/fixtures/header-app.mjs`: an option `search`, off by default, with a page that shows what was asked.

### How it was proven

- `tests/unit/path-facts.test.ts`, with the existing tests of paths and of the verification stage.
- `tests/e2e/phase5-paths-wider.spec.ts`, 4.1 minutes: a Deep scan of the harbour with the search page, signed in as carol.
  ZAP finds the script, the session check finds the cookie and the sign-out. One path of three steps: the first
  link proven, with "that script read the cookie sid, in one scan", the second supported. No value of a session
  is in anything the scan stored. The first run showed both links unproven, which is the fault in
  `persist.ts` named above.

### What it still cannot do

- **A role, a secret and a reachable address are not kinds yet.**
- **A missing link is not sent back to verification as a test.** The one test that exists, the second load, is
  always run after a verified script.
- **A cookie with HttpOnly that a script cannot read gives no link**, which is right, and the page does not say
  that it looked.
- **nuclei's findings declare nothing yet.** The table has ZAP's rules and our own.

## The rest of the verification stage: SQL injection (built 2026-12-20, approved 2026-12-20)

### What was decided

- **`sqlmap` and `dalfox` were weighed and left out. Approved 2026-12-20.** The roadmap named
  both. `sqlmap`, also at its lowest settings, sends many requests of many kinds, among them ones that wait and
  ones that join tables, and its answer is a log to be parsed. The question here is narrow: does the database
  work out what stands in the parameter. Two constants answer it, with six to ten requests, no new image, and
  nothing read. `dalfox` would supply a payload for the browser check, which already has one: the scanner's
  own, changed into a mark.
- **The method.** The parameter is asked with its value alone, with a condition added that is always true
  (`' AND '1'='1`), and with one that is never true (`' AND '1'='2`). A value that is a number is also tried
  as a number (` AND 1=1`, ` AND 1=2`). Every value is asked twice. Verified: the true condition gives the page
  of the value alone and the false one gives another page, both times. The page is compared without the echo
  of what was sent, in every way a page writes it.
- **Never refuted.** A scanner also finds an injection by an error message or by a delay, and this method
  repeats neither. Where it sees no difference the finding stays "not verified", with the reason.
- **Deep only, as a visitor, GET only.** A condition in a parameter is a crafted request. A form that is sent
  with POST is left, and so is a finding that was only seen signed in. Ten parameters at most.
- **The value comes from the crawl.** ZAP reported both injections of the fixture with a single quote as what
  it sent. A condition added to nothing shows nothing. So the value is the one the crawl saw for that page as a
  visitor, and else the harmless start of what the scanner sent. With neither, the finding is left and the log
  says why.

### What was built

- `lib/engine/verify.ts`: the line for ZAP's rules 40018 to 40022, 40024 and 40027, `sqlBase`, `crawledValue`,
  `sqlAsks`, `sqlShape`, `judgeSql`, the rule id `verifier:conditions`.
- `lib/scan/tools/verify.ts`: the requests, through the proxy, counted in the budget of the scan.
- `tests/fixtures/sql-app.mjs`: a shop over a real SQLite database in memory, with a query that takes a text
  and one that takes a number, a page that only shows what it was asked, and a repaired copy.

### How it was proven

- `tests/unit/verify-sql.test.ts`: the judge runs against the real database of the fixture. Both
  injections are verified, the repaired copy and the page that only echoes are "could not tell", a page that
  is never the same twice is "could not tell", and nothing but GET was sent. This test found a fault: a value
  as short as `1` was cut out of the plain page wherever a 1 stood, and not out of the others.
- `tests/e2e/phase5-verify-sql.spec.ts`, 3.0 minutes, through the interface with the worker and Docker: a
  Deep scan of the shop. ZAP reported both injections, and the stage verified both: the text with
  `tea' AND '1'='1` and `tea' AND '1'='2`, the number with `1 AND 1=1` (the page of 1) and `1 AND 1=2` (404).
  No name of a product is in what was kept, and nothing went to another host. The first run verified neither,
  which is why the value now comes from the crawl.
- `tests/e2e/phase5-verify.spec.ts` was run again and passes, with one more assertion: where a script ran, the
  page is loaded once more for the cookies, and nowhere else.

### What it still cannot do

- **An injection that shows only by an error or by a delay** is not verified. It stays "not verified".
- **A parameter in a form that is sent with POST, in a header or in a cookie** is left.
- **A page that changes with every request** cannot be judged, and the step says so.
- **A database that needs another form of condition** (a value in double quotes, inside brackets, or inside
  `LIKE '%...%'` as a search has it) is not verified. See "Run on the real targets" for the last one. More forms mean more requests, and were left until a real target needs them.
- **Proven on SQLite only.** Not run on Juice Shop, crAPI or the local copy of Callpay.

## Retest, third part: the API test and the out-of-band probe (built 2026-12-20, approved 2026-12-20)

### What was decided

- **Both run whole, as in a scan.** `schemathesis` looks for the specification again, also in a page, and
  sends generated GET requests for up to a minute. The out-of-band probe asks the target to fetch an address of
  the listener on this machine, for every parameter that takes an address. The page says each before the button.
- **The probe is on Deep only.** A finding of it on a target that is no longer Deep has no button, as for the
  other steps that only Deep runs.
- **The steps that change the target stay out.** They need a person's yes for one scan, and a retest has no
  page for that yet.

### What was built

- `lib/engine/retest.ts`: `oob` and `schemathesis` in `RETESTED_ALONE`, and two sentences in `sayRetest`.

### How it was proven

- `tests/unit/retest.test.ts`, 34 tests.
- `tests/e2e/phase5-retest-last.spec.ts`, 3 tests, 8.8 minutes: a Deep scan of the planted app (4.6 minutes),
  then a retest of a finding of the probe (the crawl and the probe, the server calls the listener again, 1.3
  minutes) and of a finding of the API test (the crawl and schemathesis, which finds the specification again,
  2.2 minutes).

### What it still cannot do

- **A retest of a step that changes the target.**
- **A schemathesis finding can differ from run to run,** since its requests are generated. A retest that does
  not see it again says "not seen", which for this tool is weaker than for the others. The page does not say
  that yet.

## Checks after the five parts (2026-12-20)

- The whole unit suite, with `npm run check`. `tests/e2e/phase5-paths.spec.ts` was run again after the change
  in `persist.ts`: 5 passed, 23.5 minutes.
- Not run again: the other end-to-end files of Phases 1 to 5.

## Attack paths: being signed in, the source, and an address (built 2026-12-20, approved 2026-12-20)

A path could be joined through three kinds of thing. This part adds three, and with them findings that were
alone before: a key in the source, a fault of the API, a record that only opens signed in.

### What was decided

- **Being signed in (`role`).** A session that anybody can make up gives it. So does the cookie of the session
  where scripts can read it, which itself needs a script in a page. A record that the access check saw opened
  by somebody who was signed in needs it. What a visitor saw too needs no session, and is not joined. The value
  is "signed in at this origin", never a named person: whose account an attacker gets depends on whose
  session it is.
- **Such a link is never proven.** No check carries a session to the next finding, and none may without a
  person's yes for the scan. It is supported when both findings are verified, and the page says that no test of
  it exists.
- **The source (`source`).** A `.git` folder that the site hands out gives the source. A key that gitleaks
  found in a file of the source needs it. A key in a script that the site sends to every browser needs nothing,
  so it is not joined.
- **An address (`address`).** A specification that is handed out names addresses. A fault that the API test
  found needs its own address, because that tool knows no address but the ones the specification names. Only
  the verification stage gives an address, after it read the file itself in that scan, and only one that the
  crawl of a visitor did not reach by the pages of the site. So the join is always something that was seen.
- **"Supported" now has two forms.** For the three older kinds it is as it was: both findings verified, the
  join not seen. For the source and an address the join can be seen while the finding it leads to has no second
  method at all: nothing tests a key of gitleaks or a fault of schemathesis again. There the link is supported
  when the join was seen, and proven only when the next finding is verified too. A path is still rated by its
  proven links alone, so no path is rated by a finding that nothing verified.
- **A secret that opens something is not a kind.** No check uses a key it found, and none should. The key is
  the end of its path.

### What was built

- `lib/engine/types.ts`: the kinds `role`, `source` and `address`.
- `lib/engine/path-facts.ts`: `roleAt`, `SOURCE`, `HANDS_OUT_THE_SOURCE`, `addressAt`, `sessionCookieGives`, and
  three more lines in `declaredBy`.
- `lib/engine/session-findings.ts` and `lib/engine/access-findings.ts`: the session check and the access check
  declare the new facts with their findings.
- `lib/engine/paths.ts`: `judgeRole`, `judgeSeen`, and `visitor` on a finding. `lib/scan/paths.ts` reads which
  findings a visitor saw too.

### How it was proven

- `tests/unit/path-kinds.test.ts`, 20 tests, with the existing tests of paths. Among them: a script, the cookie
  it reads and the record that the session opens stand in one path of three steps.
- `tests/e2e/phase5-paths-kinds.spec.ts`, 4.9 minutes, through the interface with the worker and Docker. See
  the next section: the links through the source and through an address, with their tests.
- The link through being signed in is proven in the unit tests and on crAPI. See "Run on the real targets".

### What it still cannot do

- **A link through being signed in is declared by the access check alone.** A finding of a scanner that was
  only seen signed in declares nothing: that a visitor did not see it may mean that the visitor's crawl did not
  get there.
- **nuclei's findings still declare little:** only its rule for the `.git` folder.
- **A reachable address inside a network** (what a server fetches for an attacker) is not a kind.

## A missing link is tested by the verification stage (built 2026-12-20, approved 2026-12-20)

The roadmap: "a missing link can be sent back to verification as a test, inside the same scope and profile".

### What was decided

- **A link is tested where a test that only reads can show the join.** Three such tests exist now. The first
  was built with the wider paths: a page whose script ran is loaded once more, and the script says which
  cookies it reads. Two are new.
- **The source.** When a scan sees a `.git` folder that is handed out and something in the source, the stage
  asks the folder which commit it is at (`HEAD`, the file of its branch, or the packed list), looks for that
  commit in the source folder of the project, and fetches the object of the commit. Shown: the commit is in
  the source and the object came back. Five reads at most, as a visitor.
- **A control.** The proxy keeps the text of an answer only when the answer is text, so of an object only the
  status and the type arrive. That is a weak sign. So an object that cannot exist is asked for as well, and
  the test counts only when that one is refused.
- **An address.** The second fetch of a specification now also reads the addresses it names, and keeps the
  ones where this scan found something and that no page leads to.
- **What is kept.** Seven characters of the commit, as a person writes one. Nothing of an object, and nothing
  of the specification but the paths where a finding is.
- **The test is no verdict on the finding.** It is an observation of the stage under a rule of its own
  (`verifier:same-source`) and sets no verification.
- **No test for a session.** It would mean using a session where it was not made. The page says so for such a
  link, and says for every other link that is not proven which test would prove it (`whatWouldProve`).
- **The identifier needs no new test.** The access check already asks as every reader, so a reader who can
  open the record is seen doing it.

### What was built

- `lib/engine/link-tests.ts` (new, pure): `gitFolderOf`, `headOf`, `hashIn`, `packedHash`, `looksLikeObject`,
  `judgeSource`, `addressesNamed`, `names`, `addressesGiven`, `whatWouldProve`.
- `lib/scan/source-commit.ts` (new): looks for a commit in the files of a repository, without running git.
- `lib/scan/tools/verify.ts`: the two tests. The step now also runs when it has a link to test and no finding.
- `lib/engine/verify.ts`: `linkDraft`. `db/queries.ts` and `components/findings/attack-path.tsx`: the
  sentence under a link.

### How it was proven

- `tests/unit/path-kinds.test.ts`: the files of a repository, a commit by its object, by a branch, by the
  packed list and by the log, the control, the patterns of a specification.
- `tests/e2e/phase5-paths-kinds.spec.ts`: the planted app hands out the whole `.git` folder of a repository
  that is the source folder of the project, with a payment key in a file. The stage showed the same commit and
  fetched its object, and the app refused the made-up one. The folder leads to the key and the specification
  to the fault at `/api/items/{id}`, both supported, with the sentences that say which half is missing. Nothing
  else was joined, the key is in nothing the scan stored, and nothing went to another host. The first run
  showed that the proxy keeps no binary answer, which is why the control was added.

### What it still cannot do

- **Packed objects.** A repository that was cloned keeps its objects in packs, and the object of its commit
  is then not a file of its own. The test says "not shown" and why. Reading a pack was left.
- **A commit that the scanned copy holds only in a pack** and that no branch is at is not found.
- **YAML.** A specification in YAML is not read for its addresses.
- **A test is run in the scan that sees both findings.** A link between findings of two scans is not tested
  until one scan sees both.

## Labels in the list of findings (built 2026-12-20, approved 2026-12-20)

### What was decided

- **A mark beside the finding, in words.** "Payments" when the finding is at a route that a person labelled so.
  "Leads to Payments" when an attack path leads from it to such a finding and every step is proven. "May lead
  to Payments" when a step is not. One mark for each kind of label, and being at a route goes before leading
  to one.
- **A filter, "Reaches".** A kind of label, or any labelled route. It is shown only when the project has a
  label.
- **Worked out when the list is shown,** as on the page of a finding. Nothing is stored, so a label that is
  added or removed holds for every finding at once. No label moves a severity or the order of the list.

### What was built

- `lib/engine/impact.ts`: `marksOf`, `markWords`, `marksMatch`. `lib/targets/labels.ts`: `marksOfProject`.
- The list of findings and the page of a scan show the marks (`components/findings/finding-list.tsx`), and the
  filter bar has the filter.

### How it was proven

- `tests/unit/impact.test.ts`, 3 more tests.
- `tests/e2e/phase5-impact.spec.ts`, 2 tests, 6.6 minutes: in the list the locker has "Personal data", the
  board that hands out its identifier has "Leads to Personal data", and the card has neither. The filter by
  Personal data and by any label shows the first two and not the card, the filter by Admin shows nothing, and a
  word that is no label filters nothing. One older assertion of this file was stale since the second part of
  the retest (a finding seen signed in can be retested) and was brought up to date.

### What it still cannot do

- **Not in a report.** There is no report yet (Phase 9).
- **The filter is applied after the list is read,** which shows 500 findings at most. In a project with more,
  a finding that reaches a label can be past the 500 and not shown.
- **No sort by what a finding reaches.**

## Run on the real targets (2026-12-20, approved 2026-12-20)

Everything of this day was proven on small fixtures. This is what three applications that nobody here wrote for
the purpose showed. Each ran through the interface, with the worker and Docker.

### crAPI, Standard, signed in as two customers

`tests/e2e/crapi.spec.ts`, 3 passed, 15.1 minutes.

- **The link through being signed in stands on a real application.** The session check found that a made-up
  session is accepted. The access check found a vehicle location and a mechanic report that open for another
  customer. Both are joined to the made-up session, as supported: "No check used such a session at the next
  finding, so that the one opens the other was not seen."
- **What a visitor can open is left out, rightly.** An order opens without signing in. It needs no session and
  is joined to none.
- **The older proven path is still there:** the forum hands out the identifier of a vehicle, and the same
  reader used it for the location.
- **It showed something to add.** The forum itself answers only somebody who is signed in, so the finding that
  it hands out an identifier needs a session too. `identifierDraft` now says so, which makes a path of three
  steps: a made-up session, the forum, the location. That was added after the run. It is in the unit tests and
  was not run on crAPI again.
- The verification stage had nothing to test: no scanner reported a file, a script or an injection there.

### Juice Shop, Deep, signed in as two customers

`tests/e2e/juice-shop.spec.ts`, 2 passed, 23.1 minutes.

- **The specification was found in the page.** The API test read `/api-docs/` and found the specification that
  the page carries. It has no operation that is read with GET, so the step was skipped and said so. On
  2026-12-15 it was skipped because no specification was found at all.
- **A made-up session is accepted, and nothing is joined to it.** The access check compared 14 routes across
  both customers and a visitor and found no record that opens for the wrong reader. So there is no path, and
  the page says that there is none.
- **The second method for SQL injection was not tried.** ZAP's active scan reported no injection in this scan.
  It reported one on this application in an earlier scan without a sign-in. Where the scanner does not report,
  the stage has nothing to test again: it finds nothing by itself.
- The stage verified one finding: the Prometheus metrics, by a second fetch.

### The local copy of Callpay, Standard, signed out

A new target in the project of the local copy, beside the Recon one, so the Recon history stays as it was. One
scan, 2.9 minutes. Reads only: the proxy allowed GET, HEAD and OPTIONS to `agent.callpay.lh:443` and nothing
else.

- 26 findings: 4 medium, 7 low, 15 info, from the header checks, ZAP's passive scan, testssl, nuclei and httpx.
  Nothing high.
- **No path, and nothing verified.** Signed out, the application shows a sign-in page and little more: 21
  addresses, no API route, no specification. Nothing gives what another finding needs, and the stage had
  nothing to test.
- The crawl left 5 addresses alone that look like they sign out or change something.
- **What this says:** everything this phase built about access, sessions and paths needs a sign-in to show
  anything here. The next step for this target is the one that was planned: reading with two test merchants.

### Limits that these runs showed

- **A parameter inside `LIKE '%...%'` is not verified by the two conditions.** A search usually puts its value
  between two percent signs. The condition is then followed by the closing `%'`, so it compares `'1'` with
  `'1%'`, which is never equal, and the true and the false form give the same page. The answer is "could not
  tell", which is honest and useless there. Juice Shop's search is of this kind. A form of the condition for
  it was thought through and not built: it is left as a known limit.
- **The stage depends on the scanner.** It tests what was reported. An injection that ZAP does not report is
  not looked for.
- **A link through being signed in is supported at best,** on every target, by design.
- **crAPI was not run again** after the change to `identifierDraft`.
- **The other end-to-end files of Phases 1 to 5 were not run again**, beside `phase5-paths-kinds`,
  `phase5-impact`, `crapi` and `juice-shop`. `phase5-paths.spec.ts` was not run after the new facts of the
  access check: its fixture has no session finding, so no new link is expected there, and that was not shown.

## Retest, fourth part: the steps that change the target (built 2026-12-20)

Built under the approval of 2026-12-20 to close the phase with it. Not looked at by the owner yet.

### What was decided

- **A retest of such a step is a scan that changes the target, in everything that matters.** The write tests,
  the recovery check and the reviewed templates that make or change something can run again for one finding.
  Nothing about when they may run was made easier for it: a target marked as disposable, a container whose
  containment was verified not longer than 30 minutes ago, what a person confirmed for the step, and that
  person's yes for this one retest.
- **No yes, no retest.** A scan has a way on without the changes: it scans and only reads. A retest of the
  write tests that does not write would look for nothing, so there is no such half. The dialog has "Do not test
  again", which starts nothing and is where the keyboard starts, and "Run these tests".
- **The yes is bound to the whole of what a scan would change.** It carries the same digest as the yes for a
  scan: the address, the scope, the container, every recipe, the recovery check and every template. So the
  worker asks its question with the code that a scan runs through, and a change to anything of it ends the
  yes, also to a part that this retest does not run. That is stricter than it has to be, on purpose.
- **Only the step that reported the finding runs.** The dialog shows the tests of that step alone, and only
  those are put into the configuration of the retest. A retest of the write tests runs no recovery check and no
  template, whatever the target has.
- **The write tests compare people,** so a retest of them signs in as everybody a scan signs in as.

### What was built

- `lib/engine/retest.ts`: `CHANGES_THE_TARGET`, the three steps. `planRetest` takes them, says in the plan
  which steps change the target (`changes`), and refuses with a sentence when a scan of the target no longer
  runs the step: the target is not disposable any more, or what the step works with was removed. `sayRetest`
  says what each of the three does, and that the retest asks first.
- `lib/scan/retest.ts`: the plan is made from what a scan of the target would be queued with today.
  `createRetest` takes the yes. For a step that changes the target it asks what `createScan` asks: the target
  may be disposable, the recovery check fits, and `approve` says the yes counts. Without a yes it throws. The
  retest then carries the approval, the mark of a disposable target and only its own recipes, recovery check
  or templates. A retest that reads carries none of this, whatever was sent with it. The approval is written
  to the audit log as for a scan, with the finding it belongs to.
- `lib/scan/plan.ts`: a retest hands a recipe, the recovery check or a template only to a step that it names,
  and a retest of the templates gets the image of nuclei.
- `lib/containment/check.ts`: `changeOffer` can be asked for the steps of a retest. It shows their tests and
  keeps the digest of the whole.
- The page of a finding: the dialog "This retest changes the target", made of the same parts as the dialog of
  a scan, with no box ticked beforehand. Where the containment is not checked, not verified or too old, the
  page says why the retest cannot be started, and has no button.
- The worker was not changed. Its check of the yes, of the containment and of what was confirmed, the ledger
  that every change passes before it is sent, and the cleanup of a step are the ones a scan runs through.

### How it was proven

- `tests/unit/retest.test.ts`, 35 tests: the plan for each of the three steps, the two refusals, that a recipe
  reaches only the step that is named, the image for the templates, and the sentences of the page.
- `tests/e2e/phase5-retest-changes.spec.ts`, 2 tests, 6.2 minutes, with the worker and a real container on a
  network that leads nowhere (the copy of the write app with its checks missing):
  - A scan with a yes finds what the write tests report. The page of such a finding says that the retest
    changes the target and asks first. The dialog opens with both boxes empty and the keyboard on "Do not test
    again", one box alone is not enough, and "Do not test again" queues nothing.
  - Asked without the page, the server refuses three times: no yes, a yes with one box open, a yes to another
    digest. Nothing is queued and nothing on the target changes.
  - With the yes the retest runs the proxy, the crawl, the sign-ins and the write tests, and no other step.
    The target shows more changes than before, every record that was made is removed, the finding is "seen
    again", the audit log has the approval with the finding and the recipes, and the next retest asks again
    with empty boxes. No scan container is left.
  - A retest that was approved and then waited 31 minutes: the worker skips the write tests ("longer than 30
    minutes"), nothing on the target changes, and the page says that the retest says nothing about the finding.
  - A check of the containment that is too old: the page says why and has no button, and the server refuses.
    A target that is no longer disposable: the page says that a scan no longer runs the step.

### What it still cannot do

- **Only the write tests were run again through the interface.** The recovery check and the templates that
  change the target go the same way in the code and are covered by unit tests of the plan. No retest of
  either was run against a target.
- **The yes covers more than runs.** A change to a template ends the yes for a retest of the write tests.
  A person then opens the page again and reads what is there now.
- **A retest of the templates runs all approved templates,** not only the one that reported the finding, as
  every step runs whole in a retest.

## Where Phase 5 ends (2026-12-20)

### What was decided at the end

- **The phase is closed with every item ticked.** What an item could still grow into was moved out and is
  listed once, under "Left for later" at the end of Phase 5 in `ROADMAP.md`.
- **Our own conditions and our own browser check stand where the first plan named `sqlmap` and `dalfox`.** The
  roadmap text and its two tables of tools were changed to what was built.
- **The labels and the comparison in a report** are written into the first item of Phase 9.
- **The file is now `PHASE_5_COMPLETE.md`.** It was `PHASE_5_PROGRESS.md` while the phase was open.

### What was planned for the closing and is not built

**The second method for SQL injection, for a parameter inside `LIKE '%...%'`.** It was part of the plan that
was approved for closing the phase. The assistant that writes this code was stopped by its own safety check
each time it wrote more forms of an injection condition, three times in all, and was told not to try again.
`sqlAsks` in `lib/engine/verify.ts` is as it was approved. A person can add the form there: the judging
(`judgeSql`) does not have to change. Until then a finding in such a parameter gets "could not tell", keeps
the severity its scanner gave it, and is never called refuted.

### What was run on the final code

- `npm run check`: typecheck, lint, 66 unit test files with 1,478 tests, and the build. All passed.
- `tests/e2e/phase5-retest-changes.spec.ts`: 2 passed, run again on the final code (4.9 minutes).
- `tests/e2e/phase3f-containment.spec.ts`: 8 passed (10.2 minutes). The dialog of a scan shares its parts
  with the new dialog of a retest, so the yes for a scan was run again.
- `tests/e2e/phase5-retest.spec.ts`: 6 passed (8.7 minutes), after one repair of the test and none of the
  product. The notice "A scan or a retest of this target is already queued or running." is read out too, so
  its words are on the page twice for a moment, and the test now takes the first.
- No scan container was left after any of these.

Not run again for the closing: the other end-to-end files, and crAPI, Juice Shop and the local copy of
Callpay. Their last runs are in the sections above, with their dates.

### The limits that are left

Each is in the section of its part, under "What it still cannot do". The ones that were moved out of the
phase are listed once in `ROADMAP.md`, under "Left for later" at the end of Phase 5:

- SQL injection in a parameter inside `LIKE '%...%'` gets "could not tell".
- Attack paths know six kinds of thing. Not a reachable address inside a network, not a secret that opens
  something, and of nuclei only what the table names.
- A link through being signed in is supported at best, by design.
- The source link test does not look into pack files.
- A specification that a script builds at run time is not found.
- The choice of templates by technology covers five products, on Standard.
- No report shows the labels or the comparison yet. That is Phase 9.
- CVSS 4.0 and 2.0 vectors are not worked out.
- The verification stage tests what a scanner reported. What no scanner reports is not looked for.
- A retest of the recovery check or of the templates that change the target was not run against a target.

### What comes next

Phase 4B, in the build order of the roadmap. First "Correlation through the route inventory": a finding at
an address is joined to the route in the source that answers it. Beside it, on the local copy of Callpay:
reading with two test merchants, which is the first scan there that can show an attack path.
