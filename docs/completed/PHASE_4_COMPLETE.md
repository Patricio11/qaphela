# Phase 4 complete: the source, its packages, its secrets and its configuration

Phase 4 is built in two parts (ROADMAP.md). 4A comes straight after Phase 3, and 4B after Phase 5. This page records
each item as it is built, in that order.

## 4A: known vulnerabilities in the packages (built and approved 2026-12-18)

A project with a source folder has its packages checked on every Standard and Deep scan. Two tools read the
lockfiles: Trivy 0.77.0 and OSV-Scanner 2.7.1, both pinned by digest. Trivy also checks Dockerfiles and
infrastructure files. Nothing is sent to the target. No migration, and no new proxy image.

### What was built

- **Two steps,** "Check the packages and the configuration files of the source with Trivy" and "Check the packages
  of the source against the OSV database" (`lib/scan/tools/deps.ts`). They come after the visitor's crawl. Without a
  source folder both are skipped, and say so.
- **The scan of the source has no network at all.** The source folder is mounted read-only, the container runs as
  nobody, with every capability dropped. No name of a package and no line of the source leaves this computer.
- **The databases of advisories** are public and large, and change every day. They are kept in one Docker volume,
  `qaphela-vuln-db`, and fetched again when they are older than a day (`lib/scan/vuln-db.ts`).
  - The fetch is done by another container. It is given the volume and nothing else: nothing of the project,
    nothing of the target. It asks for the whole database, as everybody does.
  - OSV-Scanner fetches a database only when it reads a package of that ecosystem. So the fetch is given a made-up
    lockfile with one package, written inside the container.
  - When a fetch fails and an older database is there, the older one is used and the step says so. When none is
    there, the step fails and says that the packages were not checked.
  - The step says when the advisories were made and fetched.
- **The worker names every lockfile** for OSV-Scanner. The tool never walks the folder. `node_modules`, `vendor`,
  `.git` and what a build made are left out for both tools, so a lockfile of somebody else's package is not taken
  for the project's own. Nothing of the project is built or run: call analysis is off.
- **One advisory for one package is one finding,** whichever lockfile names the package and whichever tool saw it
  (`lib/engine/normalisers/deps.ts`). For that both tools use the same three words: the ecosystem as OSV names it,
  the package name, and the advisory by its CVE number, else its GHSA id.
- **Severity is the tool's or the advisory's,** never worked out. Where an advisory has only a CVSS score, the score
  is put into words by the scale of the CVSS specification. Where the two tools disagree, the higher one is shown
  with what each said. An advisory without a severity is Low, and says so.
- **The fix:** of the versions an advisory lists, those above the installed one. An advisory lists one for each
  release line.
- **Trivy's checks of Dockerfiles and infrastructure files** are observations of category `config`, with the file,
  the line and the flagged lines. Secrets in such a line are masked before anything is stored.
- **A tool's report is not written to the step's log.** Only what the tool says about itself is.

### How it was proven

- 35 new unit tests on real output of both tools. 39 safeguards were broken on purpose, one at a time. A unit test
  failed for 38. The other one showed a case that no test had, a file whose name only ends like a lockfile's. The
  test was added, and then it failed too.
- `tests/e2e/phase4a-deps.spec.ts`, whole Standard scans through the interface, with the worker and Docker. The
  source folder is `tests/fixtures/planted-repo.mjs`: four packages with advisories that have been public for
  years, one lockfile twice, a Dockerfile with two plain mistakes, and lockfiles under `node_modules` and `vendor`.
  - Both tools found every planted advisory, and each is one finding with an observation of each tool.
  - Nothing under `node_modules` or `vendor` was reported.
  - Where the two disagree (`symfony/http-kernel`, CVE-2022-24894: High for Trivy, Moderate for the advisory), the
    finding is High, though the lower rating came last.
  - The log has no report of a tool in it.
  - A second scan made no new finding and fetched nothing.
  - A project without a source folder: both steps skipped, with the reason.
- What a step says when this computer is offline, and the six other ecosystems of OSV-Scanner, were proven later:
  see "4A: the limits of the first two items" below.

### What it still cannot do

- **It says that a package with a known flaw is installed, not that the flaw can be reached.** Whether the source
  imports the package at all was built later: see "4A: whether the source imports the package" below.
- **It needs the internet once a day,** for the databases. A computer that is never online can check no packages.
- **The first fetch is large:** about 150 MB for Trivy, which becomes 1.9 GB in the volume. For OSV it was 214 MB for
  npm and 11 MB for Packagist. The six other ecosystems are 73 MB together.
- **OSV-Scanner is given lockfiles of eight ecosystems:** npm, Packagist, PyPI, Go, RubyGems, crates.io, Maven (the
  Gradle lockfile only) and NuGet. A `pom.xml` is not given to OSV-Scanner, and Trivy reads it without the internet, so
  what a `pom.xml` takes from a parent that is not in the folder is not known. npm and Packagist run in the
  end-to-end test. The six others were run once by hand, see below.
- **A project without a lockfile** has no package checked. A `package.json` alone does not say which versions are
  installed.
- **Each tool knows advisories that the other does not.** Such a finding has one observation. On the planted folder
  most are known to both.
- **An advisory with two CVE numbers** is one finding for OSV-Scanner and two for Trivy. One of the two then has
  only Trivy's observation.
- **The two tools' findings are joined by their name only.** Joining what ZAP, nuclei and these tools say about one
  flaw is Phase 5.
- **A path with unusual characters** is not given to OSV-Scanner. Trivy still reads that lockfile.

## 4A: known to be exploited (built and approved 2026-12-18)

CISA, the United States agency for cyber security, publishes a catalogue of vulnerabilities that somebody is known
to have used in an attack (Known Exploited Vulnerabilities, KEV). A finding whose CVE number is in it is listed
first, and says why. Migration 0013 adds one column, `findings.known_exploited`. No new image.

### What was built

- **The catalogue is fetched once a day,** from `www.cisa.gov` over https, by the container that also fetches the
  databases of advisories. It is kept in the same volume. The certificate is checked: the same download refused three
  test sites with a bad certificate.
- **A download replaces the copy only when it looks like the catalogue** and is not far too large. A broken download
  never takes a good copy away.
- **Which findings are looked up:** every observation that names a CVE number. Trivy and OSV-Scanner name them for
  packages, nuclei for its CVE templates, testssl.sh for the TLS flaws it knows by number.
- **The first step of a scan that names a CVE** has the catalogue read, once for the scan, and its log says which
  copy: when CISA released it, how many entries, when it was fetched.
- **A finding in the catalogue** is listed first in the findings list, above any severity, with a mark "Known to be
  exploited". Its page has a panel with the day it was added, the name and the product as CISA writes them, what CISA
  tells United States agencies to do and by when, and whether CISA knows of its use in ransomware campaigns.
- **No severity changes.** The panel also says that this does not mean the target was attacked.
- **When the catalogue cannot be fetched or read,** nothing is marked in that scan, and no finding loses its mark.
  A catalogue with nothing in it is taken for a broken one.

### How it was proven

- 10 new unit tests, on four entries of the catalogue as CISA wrote them. 18 safeguards were broken on purpose, one
  at a time, and a unit test failed for each.
- `tests/e2e/phase4a-deps.spec.ts`: three of the planted packages have an advisory in the catalogue (Laravel
  Ignition, PHPUnit and the Laravel framework).
  - Exactly those three findings are marked, of 60 and more.
  - They are the first three of the findings list. The one of the Laravel framework is High, and stands above
    Critical findings that are not in the catalogue.
  - The page of the Ignition finding has the panel, with CISA's words and the ransomware sentence.
  - The step's log names the copy of the catalogue: the day CISA released it and more than a thousand entries.
- `phase3f-nuclei`, `phase2` and `phase3` were run again with it: 4, 10 and 7 tests pass.

### What it still cannot do

- **Only findings that name a CVE number.** The catalogue lists CVE numbers and nothing else. So an advisory that
  has only a GHSA id cannot be in it: the seven such advisories of the planted folder name no CVE anywhere, not in
  their other names and not in their references. A flaw of the target's own code has no CVE either.
- **The catalogue names products, not packages.** A finding is matched by its CVE number alone, and its panel says
  so and asks the reader to compare the product. A product that the target runs, such as a web server, is matched
  only when a tool reports a CVE for it.
- **It is one signal.** How likely an attack is (EPSS), and how all signals weigh together, is Phase 5.
- **Not being in the catalogue says little.** CISA lists what it has evidence for, and most flaws that are used in
  attacks on web applications are not CVEs at all.
- **A finding that is no longer seen keeps its mark** as it was at its last scan.

## 4A: the limits of the first two items (built and approved 2026-12-18)

Four things that the two items above could not do or had not proven. No migration, no new image.

### What was built

- **What ZAP reports is looked up too.** ZAP names CVE numbers in an alert's name, its text, its references, and in
  what it adds for one response (the list that a version number in a header stands for). Those numbers are now the
  alert's `cves`, and the scan compares them with CISA's catalogue like any other.
- **Such a ZAP finding can rest on a version number only.** It is then listed first as a lead, and its reasons still
  say that it was lowered and that the installed version must be checked. Its severity does not change.
- **The panel says how the match was made:** by the CVE number alone, so the reader should check that the product
  CISA names is what was found.
- **A fault was found and fixed: an old OSV database was said to be of today.** When OSV-Scanner could not fetch, the
  database that was already there got a new day of fetching. The next scans would then not have tried again for a
  day, and would have said that the advisories were fresh. Now the day is written only when the tool ends without an
  error (it ends with 127 when it cannot fetch).

### How it was proven

- 1 new unit test for ZAP and 1 changed for the OSV fetch. 9 more safeguards were broken on purpose, one at a time.
  A unit test failed for 8. The other one showed that no test gave ZAP a CVE in what it adds for one response. The
  case was added, and then it failed too.
- **Offline, by hand:** the three fetches were run through the real code with their containers put on no network.
  - With the databases that were there, and a clock two days ahead: each source said that it could not be fetched
    and that the older one is used. The catalogue was read from the older copy. The volume was the same afterwards,
    to the second. That is what showed the fault above: before the fix, the two OSV days had changed.
  - With an empty volume: Trivy and OSV-Scanner said that the database could not be fetched, and the catalogue that
    no finding is marked in this scan. Nothing was written. The two steps then fail with a sentence that says this
    computer needs the internet once a day.
  - With an empty volume and a made-up note of a Trivy database three days old: "It could not be fetched. The older
    one is used."
- **The six other ecosystems of OSV-Scanner, by hand:** PyPI, Go, RubyGems, crates.io, Maven and NuGet were fetched
  into a trial volume with the real script, in half a minute. One old package of each was then scanned without a
  network and read by the normaliser: every one had findings with CVE numbers (Django 2.2.0 had 49, Rack 2.0.1 had
  42, log4j-core 2.14.1 had 8, one of them CVE-2021-44228).
- These two were runs by hand, not tests that run again. The trial volumes and files are removed.
- **Every end-to-end spec that needs no other target was run again on this code,** in one run of two and a half
  hours: 125 tests of 20 files, all pass. That is every spec of Phases 0 to 3 and `phase4a-deps`.
- **Juice Shop and crAPI** were run again after the list of packages below was added: see there.
- **No whole scan has marked a ZAP finding yet.** None of the targets here has a ZAP alert whose CVE is in the
  catalogue, so that ZAP's alerts are looked up is proven by the unit test only.

## 4A: the list of packages, SBOM (built and approved 2026-12-18)

A software bill of materials (SBOM) is the list of what a project is made of: every package and its version. A scan
now makes one of the source folder and keeps it. One new image, syft. Migration 0014 adds one table, `scan_sboms`.

### What was built

- **A step "List the packages of the source (SBOM)"** on Standard and Deep, before the two steps that check the
  packages. syft reads the lockfiles in a container with no network, the source folder read-only, as nobody. It is
  given no database and nothing else. It builds nothing.
- **The folders the other steps leave out are left out here too:** `node_modules`, `vendor`, build output. So the
  list is what the project's own lockfiles name, as for the findings.
- **The list is stored with the scan,** one for a scan, as a CycloneDX document (version 1.7 with this syft). A scan
  whose source names no package stores none: an empty list would say that the project is made of nothing.
- **It is cleaned before it is stored.** A lockfile can name a private registry with a name and a token in the
  address. Those are taken out of every text of the document, with whatever else looks like a credential, and a text
  that is far too long is cut.
- **The scan's page says how many packages** in how many files, and which syft listed them, with a link that saves
  the document as a `.cdx.json` file. Without a source folder the step is skipped with the reason, and the page has
  no such row.
- **It makes no finding.** Its report is never logged, only how many packages each file names.
- **The image:** `ghcr.io/anchore/syft` v1.57.2, by digest. v1.58.0 was two days old on the day of pinning and was
  not taken.

### How it was proven

- 12 new unit tests, on syft's real output over the planted folder. 18 safeguards were broken on purpose, one at a
  time. A unit test failed for 16. Of the other two, one was a check that could never matter and was removed. The
  other showed a case no test had, a package that two files name. The test was added, and then it failed too.
- `tests/e2e/phase4a-deps.spec.ts`, whole Standard scans:
  - The step lists 10 packages from 3 files, and the row in the database says the same.
  - The scan's page shows the sentence and the link. The saved file is a CycloneDX document with every planted
    package and its version, and with nothing from `node_modules` or `vendor`.
  - A scan that does not exist answers 404, and an id that is none answers 400.
  - The step's log has the files and their counts, and not the document.
  - A project without a source folder: the step is skipped with the reason, nothing is stored, no link, 404.
- By hand before that: syft ran with no network over the planted folder in four seconds.
- **Juice Shop and crAPI, on this code:** Juice Shop on Standard 2 tests and on Deep 2, crAPI 3, all pass. They
  have no source folder, so the three steps of the source are skipped there with the reason.

### What it still cannot do

- **Nothing reads a stored list yet.** The roadmap's reason for keeping it is that a new advisory can be compared
  with old scans without scanning again. That is not built. It is a new kind of work, not a step of a scan: which
  scans to look at, when, and where a finding goes that no scan saw. It needs a design and a decision first.
- **Only what lockfiles and manifests name.** A file copied into the source by hand is not on the list, and neither
  is what the target runs but the source folder does not hold, such as the web server.
- **It is not compared with what Trivy and OSV-Scanner read.** The three read the same lockfiles in their own way,
  so the counts can differ.
- **A list can be several megabytes** for a large project, and every scan keeps its own. Nothing removes old ones
  but the removal of the scan or the project.
- **The time and the serial number in the document are syft's.** Two scans of the same source give two documents
  that differ in those.
- **Only npm and Composer lockfiles were run here.**

## 4A: whether the source imports the package (built and approved 2026-12-18)

A lockfile names every package that is installed, and most of them are there because another package needs them.
A finding of a package now says whether a file of the source itself names that package. No new image. Migration
0015 adds one column, `findings.imported`.

### What was built

- **The two steps that check the packages read what the source imports,** once for a scan: the scripts
  (JavaScript, TypeScript, Vue, Svelte) and the PHP files. Only names of packages and paths of files are kept.
  The folders of other people's code are not read, as for everything else.
- **npm:** a file imports a package when it names it in `import`, `export ... from`, `require` or `import()`.
  `lodash/fp` is the package `lodash`.
- **Composer:** a package's entry in `composer.lock` says which namespaces its classes are in (PSR-4 and PSR-0). A
  PHP file imports the package when it writes a name in one of them.
- **A finding of an imported package** says so in its reasons, with the first five files and how many there are.
- **A finding of a package that no file imports** says that, has the tag "Not imported by the source" in the list,
  and is listed after the other findings of its severity. It is never hidden, and its severity does not change: the
  package can still run, as a part of another package that is imported.
- **A finding in CISA's catalogue is still listed first,** imported or not.
- **Where it cannot be told, nothing is said:** another ecosystem, a source without a file of that language, or a
  Composer package that names no namespace (PHPUnit lists its files, for one). Each step's summary counts the three:
  imported, not imported, could not be told.

### How it was proven

- 12 new unit tests. 33 safeguards were broken on purpose, one at a time. A unit test failed for 31. One of the
  other two showed a case no test had, a PHP file that names two classes of one package. The test was added, and
  then it failed too. The last one is a check that only tells the compiler what kind of finding it is, and cannot
  change a result.
- The planted folder now has a PHP file that uses Guzzle and Laravel, beside the script that requires lodash, and
  a file under `node_modules` that requires minimist.
- `tests/e2e/phase4a-deps.spec.ts`, whole Standard scans:
  - Every finding of lodash, Guzzle and Laravel is "imported", with the right file.
  - Every finding of minimist, Symfony's HTTP kernel and Ignition is "not imported". That another person's code
    under `node_modules` requires minimist changes nothing.
  - For PHPUnit nothing is said.
  - In the list, minimist (Critical, not imported) stands after every other Critical that is not in CISA's
    catalogue, and before the first High. The tag is on exactly the findings that are not imported.
  - The page of the minimist finding has the sentence, and its severity is still Critical.

### What it still cannot do

- **It reads names, not calls.** "Imported" does not say that the part with the flaw is used. "Not imported" does
  not say that the package never runs.
- **Only npm and Composer.** For PyPI, Go, RubyGems, crates.io, Maven and NuGet nothing is said.
- **The whole source folder is one project.** In a folder with several projects, a file of one counts for the
  lockfile of another.
- **What it does not see:** a package that is only run as a command (in a script of `package.json`), one that a
  configuration file names (a Laravel service provider, a Babel or ESLint plugin), a name that is put together
  while the program runs, and a Composer package whose classes have no namespace.
- **A name in a comment counts as an import.** That errs towards "imported", which hides nothing.
- **A finding keeps what the last scan that could tell said.** If the source folder is taken away, the mark stays.
- **A file larger than 1 MB is not read,** and no more than 20,000 files. The log says how many were passed over.
- **It is a rank, not a weight.** How much it should count against other signals is Phase 5.

## 4A: secrets (built and approved 2026-12-18)

A secret is a key, a token or a password that was written where others can read it. Two new steps look for them
with gitleaks: in the source folder and its history, and in the scripts the target sends to a browser. One new
image. No migration.

### What was built

- **The value of a secret never reaches Qaphela.** gitleaks is always told to hide it before it reports. The report
  has the rule, the file, the line and the commit, and the word REDACTED where the value was. A report with a value
  in it is refused whole. So no value can be stored, logged or tried, and none is ever tried.
- **"Look for secrets in the source and its history"**, on Standard and Deep. No network, the folder read-only.
  - With a git history every commit is read. A key that was taken out of a file again is still found, with the
    commit that wrote it, and the finding says that removing the line does not make the old value safe.
  - Without a history the files are read as they lie.
  - Matches under `node_modules`, `vendor` and build folders are left out, and the log says how many.
  - A source with its own `.gitleaksignore` or `.gitleaks.toml` is followed, and the log says so.
- **"Look for secrets in the scripts the target sends to a browser"**, on Standard and Deep, also without a source
  folder. The scripts the crawl found are fetched inside the container, through the scan's proxy, with GET only, and
  are never on this computer's disk. At most 50 scripts and 4 MB of each.
- **A finding** is category `secrets`, CWE-798, High with medium confidence. For a rule that only guesses from a
  name and from how random a value looks, it is Medium with low confidence. Every finding says that the value was
  not tried, so it is not known whether it still works.
- **What a finding is:** in the source, one rule in one file by one commit and line. A commit does not change, so it
  is the same finding in every later scan. In a script, one rule in one script.
- **Stored answers of the target are now masked by the form of a key too.** The first run of the test showed that
  the stored copy of the script hid the key only because the script called it `secret`. Under another name it would
  have been stored. Now the secret and restricted keys of a payment provider, tokens of GitHub and Slack, and
  private keys are masked whatever they are called. A publishable key is left alone.
- **The image:** `ghcr.io/gitleaks/gitleaks` v8.30.1, by digest.

### How it was proven

- 13 new unit tests on a real, hidden report, and 1 for the new masking. 42 safeguards of the two steps were broken
  on purpose, one at a time, and 13 of the masking. A unit test failed for 53. The other two showed cases no test
  had: two commits in one file, and a word that only contains the start of a key. Both were added, and then failed.
- `tests/e2e/phase4a-secrets.spec.ts`, whole Standard scans. Every key is made up when the test starts, so none lies
  in the repository.
  - The source has two commits: the first writes a key into `config/payment.php`, the second takes it out. Found, as
    one finding, at line 3, with the first commit named.
  - A key under `vendor` is not reported.
  - The target's script has a key in the form of a secret key and one in the form of a publishable key. The first is
    found, at the script's address. The second is not.
  - **No key is anywhere in the database:** every column of every row the scan wrote was searched, for the three
    secret keys. The stored copy of the script has `sk_live_****`.
  - The steps' log has no report in it. The target was sent only reads.
  - Second scan, the script without the key: that finding is not seen again, the one in the history is, as the same
    finding.
  - Without a source folder: the first step is skipped with the reason, and the script is still read.
- `phase4a-deps` was run again with the two steps in the plan: 3 tests pass.
- Found on the way: gitleaks' field `Match` keeps what stands around the value, such as a quote. The first check
  asked for the bare word and refused every real report. It now asks that the value in it is hidden.

### What it still cannot do

- **It does not know whether a key works.** Qaphela never tries one, by rule. Every finding is a lead for a person.
- **The severity is the same for every kind of key.** That a payment key is worse than a test token is not weighed.
- **With a history, only what was committed is read.** A file that git does not track, such as a local `.env`, is
  not read. Such a file is where a secret belongs, and it is not known here whether it is ignored.
- **Only script files that the crawl found, as a visitor.** Scripts written into a page itself, scripts that only a
  signed-in user gets, source maps and other answers are not read by this step.
- **A script larger than 4 MB is cut, and a file larger than 5 MB is not read** by gitleaks.
- **gitleaks' rules are gitleaks' own.** A secret in a form it has no rule for is not found. The new masking of
  stored answers knows five forms only.
- **A large history can take longer than fifteen minutes.** Then the step fails and says so.
- **A target served over https was not run.** The fetch inside the container does not check the certificate, because
  that connection ends at the scan's own proxy. This was only run against http.
- **Two findings of one key:** the same key in the source and in a script are two findings, because the value is
  not known to compare.
- **Juice Shop, crAPI and the specs of Phases 0 to 3 were not run again** on this code.

## 4A: how the target is set up (built and approved 2026-12-18)

Our own checks against the live target: files and folders that a web server should never hand out, and answers
that say too much. One new step, "Ask for files and folders that should not be handed out, error pages and source
maps", on Standard and Deep. No new image and no migration.

### What was built

- **Five checks,** all with GET, as a visitor, through the scan's proxy:
  - **The `.git` folder:** `.git/HEAD` is asked for. High when the answer is what only that file holds. No other
    file of the folder is ever fetched.
  - **A file of settings:** `.env`, `.env.local`, `.env.production`, `.env.bak`. High when the answer is mostly lines
    of the form `NAME=value`. The names are kept, never a value. The first one found is enough: the others are
    then not asked for.
  - **A folder that lists its files:** the folders that the crawl's addresses lie in, ten at most. Medium.
  - **An error page that shows how the application is built:** an address that does not exist, and up to five
    that failed during the crawl. Medium when the page has a stack trace, a debug page of a framework or an error
    of the database in it. The page is not kept, only which kind it was.
  - **Public source maps:** for up to twenty scripts, the map the script names. Low. The map is not kept.
- **An answer counts by its form, never by its status alone.** Many applications answer every address with their
  front page and 200. Nothing is found on such a site.
- **The target's own folder and the root of the site** are both asked, where they differ.
- **On a local address,** an error page with a trace and a public source map are Info, with the reason: a
  development copy shows them on purpose. The other three are not lowered.
- **What the proxy refused is said,** and is never a finding.
- **Stored answers:** a stored answer that has the form of a file of settings now loses every value, whatever the
  name says. A scanner can ask for such a file too.

### How it was proven

- 24 new unit tests on a small site with known answers (`tests/fixtures/config-app.mjs`): a careless copy, a fixed
  copy, and one that answers everything with its front page. 47 safeguards of the checks were broken on purpose, one
  at a time, and 3 of the new masking. A unit test failed for 46. The other four showed cases no test had: the
  right text with a status that says no, two ways of a page that looks like settings, and the order of the folders.
  They were added, and then failed too.
- `tests/e2e/phase4a-config.spec.ts`, whole Standard scans of two copies of the site:
  - **Careless:** all five found, each at its address, High, High, Medium, Info and Info (the site is local).
  - **No value of the file of settings is in any row the scan wrote.** The names are in the finding. One of the
    values has a name that says nothing about a secret.
  - The target got only reads, and one file of its `.git` folder.
  - **Fixed:** the same step asks the same and finds nothing.
  - **Careless again:** the same five findings, none new, though the made-up address is another one.

### What it still cannot do

- **Five checks, and a short list of names.** A backup of the source under another name, a database dump, an admin
  page that is open, a `.svn` folder: none of these is asked for. nuclei asks for many more.
- **As a visitor only.** What a signed-in user is handed is not checked here.
- **A folder is asked only when the crawl saw an address in it.**
- **An error is only provoked by an address that does not exist.** No broken input is sent to a form or an API,
  so a trace that only a bad parameter brings out is not found.
- **Only the first 256 KB of an answer is read.** A long script is cut before the line that names its map: then
  the usual name is tried, the script's own with `.map`.
- **Whether a listed folder or a source map holds something sensitive was not looked at.**
- **The severities are fixed by the kind of check,** and the lowering on a local address goes by the name of the
  host only.

## 4A: what a visitor is handed (built and approved 2026-12-18)

Pages, API answers and files that show personal, financial, credential or internal information to somebody who
is not signed in. One new step on Standard and Deep, after the comparison of the identities: "Look at what a
visitor is handed for personal, financial, credential and internal information". No new image and no migration.
This was the last open item of 4A.

### What was decided before it was built (2026-12-18)

- **Nobody has said whether it is meant to be public:** a finding with low confidence that says a decision is
  needed.
- **Which addresses:** only what the crawl of this scan reached as a visitor. Nothing is guessed.
- **What is kept:** the kinds, how many of each, and the names of the fields. No value and no part of one.
- **National forms:** the South African identity number, the IBAN, and a South African bank account by the name
  of its field.

### What was built

- **The step** (`lib/runners/exposure.ts`). It takes the addresses that answered a visitor with a 2xx in the
  crawl, one for each route, an API before a page, 60 at most. It asks for each once, with GET, as a visitor,
  through the scan's proxy. No address is made up and no identifier is changed.
- **What it looks for** (`lib/engine/sensitive.ts`), in memory only:
  - **By form, with the check digit where there is one:** password hashes, keys of a service, card numbers,
    South African identity numbers, IBANs, email addresses, and inner addresses and paths of a server.
  - **By the name of the field, in JSON and in a table as text:** phone numbers, bank account numbers, dates of
    birth beside a name, and a password in a field named for one.
- **When it counts.** A credential at once. Anything else from three different values of one kind on. One record
  counts too when it says three different things about a person.
- **Whether it is meant to be public.** The decision for "Signed out" at that route in the access table.
  - "Allow": no finding. The log says so.
  - "Refuse" or "Open, without private values": a finding with high confidence.
  - Nothing: a finding with low confidence, with a title that asks.
  The step writes a line for the route into the access table of the scan, so that there is a place to decide,
  also on a target with no identity.
- **How bad.** High with a credential, a financial value or an identity number. Medium with other personal
  values. Low with only where the servers stand.
- **One finding for each route,** whichever record the crawl happened to reach.
- **No scan keeps such a value any more.** The first whole scan of the fixture showed three places that did, none
  of them the new step. All three are closed, for every scan and every tool:
  - **A stored answer** of the target (`cleanAnswer`): the values go, an email address keeps its domain, a hash
    keeps the name of its method. The whole answer is masked first and cut after.
  - **A finding of any tool** (`maskAnswer`, `maskSeen`): the answer it quotes is masked. The values the scan saw
    in the answers of the target are also taken out of the finding's own words. ZAP took a bank account number
    for a timestamp and wrote it into its description.
  - **What a tool prints** (`createStepLogger`): ZAP prints its whole report, with the answers in it.

### How it was proven

- 61 new unit tests on a small site with made-up people (`tests/fixtures/exposure-app.mjs`): an open copy and a
  fixed copy. The numbers are made when the site is made, with the right check digits.
- 100 safeguards were broken on purpose, one at a time. A unit test failed for 94. One check was the same as
  another and was removed. Five showed cases no test had, which were added and then failed too.
- A test that was added for the masking found a fault in the step itself: a card or identity number at the end of
  a sentence, with a full stop after it, was not seen. Fixed.
- `tests/e2e/phase4a-exposure.spec.ts`, whole Standard scans. It failed three times, once for each of the three
  places above, and passes now:
  - **Open copy:** five routes found, High for four and Medium for the list of staff, all with low confidence.
  - **No made-up value of a customer is in any row the scan wrote:** findings, observations, logs, steps,
    addresses, the access table and the stored answers.
  - The access table shows the five routes. A person decides there: the customers "refuse", the staff "allow".
  - **Open copy again:** the customers have high confidence, the staff list is no finding and the log says why,
    nothing is new.
  - **Fixed copy:** only the staff list, which is public on purpose, is asked about.
- **Every other spec was run again on this code,** because the masking touches every scan: 134 of 134 tests pass
  in 23 spec files, in three hours.
- **Juice Shop and crAPI were not run again** on this code.

### What it still cannot do

- **Only as a visitor, and only what the crawl reached.** An address that nothing links to is not found here.
- **One address for each route, and 60 routes.** Another record of the same route may hold more.
- **Only the first 256 KB of an answer is read.** The finding then says "at least".
- **Phone numbers, bank accounts and dates of birth are found only in JSON and in a table as text,** by the name
  of the field, and the names are English. In a page they are not found.
- **A name and a street address have no form** and are not counted.
- **Three is a number I chose.** A page with three email addresses of the staff is asked about until a person
  says it is meant to be public.
- **A token of a session (JWT) is not counted:** a visitor is often given one of its own.
- **Whether a value is real and in use is not looked at,** and none is tried.
- **The masking has limits too:**
  - An email address in a finding of our own steps stays, because an identity is named by it.
  - A value shorter than seven characters is not taken out of a finding's own words.
  - Where a server stands is not masked.
  - A phone number that only a tool saw, in an answer longer than what the proxy keeps of one, is not known to
    the scan.
- **The severities and CWE-200 are my own mapping.**

## 4B: Opengrep with our own rules (built and approved 2026-12-20)

### What was decided

- **The engine is Opengrep 2.1.0, as its release binary, pinned by checksum.** Opengrep publishes no image, so
  the image is ours (`scanner-images/opengrep`), on the base that the out-of-band listener already uses. Not
  the newest release: 2.2.0 was four days old.
- **The rules are ours, and are in the image.** Fourteen rules, seven for JavaScript and TypeScript and seven
  for PHP. No rulepack of Semgrep or of anybody else is shipped, and no rule is fetched: the container has no
  network.
- **One kind of rule: a value from a request reaches a place where it is run, opened, shown or sent on.** A
  query, a shell command, code, a file that is read, an address that the server fetches, an address that the
  visitor is sent on to, HTML, and for PHP `unserialize`. A rule follows the value inside one file.
- **A finding says what the code does, never that it can be used.** Confidence medium, never verified. High
  when the value is run (a query, a command, code), Medium otherwise. That rating is mine.
- **Nothing is guessed for a rule that does not say it.** The category, the CWE, the words and the fix come
  from the rule. A test holds every rule to naming them, and to having a planted mistake that it must find.
- **The step stands with the other steps that read the source,** on Standard and Deep. It sends nothing, runs
  when the request budget is used up, and a retest of its finding reads the source alone.
- **The source's own `.semgrepignore` and a `nosemgrep` comment are followed,** as gitleaks follows the
  source's own ignore file. The step says so.

### What was built

- `scanner-images/opengrep/Dockerfile` and `rules/javascript.yaml`, `rules/php.yaml`. Image
  `qaphela/opengrep:2.1.0-r1`: build it with `npm run images:build` before the first scan.
- `lib/runners/opengrep.ts`: the command and the reading of the report. Only a rule of our own and a path
  inside the source folder are taken.
- `lib/engine/normalisers/opengrep.ts`: one finding for one rule on one piece of code in one file. The
  fingerprint is made of the code without its spaces, so the finding stays the same one when the code moves.
- `lib/scan/tools/sast.ts`, and the step `opengrep` in `lib/scan/plan.ts`, `lib/scan/budget.ts`,
  `lib/engine/retest.ts` and the words of the finding page (`lib/engine/impact.ts`).
- `tests/fixtures/sast-repo.mjs`: the planted source. Every mistake once, beside it the same code written the
  safe way, and a copy of two mistakes in `node_modules` and `vendor`.

### How it was proven

- `tests/unit/opengrep.test.ts`, 11 tests, on a real report of Opengrep over the planted source
  (`tests/fixtures/opengrep.json`): all 14 planted mistakes at their lines, nothing in the 14 safe files.
- `tests/e2e/phase4b-opengrep.spec.ts`, 2 tests, with the worker: a Standard scan finds the 14 and nothing in
  other people's code, the page of a finding shows the code, how it was found and the fix. A retest runs the
  proxy and the step alone and sends nothing. After the file is written the safe way it says "looked for and
  not seen".
- The image ran as the scan runs it: no network, user nobody, read-only, all capabilities dropped.

### What it still cannot do

- **Fourteen rules are a beginning.** A mistake that no rule describes is not found, and a framework's own
  ways of reading a request (Laravel's validated input, a Next.js server action) are mostly not known to them.
- **One file.** A value that comes from a request in one file and is used in another is not followed.
- **The names are guessed from habit.** A JavaScript rule knows the request as `req`, `request` or `ctx`, and
  a database by a handful of names.
- **No safe twin proves a rule quiet on real code.** False positives were measured on the planted source
  only. No real application was read yet.
- **The rules were written from what I know of the language,** not from a list that somebody reviewed.

## 4B: correlation through the route inventory (built and approved 2026-12-20)

### What was decided

- **A pair is joined only when three things hold.** The file of the source finding is the file that serves a
  route. The address of the other finding belongs to that route. Both name the same CWE. Nothing is worked out
  from titles, and the category alone joins nothing: two tools file one CWE under two categories.
- **The finding of the running target stays in front.** It was seen to happen. The source finding stands
  behind it and is shown under it, with its code as the second evidence, the way one weakness of several tools
  is shown. Nothing is deleted and no severity moves.
- **The confidence of the pair is High, and it is not stored.** It is worked out when the finding is read, so
  it goes back by itself when the link goes. The page says why.
- **The links are worked out again after every scan,** from every finding of the target and the routes as
  that scan read them. A finding never goes behind one that was seen less lately.
- **Only the source rules are read as the code of a route.** A package and a secret are about no route.

### What was built

- `lib/engine/correlate.ts`, pure, and `lib/scan/correlate.ts`, which writes links of the kind `correlates`
  after the links of one weakness. Where the finding of the running target itself stands behind another, the
  source finding goes behind that one.
- The list, the counts, the comparison of scans and the page of a finding read `correlates` as they read
  `duplicates` (`db/queries.ts`, `lib/scan/counts.ts`, `lib/scan/diff.ts`). No migration: the kind was in the
  schema.

### How it was proven

- `tests/unit/correlate.test.ts`, 6 tests: the pair, a route with a parameter, and everything less that must
  not join.
- `tests/e2e/phase4b-correlate.spec.ts`, with the worker, Deep, on the shop with two injections and a source
  in the form of a Next.js app: the code of `/products` goes behind what ZAP found at `/products`. The finding
  at `/item`, whose code is safe, and the mistake in a file that serves no route stay alone. The list shows
  the pair once, and the page in front shows the code and says "High".
- `phase5-same-weakness.spec.ts` was run again: 3 passed.

### What it still cannot do

- **Only where the inventory knows the file of a route:** the `app/` and `pages/` trees of Next.js, and what
  the inventories of Laravel and Yii name as the file. An Express app has no inventory, so nothing is joined.
- **Only the file that is the route.** A mistake in a file that the route imports is not joined.
- **A route that takes any number of parts is left out.**
- **Run on one made-up pair.** No real application has shown a pair yet.
- **Run on one made-up pair.** The known-answer target below holds the same pair.

---

## 4B: the known-answer target, and routes in the source against routes tested (built and approved 2026-12-20)

### What was decided

- **The target is written out by a fixture, and is no folder of this repository.** The roadmap says "checked
  in". What is checked in is the fixture that writes it, `tests/fixtures/vulnerable-repo.mjs`, for three
  reasons. A lockfile with vulnerable packages that lies here as a lockfile is reported by every tool that
  reads this repository. A history cannot be checked in inside another history. And the key is made up anew
  each time, so no key lies here at all. This is how the planted folders of 4A were done.
- **One folder, every answer.** It joins the planted packages of 4A, the planted mistakes of the source rules
  with their safe twins, the source of the small shop in the form of a Next.js app, and a history whose first
  commit wrote a key that the second took out.
- **"Tested" means that a request went there.** A route of the source counts when the proxy let a request
  through to an address of it. The proxy's own record is read, not what a tool says it did. What the tools
  did there is in the findings.
- **A retest says nothing of this:** it asks at one address.

### What was built

- `tests/fixtures/vulnerable-repo.mjs`, with its answers: `VULNERABLE_SAST` (16), `VULNERABLE_ADVISORIES`,
  `VULNERABLE_CHECKS`, `VULNERABLE_ROUTES`, `VULNERABLE_PAIR` and where the key was.
- `lib/engine/route-coverage.ts`, pure: the routes of the source against the paths that were asked for. A
  page and a handler at one address count once, and a route that takes any number of parts is known.
- A scan keeps the count and the first 50 routes that no request went to (`summary.source.tested`), and
  whether the scan itself refused such a route because its source changes something. No migration.
- The scan page says, under "Source": "A request of this scan went to 2 of the 3 routes in the source", and
  lists the routes that none went to.

### How it was proven

- `tests/unit/route-coverage.test.ts`, 7 tests.
- `tests/e2e/phase4b-known-answers.spec.ts`, with the worker, one Deep scan through the interface (4 minutes):
  - the source rules reported the 16 planted mistakes, each at its line, and nothing else;
  - every planted advisory was found by both tools as one finding, and the two checks of the Dockerfile;
  - the key was found in the history, with its file, line and commit, and no table of the scan holds it;
  - the code of `/products` stands behind what was found at `/products`, and no other pair exists;
  - the page says that a request went to 2 of the 3 routes, and lists `/jobs/run`, which the shop was never
    asked for.

### What it still cannot do

- **The answers are ours.** The folder shows that nothing planted is missed. It does not say how the rules do
  on code that somebody else wrote.
- **A request is not a test.** A route that one request went to counts as much as one that every tool worked
  on. How much was done at a route is not said.
- **Only where the inventory reads routes:** Next.js, Laravel and Yii 2.
- **The list is of the scan, not of the target.** It is not compared from scan to scan.
