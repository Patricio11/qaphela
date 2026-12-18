# Phase 4 in progress: the source, its packages, its secrets and its configuration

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
  imports the package at all is the next item of 4A. Every such finding says this in its reasons.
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
- **The list of known exploited flaws (CISA KEV), the SBOM, secrets and the checks of the live target** are the
  next items of 4A, and are not built.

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

## 4A: the limits of the first two items (built 2026-12-18, waiting for review)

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
