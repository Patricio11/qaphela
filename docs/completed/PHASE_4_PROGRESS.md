# Phase 4 in progress: the source, its packages, its secrets and its configuration

Phase 4 is built in two parts (ROADMAP.md). 4A comes straight after Phase 3, and 4B after Phase 5. This page records
each item as it is built, in that order.

## 4A: known vulnerabilities in the packages (built 2026-12-18, waiting for review)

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
- Not proven: what a step says when this computer is offline. The sentences are there, and nobody pulled the cable.

### What it still cannot do

- **It says that a package with a known flaw is installed, not that the flaw can be reached.** Whether the source
  imports the package at all is the next item of 4A. Every such finding says this in its reasons.
- **It needs the internet once a day,** for the databases. A computer that is never online can check no packages.
- **The first fetch is large:** about 150 MB for Trivy, which becomes 1.9 GB in the volume. For OSV it was 214 MB for
  npm and 11 MB for Packagist. The other ecosystems were not fetched here.
- **OSV-Scanner is given lockfiles of eight ecosystems:** npm, Packagist, PyPI, Go, RubyGems, crates.io, Maven (the
  Gradle lockfile only) and NuGet. A `pom.xml` is not given to OSV-Scanner, and Trivy reads it without the internet, so
  what a `pom.xml` takes from a parent that is not in the folder is not known. Only npm and Packagist were run here.
- **A project without a lockfile** has no package checked. A `package.json` alone does not say which versions are
  installed.
- **An advisory with two CVE numbers** is one finding for OSV-Scanner and two for Trivy. One of the two then has
  only Trivy's observation.
- **The two tools' findings are joined by their name only.** Joining what ZAP, nuclei and these tools say about one
  flaw is Phase 5.
- **A path with unusual characters** is not given to OSV-Scanner. Trivy still reads that lockfile.
- **The list of known exploited flaws (CISA KEV), the SBOM, secrets and the checks of the live target** are the
  next items of 4A, and are not built.
