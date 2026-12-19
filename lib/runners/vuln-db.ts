import { fetchedNote } from "./osv-scanner";
import { parseTrivyMetadata, TRIVY_METADATA } from "./trivy";

/**
 * The databases of advisories that Trivy and OSV-Scanner compare packages with. They are public, they
 * are large, and they change every day, so they are kept in one Docker volume and fetched again when
 * they are older than a day. Pure: the containers are run in lib/scan/vuln-db.ts.
 */

export const VULN_DB_VOLUME = "qaphela-vuln-db";
/** Older than this, a database is fetched again before it is used. */
export const FRESH_FOR_MS = 24 * 60 * 60 * 1000;

/** CISA's catalogue of Known Exploited Vulnerabilities, kept beside the databases. */
export const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
export const KEV_FILE = "/db/kev/known_exploited_vulnerabilities.json";
const KEV_NOTE = "/db/kev/fetched";
/** The catalogue is about 2 MB. Something much larger is not it. */
const KEV_MOST_BYTES = 32 * 1024 * 1024;

/**
 * Fetch the catalogue, in the image that also fetches the OSV databases. The certificate is checked.
 * What arrives replaces the copy only when it looks like the catalogue, so a broken download never
 * takes away a good one. Prints `fetched kev` when it did.
 */
export const KEV_FETCH_SCRIPT = [
  "mkdir -p /db/kev && cd /db/kev",
  `wget -q -T 60 -O new.json '${KEV_URL}' || { rm -f new.json; exit 1; }`,
  `if [ "$(wc -c < new.json)" -gt ${KEV_MOST_BYTES} ] || ! grep -q '"cveID"' new.json; then rm -f new.json; exit 1; fi`,
  `mv new.json ${KEV_FILE} && date -u +%Y-%m-%dT%H:%M:%SZ > ${KEV_NOTE} && chmod -R a+rX /db/kev && echo "fetched kev"`,
].join("\n");

/** Prints the catalogue as it is in the volume. */
export const KEV_READ_SCRIPT = `cat ${KEV_FILE}`;

/**
 * The daily file of EPSS scores that FIRST publishes, kept beside the databases. The address FIRST names
 * (epss.cyentia.com) sends on to this server. Its file "current" sends on again, in a way the wget of
 * the image does not follow, so the file of the day is asked for by its date, and the day before when
 * today's is not out yet.
 */
export const EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-$day.csv.gz";
/** How many days back a file is looked for. */
const EPSS_DAYS = 4;
export const EPSS_FILE = "/db/epss/scores.csv";
const EPSS_NOTE = "/db/epss/fetched";
/** The file is about 3 MB packed and 10 MB unpacked. Something much larger is not it. */
const EPSS_MOST_PACKED = 64 * 1024 * 1024;
const EPSS_MOST_BYTES = 256 * 1024 * 1024;
/** No more CVE numbers than this are looked up at once. */
export const EPSS_MOST_CVES = 5000;

/**
 * Fetch the file and unpack it, as the catalogue above is fetched. What arrives replaces the copy only
 * when it starts as the file of FIRST does. Prints `fetched epss` when it did.
 */
export const EPSS_FETCH_SCRIPT = [
  "mkdir -p /db/epss && cd /db/epss",
  `now=$(date -u +%s); got=0`,
  `for back in ${Array.from({ length: EPSS_DAYS }, (_, n) => n).join(" ")}; do day=$(date -u -d "@$((now - back * 86400))" +%Y-%m-%d); if wget -q -T 120 -O new.csv.gz "${EPSS_URL}"; then got=1; break; fi; done`,
  `if [ "$got" != 1 ] || [ "$(wc -c < new.csv.gz)" -gt ${EPSS_MOST_PACKED} ]; then rm -f new.csv.gz; exit 1; fi`,
  "gunzip -c new.csv.gz | head -c " + (EPSS_MOST_BYTES + 1) + " > new.csv; rm -f new.csv.gz",
  `if [ "$(wc -c < new.csv)" -gt ${EPSS_MOST_BYTES} ] || ! sed -n 1p new.csv | grep -q 'score_date:' || ! sed -n 2p new.csv | grep -q '^cve,epss,percentile'; then rm -f new.csv; exit 1; fi`,
  `mv new.csv ${EPSS_FILE} && date -u +%Y-%m-%dT%H:%M:%SZ > ${EPSS_NOTE} && chmod -R a+rX /db/epss && echo "fetched epss"`,
].join("\n");

/**
 * Prints the first line of the file, which says the day, and the line of each of these CVE numbers.
 * Whatever is not a CVE number is left out, so nothing but such numbers is ever in the script.
 */
export function epssReadScript(cves: string[]): string {
  const wanted = [...new Set(cves.map((one) => one.toUpperCase()))].filter((one) => /^CVE-\d{4}-\d{4,}$/.test(one)).sort().slice(0, EPSS_MOST_CVES);
  return [`sed -n 1p ${EPSS_FILE}`, ...(wanted.length > 0 ? [`grep -F -f /dev/stdin ${EPSS_FILE} <<'QAPHELA'`, ...wanted.map((one) => `${one},`), "QAPHELA"] : []), "true"].join("\n");
}

export interface DbState {
  /** When the catalogue of known exploited vulnerabilities was fetched. Null: it is not there. */
  kev: string | null;
  /** When the file of EPSS scores was fetched. Null: it is not there. */
  epss: string | null;
  /** When Trivy's database was made by its authors, and when it was fetched. Null: there is none. */
  trivy: { updatedAt: string; downloadedAt: string } | null;
  /** When the OSV database of each ecosystem was fetched. */
  osv: Record<string, string>;
}

/** Prints what is in the volume, one line each: `trivy <its note>` and `osv <ecosystem> <when>`. */
export const STATE_SCRIPT = [
  `echo "trivy $(cat ${TRIVY_METADATA} 2>/dev/null | tr -d '\\n')"`,
  `for f in ${fetchedNote("")}*; do if [ -f "$f" ]; then echo "osv \${f#${fetchedNote("")}} $(cat "$f" | tr -d '\\n')"; fi; done`,
  `if [ -s ${KEV_FILE} ] && [ -f ${KEV_NOTE} ]; then echo "kev $(cat ${KEV_NOTE} | tr -d '\\n')"; fi`,
  `if [ -s ${EPSS_FILE} ] && [ -f ${EPSS_NOTE} ]; then echo "epss $(cat ${EPSS_NOTE} | tr -d '\\n')"; fi`,
  "true",
].join("\n");

export function parseDbState(stdout: string): DbState {
  const state: DbState = { kev: null, epss: null, trivy: null, osv: {} };
  for (const line of stdout.split(/\r?\n/)) {
    const trivy = /^trivy (.+)$/.exec(line);
    if (trivy) state.trivy = parseTrivyMetadata(trivy[1] ?? "");
    const kev = /^kev (\S+)$/.exec(line);
    if (kev && !Number.isNaN(Date.parse(kev[1] ?? ""))) state.kev = kev[1] ?? null;
    const epss = /^epss (\S+)$/.exec(line);
    if (epss && !Number.isNaN(Date.parse(epss[1] ?? ""))) state.epss = epss[1] ?? null;
    const osv = /^osv ([\w.-]+) (\S+)$/.exec(line);
    if (osv && !Number.isNaN(Date.parse(osv[2] ?? ""))) state.osv[osv[1] ?? ""] = osv[2] ?? "";
  }
  return state;
}

/** True when something fetched at `when` must be fetched again. A time in the future is not believed. */
export function isStale(when: string | null | undefined, now: Date): boolean {
  if (!when) return true;
  const age = now.getTime() - Date.parse(when);
  return !(age >= 0 && age < FRESH_FOR_MS);
}

/** `2026-12-18 01:19 UTC`, for a step's log and summary. */
export function sayWhen(when: string): string {
  return `${new Date(when).toISOString().slice(0, 16).replace("T", " ")} UTC`;
}
