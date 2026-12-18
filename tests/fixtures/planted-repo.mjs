import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";

/**
 * A source folder with known answers for the supply chain steps. It is written out when a test
 * needs it, so no lockfile with vulnerable packages lies in this repository as a lockfile.
 *
 * Planted: two npm packages and five Composer packages with known advisories, three of them in CISA's
 * catalogue of known exploited vulnerabilities, the same npm lockfile a
 * second time in a subfolder, and a Dockerfile with two plain mistakes. Under `node_modules` and
 * `vendor` are lockfiles that are not the project's own: nothing in them may be reported.
 */

const npmLock = (packages) =>
  JSON.stringify(
    {
      name: "planted",
      version: "1.0.0",
      lockfileVersion: 3,
      requires: true,
      packages: { "": { name: "planted", version: "1.0.0", dependencies: Object.fromEntries(Object.entries(packages)) }, ...Object.fromEntries(Object.entries(packages).map(([name, version]) => [`node_modules/${name}`, { version }])) },
    },
    null,
    2,
  );

const composerLock = (packages) => JSON.stringify({ packages: Object.entries(packages).map(([name, version]) => ({ name, version, type: "library" })), "packages-dev": [] }, null, 2);

export const PLANTED_NPM = { lodash: "4.17.20", minimist: "1.2.5" };
export const PLANTED_COMPOSER = { "guzzlehttp/guzzle": "6.5.5", "symfony/http-kernel": "v4.4.0", "facade/ignition": "2.5.1", "phpunit/phpunit": "5.6.2", "laravel/framework": "v5.5.40" };
/** Advisories that CISA lists as used in attacks, by package. The first is also known from ransomware campaigns. */
export const PLANTED_EXPLOITED = { "facade/ignition": "CVE-2021-3129", "phpunit/phpunit": "CVE-2017-9841", "laravel/framework": "CVE-2018-15133" };
/** In folders that are not the project's own. A report that names one of these read too much. */
export const NOT_THE_PROJECTS = ["handlebars", "phpmailer/phpmailer"];
/** Advisories that both tools must find, by package. Each has been public for years. */
export const PLANTED_ADVISORIES = {
  lodash: ["CVE-2020-28500", "CVE-2021-23337"],
  minimist: ["CVE-2021-44906"],
  "guzzlehttp/guzzle": ["CVE-2022-29248", "CVE-2022-31090", "CVE-2022-31091"],
  "symfony/http-kernel": ["CVE-2020-15094"],
  "facade/ignition": ["CVE-2021-3129"],
  "phpunit/phpunit": ["CVE-2017-9841"],
  "laravel/framework": ["CVE-2018-15133"],
};
/** Trivy's checks that the Dockerfile must fail. */
export const PLANTED_CHECKS = ["DS-0001", "DS-0002"];

export const PLANTED_FILES = {
  "package.json": JSON.stringify({ name: "planted", version: "1.0.0", dependencies: PLANTED_NPM }, null, 2),
  "package-lock.json": npmLock(PLANTED_NPM),
  "tools/package-lock.json": npmLock({ lodash: PLANTED_NPM.lodash }),
  "composer.lock": composerLock(PLANTED_COMPOSER),
  Dockerfile: 'FROM node:latest\nUSER root\nCOPY . /app\nCMD ["node", "/app/index.js"]\n',
  "index.js": 'const _ = require("lodash");\nconsole.log(_.trim(" planted "));\n',
  "node_modules/handlebars/package-lock.json": npmLock({ handlebars: "4.0.0" }),
  "vendor/phpmailer/phpmailer/composer.lock": composerLock({ "phpmailer/phpmailer": "v5.2.0" }),
};

/** Write the folder out under `root`. Returns `root`. */
export function writePlantedRepo(root) {
  for (const [name, text] of Object.entries(PLANTED_FILES)) {
    const file = path.join(root, name);
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, text);
  }
  return root;
}
