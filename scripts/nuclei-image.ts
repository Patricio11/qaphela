/** Reads nuclei's templates out of our own image, as text and without a network. Nothing in them is run. */
import { spawnSync } from "node:child_process";
import { IMAGES } from "../lib/docker/images";

const MARK = "\u0001";

function inImage(entrypoint: string, ...args: string[]): string {
  const result = spawnSync("docker", ["run", "--rm", "--network", "none", "--entrypoint", entrypoint, IMAGES.nuclei.ref, ...args], { encoding: "utf8", maxBuffer: 512 * 1024 * 1024 });
  if (result.status !== 0) throw new Error(`The templates could not be read: ${result.stderr || result.error?.message}`);
  return result.stdout;
}

/** One container: every template of the list, each after a line with its path. */
export function readTemplates(list: string): Map<string, string> {
  const text = inImage("awk", `BEGIN { while ((getline path < "${list}") > 0) { print "\\001" path; while ((getline line < path) > 0) print line; close(path) } }`);
  return new Map(text.split(MARK).slice(1).map((part) => [part.slice(0, part.indexOf("\n")), part.slice(part.indexOf("\n") + 1)]));
}

/** The SHA-256 of every template of the list, of the bytes in the image. */
export function hashTemplates(list: string): Map<string, string> {
  return new Map(inImage("sh", "-c", `xargs sha256sum < ${list}`).split("\n").filter(Boolean).map((line) => [line.slice(66).trim(), line.slice(0, 64)]));
}
