import { readFile } from "node:fs/promises";
import path from "node:path";
import { StepError } from "./steps";

/**
 * Names that mean this computer, such as `https://shop.test` on a developer's machine (ROADMAP 4A).
 *
 * Only this computer's own hosts file is asked, never DNS. Whoever owns a public name decides what DNS
 * answers, and could point it at 127.0.0.1 to have a scan knock on this computer's doors. The hosts file
 * is changed by an administrator of this computer and by nobody else.
 */

/** Docker's own names for this computer. They are used as they are. */
const DOCKERS = /(^|\.)docker\.internal$/;
/** The two addresses Docker passes on to this computer. */
const HERE = new Set(["127.0.0.1", "::1"]);

export const hostsFile = (platform = process.platform, root = process.env.SystemRoot) => (platform === "win32" ? path.win32.join(root ?? "C:\\Windows", "System32", "drivers", "etc", "hosts") : "/etc/hosts");

/** Every name in a hosts file with the addresses it is given. Pure. */
export function parseHosts(text: string): Map<string, string[]> {
  const names = new Map<string, string[]>();
  for (const line of text.replace(/^\uFEFF/, "").split(/\r?\n/)) {
    const [address, ...given] = (line.split("#")[0] ?? "").trim().split(/\s+/);
    if (!address) continue;
    for (const raw of given) {
      const name = raw.toLowerCase().replace(/\.$/, "");
      names.set(name, [...(names.get(name) ?? []), address.toLowerCase()]);
    }
  }
  return names;
}

/** Which of these hosts are this computer under a name of its own. Throws when the file sends one anywhere else. Pure. */
export function localNamesIn(hosts: string[], text: string): string[] {
  const names = parseHosts(text);
  return hosts.filter((raw) => {
    const host = raw.toLowerCase().replace(/\.$/, "");
    const given = names.get(host);
    if (!given || host === "localhost" || DOCKERS.test(host)) return false;
    const other = given.find((address) => !HERE.has(address));
    // A browser here follows the file and a container would ask DNS, so the scan could look at another server than the person does.
    if (other) throw new StepError(`This computer's hosts file sends ${host} to ${other}. Only 127.0.0.1 and ::1 can be scanned by such a name. Register the address itself, or change the file.`);
    return true;
  });
}

/** Read when a scan starts, and then fixed for that scan. */
export async function localNames(hosts: string[]): Promise<string[]> {
  const text = await readFile(hostsFile(), "utf8").catch(() => null);
  return text === null ? [] : localNamesIn(hosts, text);
}
