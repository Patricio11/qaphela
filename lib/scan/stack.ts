import { promises as fs } from "node:fs";
import path from "node:path";
import { detectStack, type PickedPack } from "@/lib/engine/stack";
import { signsSeen, type ToolEnv } from "./tool-env";
import { filesOf } from "./tools/deps";

const MOST_MANIFESTS = 40;
const MOST_MANIFEST_BYTES = 512 * 1024;

/**
 * Which framework packs fit this scan (lib/engine/stack.ts): the source folder is read for its signs,
 * where the project has one, and what httpx and the crawl saw of the running target is added. Worked
 * out once for a scan, by the first step that asks, so that every step runs with the same packs.
 *
 * Null: the running target was not looked at before the step, as in a retest of a finding of the
 * source. The step decides what that means for it.
 */
export function packsFor(env: ToolEnv): Promise<PickedPack[] | null> {
  // The crawl is read through this and only for signs of a framework: no step asks at its places because of it.
  const seen = signsSeen(env.state);
  if (!seen) return Promise.resolve(null);
  return (env.state.stack ??= pick(env.state.repoPath, seen));
}

async function pick(repoPath: string | undefined, seen: NonNullable<ReturnType<typeof signsSeen>>): Promise<PickedPack[]> {
  const folder = repoPath ? await fs.realpath(/* turbopackIgnore: true */ repoPath).catch(() => null) : null;
  const files = folder ? (await filesOf(folder)).files : [];
  const manifests: Record<string, string> = {};
  for (const file of files.filter((one) => /(^|\/)(package|composer)\.json$/.test(one)).sort((a, b) => a.split("/").length - b.split("/").length || a.localeCompare(b)).slice(0, MOST_MANIFESTS)) {
    const at = path.join(folder as string, file);
    const size = (await fs.stat(/* turbopackIgnore: true */ at).catch(() => null))?.size ?? Infinity;
    if (size <= MOST_MANIFEST_BYTES) manifests[file] = await fs.readFile(/* turbopackIgnore: true */ at, "utf8").catch(() => "");
  }
  const paths = seen.urls.map((url) => {
    try {
      return new URL(url).pathname;
    } catch {
      return "";
    }
  });
  return detectStack({ manifests, files, technologies: seen.technologies, headers: seen.headers, paths });
}
