import { promises as fs } from "node:fs";
import path from "node:path";

/**
 * Is a commit in the repository of the source that was given to the scan? For the test of a link of an
 * attack path (lib/engine/link-tests.ts): a `.git` folder that the site hands out is compared with it.
 *
 * Read from the files of the repository, without running git: the object of the commit where it is not
 * packed, and the files that name commits (the branches, the packed list of them, and the log of where
 * HEAD has been). A commit that is only in a pack and that no branch is at is not found, and the
 * answer is then "not found", which shows nothing.
 *
 * Null: the folder has no repository of its own, so there is nothing to compare with.
 */
export async function commitInSource(repoPath: string, hash: string): Promise<boolean | null> {
  if (!/^[0-9a-f]{40}$/.test(hash)) return false;
  const git = path.join(/* turbopackIgnore: true */ repoPath, ".git");
  const isFolder = await fs.stat(git).then((one) => one.isDirectory(), () => false);
  if (!isFolder) return null;
  const exists = await fs.stat(path.join(git, "objects", hash.slice(0, 2), hash.slice(2))).then(() => true, () => false);
  if (exists) return true;
  const named = async (file: string) => (await fs.readFile(path.join(git, file), "utf8").catch(() => "")).includes(hash);
  if ((await named("packed-refs")) || (await named("HEAD")) || (await named("ORIG_HEAD")) || (await named(path.join("logs", "HEAD")))) return true;
  // The branches and tags, each a small file with one commit.
  const walk = async (folder: string, depth: number): Promise<boolean> => {
    if (depth > 6) return false;
    for (const entry of await fs.readdir(folder, { withFileTypes: true }).catch(() => [])) {
      const at = path.join(folder, entry.name);
      if (entry.isDirectory() ? await walk(at, depth + 1) : entry.isFile() && (await fs.readFile(at, "utf8").catch(() => "")).trim() === hash) return true;
    }
    return false;
  };
  return walk(path.join(git, "refs"), 0);
}
