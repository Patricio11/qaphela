import { type Dirent, promises as fs } from "node:fs";
import path from "node:path";
import { nextBasePath, nextRoutes, type SourceFile, type SourceRoute } from "@/lib/engine/routes";

/**
 * Reads the route files of a project's repository. The folder is one a person chose for the project.
 * Only the Next.js route trees are walked, links are not followed, and nothing is run: the files are
 * opened as text, up to a size, and what comes out is addresses and method names.
 */

const ROOTS = ["app", "src/app", "pages", "src/pages"];
const MAX_FILES = 5000;
const MAX_BYTES = 256 * 1024;
const MAX_DEPTH = 20;

async function readText(file: string): Promise<string | null> {
  try {
    const info = await fs.lstat(file);
    return info.isFile() && info.size <= MAX_BYTES ? await fs.readFile(file, "utf8") : null;
  } catch {
    return null;
  }
}

export async function readSourceRoutes(repoPath: string): Promise<SourceRoute[]> {
  const files: SourceFile[] = [];
  let seen = 0;
  const walk = async (relative: string, depth: number): Promise<void> => {
    if (depth > MAX_DEPTH) return;
    let entries: Dirent[];
    try {
      entries = await fs.readdir(path.join(/* turbopackIgnore: true */ repoPath, relative), { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (++seen > MAX_FILES) return;
      const name = `${relative}/${entry.name}`;
      // isDirectory and isFile are false for a link, so a link out of the repository leads nowhere.
      if (entry.isDirectory() && entry.name !== "node_modules") await walk(name, depth + 1);
      else if (entry.isFile() && /\.(tsx?|jsx?|mjs|mdx?)$/.test(entry.name)) {
        // A page is a route whatever is in it. Only a handler's text says which methods it has.
        const handler = /(^|\/)route\.[a-z]+$/.test(name) || /(^|\/)pages\/api\//.test(name);
        files.push({ path: name, text: handler ? ((await readText(path.join(/* turbopackIgnore: true */ repoPath, name))) ?? "") : "" });
      }
    }
  };
  for (const root of ROOTS) await walk(root, 0);
  let basePath = "";
  for (const config of ["next.config.ts", "next.config.mjs", "next.config.js"]) basePath ||= nextBasePath((await readText(path.join(/* turbopackIgnore: true */ repoPath, config))) ?? "");
  return nextRoutes(files, basePath);
}
