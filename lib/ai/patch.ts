/**
 * Whether a diff that a model drafted is a diff of the lines it was given (ROADMAP.md, Phase 7). The model
 * says that it is, and that proves nothing: here each line it keeps or removes is looked for in those lines.
 */

const same = (path: string) => path.replace(/\\/g, "/").replace(/^\.?\/+/, "");
/** A line without the spaces at its end. */
const plain = (line: string) => line.replace(/\s+$/, "");

/** The path of a `---` or `+++` line, without the time that some tools write after it. */
const named = (line: string) => same(line.slice(4).split("\t")[0]!.trim());

export function patchFits(diff: string, source: { path: string; text: string; cut?: boolean }): boolean {
  const path = same(source.path);
  const isFile = (name: string) => {
    const bare = name.replace(/^[ab]\//, "");
    return [name, bare].some((one) => one !== "" && (one === path || path.endsWith(`/${one}`)));
  };
  const given = source.text.split(/\r?\n/).map(plain);
  const lines = diff.replace(/\r\n/g, "\n").replace(/\n+$/, "").split("\n");
  const start = lines.findIndex((line) => line.startsWith("--- "));
  // Before the header only what git writes there.
  if (start < 0 || !lines.slice(0, start).every((line) => /^(diff --git |index )/.test(line) || line === "")) return false;
  if (!lines[start + 1]?.startsWith("+++ ") || !isFile(named(lines[start]!)) || !isFile(named(lines[start + 1]!))) return false;

  const hunks: { old: string[]; changes: number }[] = [];
  for (const line of lines.slice(start + 2)) {
    if (line.startsWith("@@")) {
      hunks.push({ old: [], changes: 0 });
      continue;
    }
    const hunk = hunks.at(-1);
    if (!hunk) return false;
    if (line.startsWith("\\")) continue;
    if (line.startsWith("+")) {
      // A value that was masked for the model must not come back as code.
      if (line.includes("****")) return false;
      hunk.changes++;
    } else if (line.startsWith("-") || line.startsWith(" ") || line === "") {
      hunk.old.push(plain(line.slice(1)));
      if (line.startsWith("-")) hunk.changes++;
    } else return false;
  }
  // Each hunk stands on lines that were given, one after the other. One that names none says nothing of where it goes.
  return hunks.length > 0 && hunks.every(({ old, changes }) => changes > 0 && old.some((line) => line !== "") && given.some((_, at) => old.every((line, next) => given[at + next] === line)));
}
