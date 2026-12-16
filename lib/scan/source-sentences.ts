import type { SourceSummary } from "@/db/schema";

const count = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`;

/** What a scan says about the guard: what it knew from the source, and what it cannot promise. */
export function sourceSentences(source: SourceSummary): string[] {
  if (source.state !== "read") {
    return [
      source.state === "none" ? "No source code was available: the project has no source folder." : "No Next.js routes were found in the source folder. Other frameworks are not read yet.",
      "So the scan went by the names in addresses and by what links say. That narrows the risk of opening an address that changes something under a harmless name. It does not rule it out.",
    ];
  }
  return [
    `${count(source.routes, "route")} read from the source folder, as it was when the scan started.`,
    source.changing === 0 ? "None was seen to change something when it is only opened." : `Seen to change something when only opened, and therefore refused: ${source.changing}.${source.changing > source.changingRoutes.length ? ` The first ${source.changingRoutes.length} are listed.` : ""}`,
    ...(source.unread > 0 ? [`Source files that could not be read: ${source.unread} (${source.unreadFiles.join(", ")}${source.unread > source.unreadFiles.length ? ", and more" : ""}).`] : []),
    ...(source.cut ? ["The folder has more files than are read, so routes can be missing."] : []),
    "The source is read and not run. A change made in a package, in middleware, in a layout or in a way that is not recognised is not seen, and the folder may differ from what runs on the target. So this too narrows the risk and does not rule it out.",
  ];
}
