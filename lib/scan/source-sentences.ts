import type { PackRun, SourceSummary } from "@/db/schema";

const count = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`;

/** A route by its address, and a shared file with how many routes it runs for. */
export const sayPlace = ({ route, file, covers }: SourceSummary["changingRoutes"][number]): string => (route === file ? `${route}, on ${count(covers ?? 0, "route")}` : route);

/** The way from a route to a write: the functions that are called, one after the other. */
export const sayWay = ({ write, by }: { write: string; by: string[] }): string => `The way to ${write.replace(/ in .*$/, "")}: ${by.join(", then ")}.`;

export const sayPlaces = ({ covers, places }: { covers: number; places: string[] }): string => `${places.join(", ")}${covers > places.length ? ` and ${covers - places.length} more` : ""}`;

/** What the checks for one framework did in a scan: its rules over the source, and its checks of the running target. */
export function packSentences(one: PackRun): string[] {
  const places = (n: number) => (n === 0 ? "nothing" : `${count(n, "place")}`);
  return [
    ...(one.rules === undefined ? [] : [`The ${count(one.rules, "rule")} for ${one.label} read the source and reported ${places(one.found ?? 0)}.`]),
    ...(one.live === undefined ? [] : [`The ${count(one.live.checks, "check")} for ${one.label} asked the running target, and ${one.live.found === 0 ? "none" : one.live.found} found what ${one.live.found === 1 ? "it looks" : "they look"} for.`]),
  ];
}

/** Routes in the source against routes tested. */
export function testedSentences({ tested }: SourceSummary): string[] {
  if (!tested) return [];
  const missing = tested.routes - tested.asked;
  const refused = tested.never.filter((one) => one.refused).length;
  return [
    `A request of this scan went to ${tested.asked} of the ${count(tested.routes, "route")} in the source.${missing === 0 ? "" : ` None went to ${missing}${refused > 0 ? `, of which ${refused === missing ? (missing === 1 ? "it was refused" : "all were refused") : `${refused} ${refused === 1 ? "was" : "were"} refused`} because the source changes something there` : ""}.${missing > tested.never.length ? ` The first ${tested.never.length} are listed.` : ""} A route that no request went to was not tested by anything that works on the running target.`}`,
  ];
}

/** What a scan says about the guard: what it knew from the source, and what it cannot promise. */
export function sourceSentences(source: SourceSummary): string[] {
  if (source.state !== "read") {
    return [
      source.state === "none" ? "No source code was available: the project has no source folder." : "No routes of Next.js, Laravel or Yii 2 were found in the source folder. Other frameworks are not read.",
      "So the scan went by the names in addresses and by what links say. That narrows the risk of opening an address that changes something under a harmless name. It does not rule it out.",
    ];
  }
  const { places = source.changing, lapsed = [], unfinished = [], rewrites, laravel, yii, letThroughTotal = 0, letThrough = [], packages } = source;
  const php = laravel ?? yii;
  const framework = laravel ? "Laravel" : "Yii";
  // Middleware can run for addresses that are no route, so a place can be refused where no route is.
  const nothing = source.changing === 0 && places === 0;
  return [
    `${count(source.routes, "route")} read from the source folder, as it was when the scan started.`,
    nothing ? "None was seen to change something when it is only opened." : `Seen to change something when only opened, and therefore refused: ${source.changing}.${places > source.changingRoutes.length ? ` The first ${source.changingRoutes.length} are listed.` : ""}`,
    ...(!nothing && source.changing === source.routes ? ["That is every route, so this scan could open almost nothing. Look at what they share below. If it is harmless, allow it there with a reason, and scan again."] : []),
    ...testedSentences(source),
    ...(lapsed.length > 0 ? [`Allowed by a person, but refused or not found this time, because the source is no longer what was allowed: ${lapsed.map((one) => one.place).join(", ")}.`] : []),
    ...(letThroughTotal > letThrough.length ? [`Kinds of writes let through: ${letThroughTotal}. The first ${letThrough.length} are listed.`] : []),
    ...(unfinished.length > 0 ? [`So much code that it was not followed to the end: ${unfinished.join(", ")}.`] : []),
    ...(rewrites?.elsewhere ? [`Rewrites to another system, whose source is not here: ${rewrites.elsewhere}.`] : []),
    ...(rewrites?.unclear ? [`Rewrites in next.config that could not be understood: ${rewrites.unclear}. Where they lead is not known.`] : []),
    ...(rewrites?.middleware ? ["The middleware sends some addresses on to others by itself. Where they lead is not known."] : []),
    ...(php?.crowded ? ["That is more than the proxy can be told, so it refused every address. Allow what many routes share, if it is harmless, and scan again."] : []),
    ...(yii && yii.apps.length > 1 ? [`The folder holds ${yii.apps.length} applications: ${yii.apps.map((one) => one || "the folder itself").join(", ")}. Which one runs on the target is not known, so the pages of all of them are listed and guarded.`] : []),
    ...(php?.missed ? [`${framework} routes that were not fully understood: ${php.missed} (${php.missedList.join("; ")}${php.missed > php.missedList.length ? "; and more" : ""}). Some addresses can be missing or different.`] : []),
    ...(php?.elsewhere ? [`${framework} routes whose code is in an installed package, and was not read: ${php.elsewhere}.`] : []),
    ...(laravel && laravel.packages.length > 0 ? [`Installed packages that can add routes of their own, which are not in this list: ${laravel.packages.join(", ")}.`] : []),
    ...(yii && yii.packages.length > 0 ? [`Modules from installed packages, whose pages are not in this list: ${yii.packages.join(", ")}.`] : []),
    ...(source.unread > 0 ? [`Source files that could not be read: ${source.unread} (${source.unreadFiles.join(", ")}${source.unread > source.unreadFiles.length ? ", and more" : ""}).`] : []),
    ...(source.cut ? ["The folder has more files than are read, so routes can be missing."] : []),
    ...(packages?.unread.length ? [`Installed packages of which some code could not be followed: ${packages.unread.join(", ")}. What is called there goes by its name.`] : []),
    `The source is read and not run. ${packages ? `${packages.read > 0 ? `The code that it calls in ${count(packages.read, "installed package")} was followed. ` : ""}Database clients, frameworks and the like go by the names of what is called in them.` : "An installed package is not read: only the name of what is called in it is known."} A change made in a way that is not recognised is not seen, and the folder may differ from what runs on the target. So this too narrows the risk and does not rule it out.`,
  ];
}
