import { promises as fs } from "node:fs";
import path from "node:path";
import { gapDrafts, type GapInput, middlewareGaps } from "@/lib/engine/middleware-gap";
import type { PathPattern } from "@/lib/engine/source-paths";
import type { SourceReading } from "../source-routes";
import { plural, storedSentence, type ToolStep } from "../tool-env";
import { sourceFolder } from "./deps";

const NEXT_FILE = /^(?:src\/)?(?:app|pages)\/.+\.(?:tsx?|jsx?|mjs)$/;
const MOST_BYTES = 256 * 1024;

/** Where a middleware runs, in words. */
function sayPattern(pattern: PathPattern): string {
  const all = pattern.route === "/{path}" && pattern.rest === "any";
  const one = (route: string, rest?: string) => (rest ? `${route.replace(/\/\{[^}]+\}$/, "") || "/"} and below` : route);
  const except = (pattern.except ?? []).map((other) => one(other.route, other.rest));
  return `${all ? "every address" : one(pattern.route, pattern.rest)}${except.length > 0 ? ` but not ${except.join(", ")}` : ""}`;
}

/** What the comparison needs, read from the folder: the routes of Next.js, the middleware, and the text of each file. */
export async function gapInputOf(folder: string, source: SourceReading): Promise<GapInput> {
  const routes = source.routes.filter((route) => NEXT_FILE.test(route.file));
  const place = source.places.find((one) => one.patterns !== undefined && /\.(?:tsx?|jsx?|mjs)$/.test(one.file));
  const texts = new Map<string, string>();
  const read = async (file: string) => {
    if (texts.has(file) || file.split("/").some((part) => part === ".." || part === "")) return;
    const at = path.join(folder, file);
    const size = (await fs.stat(/* turbopackIgnore: true */ at).catch(() => null))?.size ?? Infinity;
    if (size <= MOST_BYTES) texts.set(file, await fs.readFile(/* turbopackIgnore: true */ at, "utf8").catch(() => ""));
  };
  // The layouts and templates around a page: a place that routes share and that is no middleware.
  const around = new Map<string, string[]>();
  for (const shared of source.places.filter((one) => one.patterns === undefined && one.place === one.file)) {
    for (const route of shared.routes) around.set(route.file, [...(around.get(route.file) ?? []), shared.file]);
  }
  for (const route of routes) await read(route.file);
  for (const files of around.values()) for (const file of files) await read(file);
  if (place) await read(place.file);
  return {
    routes,
    middleware: place && texts.has(place.file) ? { file: place.file, text: texts.get(place.file) ?? "", runsAt: (place.patterns ?? []).map(sayPattern), covers: place.routes } : null,
    texts,
    around,
  };
}

/**
 * Compare the routes of a Next.js source with what its middleware covers (lib/engine/middleware-gap.ts).
 * It works from the route inventory that the scan read when it started, and opens the files of the
 * routes as text. Nothing is run, and nothing is sent to the target.
 */
export const routeChecksStep: ToolStep = async (env) => {
  const folder = await sourceFolder(env, "its routes compared with its middleware");
  const input = env.state.source ? await gapInputOf(folder, env.state.source) : null;
  const routes = input?.routes ?? [];
  if (!input || routes.length === 0) return { summary: "The source has no routes of Next.js, so there is no middleware to compare them with.", value: undefined };
  const result = middlewareGaps(input);
  if (result.state === "none") return { summary: `${plural(routes.length, "route")} of Next.js read, and the source has no middleware. Whether each route checks its caller is for the source rules to say.`, value: undefined };
  const mw = input.middleware;
  env.log.system(`${mw?.file} runs at: ${mw?.runsAt.join(", ")}. That is ${result.covered} of the ${plural(routes.length, "route")}.`);
  if (result.state === "no-check") {
    env.log.system("No call that is known as a check of the caller stands in the middleware, so a route that it leaves out is not reported for that.");
    return { summary: `${plural(routes.length, "route")} of Next.js read. The middleware does not check who the caller is, as far as a rule can see, so nothing was compared.`, value: undefined };
  }
  for (const template of result.unread.slice(0, 20)) env.log.system(`Not compared, because its file could not be read: ${template}.`);
  for (const gap of result.gaps) env.log.system(`Left out by the middleware, and no check in its file: ${gap.route.template} (${gap.route.file}).`);
  const stored = await env.store(gapDrafts(input, result.gaps));
  return {
    summary: `${plural(routes.length, "route")} of Next.js compared with the middleware, which checks the caller and runs for ${result.covered} of them. Of the ${result.left} that it leaves out, ${result.gaps.length === 0 ? "none is" : `${result.gaps.length} ${result.gaps.length === 1 ? "is" : "are"}`} reported: ${result.gaps.length === 0 ? "each is open on purpose, changes nothing, or checks the caller itself" : "they change something or lie beside covered routes, and no check stands in their file"}. ${storedSentence(stored)}`,
    value: undefined,
  };
};
