import { promises as fs } from "node:fs";
import path from "node:path";
import { type GuardedRoute, laravelGapDrafts, laravelGaps } from "@/lib/engine/laravel-gap";
import { gapDrafts, type GapInput, type Helper, middlewareGaps } from "@/lib/engine/middleware-gap";
import { DEBUG_RULE, laravelOpen, LOOSE_RULE, NOTIFY_RULE, openDrafts, openFindings, yiiOpen } from "@/lib/engine/notify-gap";
import { maskSource } from "@/lib/engine/source-text";
import type { PathPattern } from "@/lib/engine/source-paths";
import { type YiiGuarded, yiiGapDrafts, yiiGaps } from "@/lib/engine/yii-gap";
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

const EXTENSIONS = ["", ".ts", ".tsx", ".js", ".jsx", ".mjs", "/index.ts", "/index.tsx", "/index.js"];
const MOST_HELPERS = 40;

/** What a file imports by name from the project itself: `./lib`, `../auth`, `@/lib/auth`, `~/lib/auth`. A package is not followed. */
export function localImports(text: string, file: string): { name: string; defined: string; from: string[] }[] {
  const out: { name: string; defined: string; from: string[] }[] = [];
  const { text: plain } = maskSource(text);
  for (const match of plain.matchAll(/\bimport\s+(?!type\b)([\w$]+\s*,\s*)?(?:([\w$]+)|\{([^}]*)\})\s+from\s+["']([^"']+)["']/g)) {
    const spec = match[4] ?? "";
    const folder = path.posix.dirname(file);
    // `@/` is what Next.js sets up: the root of the project, or its `src` folder.
    const from = spec.startsWith(".") ? [path.posix.join(folder, spec)] : /^[@~]\//.test(spec) ? [spec.slice(2), `src/${spec.slice(2)}`] : [];
    if (from.length === 0 || from.some((one) => one.startsWith(".."))) continue;
    for (const one of [match[1]?.replace(/[\s,]/g, ""), match[2]]) if (one) out.push({ name: one, defined: "default", from });
    for (const part of (match[3] ?? "").split(",")) {
      const [defined, name = defined] = part.trim().replace(/^type\s+.*/, "").split(/\s+as\s+/);
      if (defined && name) out.push({ name: name.trim(), defined: defined.trim(), from });
    }
  }
  return out;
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

  // The functions of the project that each of those files imports, for the one step that is followed.
  const helpers = new Map<string, Helper[]>();
  const modules = new Map<string, string | null>();
  const open = async (from: string[]): Promise<string | null> => {
    for (const base of from) {
      for (const extension of EXTENSIONS) {
        const file = base.replace(/\.jsx?$/, "") + extension;
        if (file.split("/").some((part) => part === ".." || part === "")) continue;
        if (!modules.has(file)) {
          const at = path.join(folder, file);
          const stat = await fs.stat(/* turbopackIgnore: true */ at).catch(() => null);
          modules.set(file, stat?.isFile() && stat.size <= MOST_BYTES ? await fs.readFile(/* turbopackIgnore: true */ at, "utf8").catch(() => null) : null);
        }
        const found = modules.get(file);
        if (found !== null && found !== undefined) return found;
      }
    }
    return null;
  };
  for (const [file, text] of texts) {
    const found: Helper[] = [];
    for (const one of localImports(text, file).slice(0, MOST_HELPERS)) {
      const written = await open(one.from);
      if (written !== null) found.push({ name: one.name, defined: one.defined, text: written });
    }
    if (found.length > 0) helpers.set(file, found);
  }
  return {
    routes,
    middleware: place && texts.has(place.file) ? { file: place.file, text: texts.get(place.file) ?? "", runsAt: (place.patterns ?? []).map(sayPattern), covers: place.routes } : null,
    texts,
    around,
    helpers,
  };
}

/**
 * Compare the routes of a Next.js source with what its middleware covers (lib/engine/middleware-gap.ts),
 * the routes of a Laravel source with the middleware that each carries (lib/engine/laravel-gap.ts), and
 * the actions of a Yii 2 source with the filters that stand before each (lib/engine/yii-gap.ts).
 * Of the handlers that no filter or middleware stands before, it also reads what must stand in its place
 * (lib/engine/notify-gap.ts): the proof of a message that another system sends.
 * It works from the route inventory that the scan read when it started, and opens the files of the
 * routes as text. Nothing is run, and nothing is sent to the target.
 */
export const routeChecksStep: ToolStep = async (env) => {
  const folder = await sourceFolder(env, "its routes compared with its middleware");
  const guarded = env.state.source?.guarded;
  const actions = env.state.source?.yiiGuarded;
  const [next, laravel, yii] = [await nextStep(env, folder), guarded && guarded.length > 0 ? await laravelStep(env, guarded) : null, actions && actions.length > 0 ? await yiiStep(env, actions) : null];
  if (next === null && laravel === null && yii === null) return { summary: "The source has no routes of Next.js, Laravel or Yii 2, so there is no middleware or filter to compare them with.", value: undefined };
  const open = laravel !== null || yii !== null ? await openStep(env, guarded ?? [], actions ?? []) : null;
  return { summary: [next, laravel, yii, open].filter(Boolean).join(" "), value: undefined };
};

/** What the handlers that nothing stands before must do themselves (lib/engine/notify-gap.ts). */
const openStep = async (env: Parameters<ToolStep>[0], guarded: readonly GuardedRoute[], actions: readonly YiiGuarded[]): Promise<string> => {
  const handlers = [...laravelOpen(guarded), ...yiiOpen(actions)];
  const found = openFindings(handlers);
  const said = { [NOTIFY_RULE]: "A message of another system, written without a proof of who sent it", [LOOSE_RULE]: "A signature compared with an operator", [DEBUG_RULE]: "What the server knows of itself, printed to anybody" };
  for (const one of found) env.log.system(`${said[one.rule]}: ${one.handler.name} (${one.handler.file}).`);
  const stored = await env.store(openDrafts(found));
  const count = (rule: string) => found.filter((one) => one.rule === rule).length;
  return `Of the ${plural(handlers.length, "handler")} that no filter or middleware stands before, the code was read for what must stand in its place: ${count(NOTIFY_RULE)} take a message of another system and write without a proof of the sender that a rule can see, ${count(LOOSE_RULE)} compare a signature with an operator, and ${count(DEBUG_RULE)} print what the server knows of itself. ${storedSentence(stored)}`;
};

/** The actions of a Yii 2 app against the filters that stand before each (lib/engine/yii-gap.ts). */
const yiiStep = async (env: Parameters<ToolStep>[0], actions: readonly YiiGuarded[]): Promise<string> => {
  const result = yiiGaps(actions);
  if (result.state !== "compared") {
    env.log.system("No action of Yii has a filter before it that is known as a check of the caller, so an action without one is not reported for that.");
    return `${plural(actions.length, "action")} of Yii read. No filter that checks who the caller is stands before any of them, as far as a rule can see, so nothing was compared.`;
  }
  for (const template of result.unread.slice(0, 20)) env.log.system(`Not compared, because what answers is not in the source: ${template}.`);
  for (const gap of result.gaps) env.log.system(`No filter that checks the caller, and no check in its code: ${gap.action.route} (${gap.action.handler?.file}).`);
  const stored = await env.store(yiiGapDrafts(result.gaps));
  return `${plural(actions.length, "action")} of Yii read with the filters before each. A filter that checks the caller stands before ${result.covered}. Of the ${result.left} that have none, ${result.gaps.length === 0 ? "none is" : `${result.gaps.length} ${result.gaps.length === 1 ? "is" : "are"}`} reported: ${result.gaps.length === 0 ? "each is open on purpose, neither changes anything nor opens a record, or checks the caller itself" : "they change something, open a record that the caller names, or lie beside guarded actions, and no check stands in their code"}. ${storedSentence(stored)}`;
};

/** The routes of a Laravel app against the middleware that each carries (lib/engine/laravel-gap.ts). */
const laravelStep = async (env: Parameters<ToolStep>[0], guarded: readonly GuardedRoute[]): Promise<string> => {
  const result = laravelGaps(guarded);
  if (result.state !== "compared") {
    env.log.system("No route of Laravel carries middleware that is known as a check of the caller, so a route without it is not reported for that.");
    return `${plural(guarded.length, "route")} of Laravel read. None carries middleware that checks who the caller is, as far as a rule can see, so nothing was compared.`;
  }
  for (const template of result.unread.slice(0, 20)) env.log.system(`Not compared, because its handler is not in the source: ${template}.`);
  for (const gap of result.gaps) env.log.system(`No middleware that checks the caller, and no check in its handler: ${gap.route.template} (${gap.route.handler?.file}).`);
  const stored = await env.store(laravelGapDrafts(result.gaps));
  return `${plural(guarded.length, "route")} of Laravel read with the middleware of each. ${result.covered} carry middleware that checks the caller. Of the ${result.left} that do not, ${result.gaps.length === 0 ? "none is" : `${result.gaps.length} ${result.gaps.length === 1 ? "is" : "are"}`} reported: ${result.gaps.length === 0 ? "each is open on purpose, changes nothing, or checks the caller itself" : "they change something or lie beside guarded routes, and no check stands in their handler"}. ${storedSentence(stored)}`;
};

const nextStep = async (env: Parameters<ToolStep>[0], folder: string): Promise<string | null> => {
  const input = env.state.source ? await gapInputOf(folder, env.state.source) : null;
  const routes = input?.routes ?? [];
  if (!input || routes.length === 0) return null;
  const result = middlewareGaps(input);
  if (result.state === "none") return `${plural(routes.length, "route")} of Next.js read, and the source has no middleware. Whether each route checks its caller is for the source rules to say.`;
  const mw = input.middleware;
  env.log.system(`${mw?.file} runs at: ${mw?.runsAt.join(", ")}. That is ${result.covered} of the ${plural(routes.length, "route")}.`);
  if (result.state === "no-check") {
    env.log.system("No call that is known as a check of the caller stands in the middleware, so a route that it leaves out is not reported for that.");
    return `${plural(routes.length, "route")} of Next.js read. The middleware does not check who the caller is, as far as a rule can see, so nothing was compared.`;
  }
  for (const template of result.unread.slice(0, 20)) env.log.system(`Not compared, because its file could not be read: ${template}.`);
  for (const gap of result.gaps) env.log.system(`Left out by the middleware, and no check in its file: ${gap.route.template} (${gap.route.file}).`);
  const stored = await env.store(gapDrafts(input, result.gaps));
  return `${plural(routes.length, "route")} of Next.js compared with the middleware, which checks the caller and runs for ${result.covered} of them. Of the ${result.left} that it leaves out, ${result.gaps.length === 0 ? "none is" : `${result.gaps.length} ${result.gaps.length === 1 ? "is" : "are"}`} reported: ${result.gaps.length === 0 ? "each is open on purpose, changes nothing, or checks the caller itself" : "they change something or lie beside covered routes, and no check stands in their file"}. ${storedSentence(stored)}`;
};
