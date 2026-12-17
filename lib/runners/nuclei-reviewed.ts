import { createHash } from "node:crypto";
import type { Profile } from "@/lib/engine/types";
import type { Scope } from "@/lib/scope";
import { CATALOGUE } from "./nuclei-catalogue";
import { NUCLEI_LEFT_OUT, NUCLEI_RAW } from "./nuclei-left-out";
import { targetKind, type TemplateClass, templatePolicy } from "./nuclei-policy";
import { NUCLEI_QUARANTINED } from "./nuclei-quarantine";
import reviewed from "./nuclei-reviewed.json";

/**
 * What people decided about nuclei's templates: nuclei-reviewed.json, written by `npm run nuclei:review` and
 * by nothing else. The proposals of the rules are in nuclei-proposed.json, and no scan ever reads those.
 */
export interface ReviewedTemplate {
  id: string;
  /** In the image. */
  path: string;
  /** Of the file that was reviewed. Another hash ends the decision. */
  sha256: string;
  /** Is it in the list of the Standard profile, without the tag `intrusive`? */
  standard: boolean;
  /** Does it send POST? The proxy lets a POST of nuclei through only when a template that may run has one. */
  posts: boolean;
}

export interface Review {
  id: string;
  class: TemplateClass;
  reason: string;
  reviewer: string;
  /** YYYY-MM-DD. */
  date: string;
  /** What it leaves on the target, and where. Null for a template that only reads. */
  leavesBehind: string | null;
  /** Fit for a test system (ROADMAP, UAT). Means nothing for any class but additive. */
  uat: boolean;
  templates: ReviewedTemplate[];
}

export const REVIEWS = reviewed.reviews as unknown as Review[];

/** The templates that one scan runs. */
export interface Selection {
  templates: ReviewedTemplate[];
  /** Those that nuclei writes byte by byte, which need a run of their own (see `needsRawRun`). */
  raw: ReviewedTemplate[];
  /** What these templates send. The proxy is held to it while they run. */
  methods: string[];
  digest: string;
  /** Templates of this profile that do not run, because no review says that they only read. */
  waiting: number;
}

/** What the files have to be, in the form that sha256sum checks. */
export const sumsOf = (templates: ReviewedTemplate[]) => templates.map((one) => `${one.sha256}  ${one.path}\n`).join("");

export function selectTemplates(profile: Profile, scope: Scope, reviews: Review[] = REVIEWS): Selection {
  const target = targetKind(scope.origins.map((origin) => origin.host));
  // Neither list is undone by a review. A template in quarantine, or one that the guard cuts in half, needs more than a class.
  const held = new Set(NUCLEI_QUARANTINED.map((one) => one.path));
  const cut = new Set(NUCLEI_LEFT_OUT.map((one) => one.id));
  const decisions = new Map<string, number>();
  for (const one of reviews.flatMap((review) => review.templates)) decisions.set(one.path, (decisions.get(one.path) ?? 0) + 1);
  const templates = reviews
    .flatMap((review) =>
      review.templates.filter(
        (one) =>
          // Decided twice is not decided.
          decisions.get(one.path) === 1 &&
          !held.has(one.path) &&
          !cut.has(one.id) &&
          // The container checks the hash, on the very file it is about to run.
          templatePolicy({ class: review.class, current: true, standard: one.standard, uat: review.uat }, target, profile).decision === "run",
      ),
    )
    .sort((a, b) => (a.path < b.path ? -1 : 1));
  const raw = new Set(NUCLEI_RAW.map((one) => one.path));
  const all = profile === "deep" ? CATALOGUE.deep : profile === "standard" ? CATALOGUE.standard : 0;
  return {
    templates,
    raw: templates.filter((one) => raw.has(one.path)),
    methods: ["GET", "HEAD", "OPTIONS", ...(templates.some((one) => one.posts) ? ["POST"] : [])],
    digest: createHash("sha256").update(sumsOf(templates)).digest("hex"),
    waiting: all - templates.length,
  };
}
