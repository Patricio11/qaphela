import { createHash } from "node:crypto";
import type { Profile } from "@/lib/engine/types";
import type { Scope } from "@/lib/scope";
import { CATALOGUE } from "./nuclei-catalogue";
import { THIRD_PARTY } from "./nuclei";
import { NUCLEI_LEFT_OUT, NUCLEI_RAW } from "./nuclei-left-out";
import { CHANGE_CLASSES, type ChangeClass, targetKind, type TargetKind, type TemplateClass, templatePolicy, type Verdict } from "./nuclei-policy";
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
  /** What it leaves on the target, and where. Of one that is state-modifying: what it changes or deletes there. Null for a template that only reads. */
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
export const sumsOf = (templates: Pick<ReviewedTemplate, "path" | "sha256">[]) => templates.map((one) => `${one.sha256}  ${one.path}\n`).join("");

/** What the policy answers with `decision` for a target of this kind, each with its review, in the order of their files. */
function decidedAs(decision: Verdict["decision"], target: TargetKind, profile: Profile, reviews: Review[]): { template: ReviewedTemplate; review: Review }[] {
  // The guard refuses a part of each of these. No review undoes that: half a template can make something and not find it again.
  const cut = new Set([...NUCLEI_LEFT_OUT.map((one) => one.id), ...THIRD_PARTY]);
  const decisions = new Map<string, number>();
  for (const one of reviews.flatMap((review) => review.templates)) decisions.set(one.path, (decisions.get(one.path) ?? 0) + 1);
  return reviews
    .flatMap((review) => review.templates.map((template) => ({ template, review })))
    .filter(
      ({ template, review }) =>
        // Decided twice is not decided.
        decisions.get(template.path) === 1 &&
        !cut.has(template.id) &&
        // The container checks the hash, on the very file it is about to run.
        templatePolicy({ class: review.class, current: true, standard: template.standard, uat: review.uat }, target, profile).decision === decision,
    )
    .sort((a, b) => (a.template.path < b.template.path ? -1 : 1));
}

/** A template that changes the target, with what a person is told before they approve it. */
export interface ChangeTemplate extends ReviewedTemplate {
  class: ChangeClass;
  reason: string;
  reviewer: string;
  date: string;
  /** Of an additive one, what it leaves. Of a state-modifying one, what it changes or deletes. */
  leaves: string;
}

const isChange = (one: TemplateClass): one is ChangeClass => CHANGE_CLASSES.some((name) => name === one);

/**
 * The templates that make something new on a target (additive), and those that change or delete what is there
 * (state-modifying). `templatePolicy` is asked for a contained target, the only kind on which both may run.
 * Only what could run: whoever asks must have verified the containment, and have a person's yes for that one scan.
 */
export function selectChanges(profile: Profile, reviews: Review[] = REVIEWS): ChangeTemplate[] {
  if (profile === "recon") return [];
  return decidedAs("approval", "contained", profile, reviews).flatMap(({ template: { id, path, sha256, standard, posts }, review }) =>
    // Without a word on what it leaves or changes nobody could approve it, or find it afterwards.
    isChange(review.class) && review.leavesBehind?.trim() ? [{ id, path, sha256, standard, posts, class: review.class, reason: review.reason, reviewer: review.reviewer, date: review.date, leaves: review.leavesBehind.trim() }] : [],
  );
}

export function selectTemplates(profile: Profile, scope: Scope, reviews: Review[] = REVIEWS): Selection {
  // Calling a template in quarantine read-only does not make it so.
  const held = new Set(NUCLEI_QUARANTINED.map((one) => one.path));
  const templates = decidedAs("run", targetKind(scope.origins.map((origin) => origin.host)), profile, reviews)
    .map((one) => one.template)
    .filter((one) => !held.has(one.path));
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
