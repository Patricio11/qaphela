import { sql } from "drizzle-orm";
import {
  bigserial,
  boolean,
  check,
  index,
  integer,
  jsonb,
  pgTable,
  primaryKey,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from "drizzle-orm/pg-core";
import type { ChangeApproval } from "@/lib/containment/approval";
import type { Containment } from "@/lib/containment/rules";
import type { Ownership } from "@/lib/ownership/proof";
import type { ActiveRules } from "@/scanner-images/egress-proxy/guard";
import type { ChangeClass } from "@/lib/runners/nuclei-policy";
import type { ChangeTemplate } from "@/lib/runners/nuclei-reviewed";
import type { AccessCell, AccessRow, Expectation } from "@/lib/engine/access";
import type {
  AiNote,
  ImportedUse,
  Epss,
  KnownExploited,
  RestsOn,
  Category,
  Confidence,
  Evidence,
  FindingLocation,
  FindingStatus,
  IdentityKind,
  Facts,
  AiReview,
  LinkKind,
  LinkState,
  Profile,
  ScanKind,
  ScanStatus,
  Severity,
  SiteMapKind,
  StepStatus,
  Verification,
} from "@/lib/engine/types";
import type { LabelKind } from "@/lib/engine/impact";
import type { PaymentPage } from "@/lib/engine/payment-page";
import type { RoleReport } from "@/lib/engine/roles";
import type { WriteRow } from "@/lib/engine/write-tests";
import type { Scope } from "@/lib/scope";
import type { HeldChange } from "@/scanner-images/egress-proxy/hold";
import type { WriteRecipe } from "@/scanner-images/egress-proxy/recipes";
import type { PaymentFacts, PaymentFlowConfig } from "@/scanner-images/egress-proxy/payment-rules";
import type { RecoveryConfig, RecoveryFacts } from "@/scanner-images/egress-proxy/recovery-rules";

/**
 * Conventions:
 *   - Timestamps have no database default. The application writes them from the injected clock.
 *   - `project_id` is on every project-scoped table, ready for Row-Level Security in Phase 11.
 *   - Word lists (status, severity, tool) are text columns typed in TypeScript from
 *     lib/engine/types.ts, so adding a tool or a category is not a schema change.
 */
const at = (name: string) => timestamp(name, { withTimezone: true, mode: "date" });

export const users = pgTable("users", {
  id: uuid("id").primaryKey().defaultRandom(),
  email: text("email").notNull().unique(),
  name: text("name").notNull(),
  createdAt: at("created_at").notNull(),
});

export const projects = pgTable("projects", {
  id: uuid("id").primaryKey().defaultRandom(),
  name: text("name").notNull(),
  stack: text("stack"),
  /** A host path Docker may mount read-only for source scanning. */
  repoPath: text("repo_path"),
  /** Names of container images of the application that are on this computer, for `trivy image`. */
  images: jsonb("images").$type<string[]>(),
  createdBy: uuid("created_by").references(() => users.id),
  createdAt: at("created_at").notNull(),
  updatedAt: at("updated_at").notNull(),
});

export const targets = pgTable(
  "targets",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
    name: text("name").notNull(),
    baseUrl: text("base_url").notNull(),
    scope: jsonb("scope").$type<Scope>().notNull(),
    profile: text("profile").$type<Profile>().notNull().default("standard"),
    /** When a person confirmed that the target holds only test data and can be reset. Null: no write tests, which is the default. Nothing to do with the profile. */
    disposableConfirmedAt: at("disposable_confirmed_at"),
    /** The Docker container that the target is, as a person named it. Nothing that changes the target runs without one. */
    containerName: text("container_name"),
    /** What Qaphela itself found out about that container, the last time it looked. Never set by a person, and never read as more than that. */
    containment: jsonb("containment").$type<Containment>(),
    containmentRequestedAt: at("containment_requested_at"),
    /** How many requests one scan may send to this target. Null: the limit of the profile (lib/scan/budget.ts). */
    requestBudget: integer("request_budget"),
    /** When a person said yes to attack requests as the signed-in identities of this target (level 2). Null: signed in, a scan only reads. */
    activeSignedInAt: at("active_signed_in_at"),
    activeSignedInBy: uuid("active_signed_in_by").references(() => users.id),
    /** The starts of paths that a person added to, or took from, what a signed-in attack request never goes to. Null: the names alone decide. */
    activeRules: jsonb("active_rules").$type<ActiveRules>(),
    /** When a person said yes to the scan firing destructive requests at their own system (delete a record, change a role, a permission, a password) to test it. Null: those stay shut. Counts only with activeSignedInAt. */
    activeDeepAt: at("active_deep_at"),
    activeDeepBy: uuid("active_deep_by").references(() => users.id),
    /** Level 3: when a person declared that this is a test system outside Docker, which holds only test data and can be reset. Then the write tests and the payment checks may run without a container that was checked. Null: they run in a checked container only. */
    uncontainedAt: at("uncontained_at"),
    uncontainedBy: uuid("uncontained_by").references(() => users.id),
    /** What a model proposed about the open findings, when a person asked (lib/ai/review.ts). */
    aiReview: jsonb("ai_review").$type<AiReview>(),
    /** The line that proves the target is the person's own (lib/ownership/proof.ts). Random, made with the row, and no secret: it only proves something where the owner puts it. */
    ownershipToken: text("ownership_token").notNull().default(sql`replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '')`),
    /** What the last look for that proof found. Null: never looked. */
    ownership: jsonb("ownership").$type<Ownership>(),
    notes: text("notes"),
    createdBy: uuid("created_by").references(() => users.id),
    createdAt: at("created_at").notNull(),
    updatedAt: at("updated_at").notNull(),
  },
  (t) => [index("targets_project_idx").on(t.projectId)],
);

/** What the platform admin decides for everybody, one row for each switch. */
export const platformSettings = pgTable("platform_settings", {
  key: text("key").primaryKey(),
  value: jsonb("value").$type<unknown>().notNull(),
  updatedBy: uuid("updated_by").references(() => users.id),
  updatedAt: at("updated_at").notNull(),
});

/** Everything about a scan identity that is not secret. The credential itself is only in `secret`. */
export type IdentitySettings = {
  username?: string;
  headerName?: string;
  loginPath?: string;
  usernameField?: string;
  passwordField?: string;
  tokenField?: string;
  /** Two-factor codes: the field the code goes in, and for a JSON sign-in the address of the second request. */
  otpField?: string;
  otpPath?: string;
  checkPath: string;
  checkText?: string;
  avoidPaths?: string[];
  /** The address that signs out, and how it is called. Only the session check opens it, with a sign-in of its own. */
  logoutPath?: string;
  logoutMethod?: "GET" | "POST";
  /** Texts that exist only in this account's own records. Where one turns up tells who can read them. Not a secret, and shown in evidence. */
  markers?: string[];
};

/** asked: waiting for the worker. open: the window is there. save and cancel: what the person pressed. */
export type HandSignIn = "asked" | "open" | "save" | "cancel";

/** A test account a scan can sign in with (Rule 9: the credential is encrypted, and no query but the worker's reads it). */
export const scanIdentities = pgTable(
  "scan_identities",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
    targetId: uuid("target_id").notNull().references(() => targets.id, { onDelete: "cascade" }),
    label: text("label").notNull(),
    role: text("role").notNull(),
    kind: text("kind").$type<IdentityKind>().notNull(),
    /** The origin the credential was saved for. It is bound into the encryption, and the credential is sent nowhere else. */
    origin: text("origin").notNull(),
    settings: jsonb("settings").$type<IdentitySettings>().notNull(),
    /** `v1:` and the ciphertext (lib/vault). Never selected outside the worker. */
    secret: text("secret").notNull(),
    /** The authenticator setup key, encrypted like `secret`. Null: no two-factor codes. */
    otpSecret: text("otp_secret"),
    /** Where a sign-in by hand stands. Null: none is going on. */
    handSignIn: text("hand_sign_in").$type<HandSignIn>(),
    enabled: boolean("enabled").notNull().default(true),
    /** When a person confirmed that this is a dedicated test account. Required. */
    testAccountConfirmedAt: at("test_account_confirmed_at").notNull(),
    checkRequestedAt: at("check_requested_at"),
    lastLoginAt: at("last_login_at"),
    lastLoginOk: boolean("last_login_ok"),
    lastLoginNote: text("last_login_note"),
    createdBy: uuid("created_by").references(() => users.id),
    createdAt: at("created_at").notNull(),
    updatedAt: at("updated_at").notNull(),
  },
  (t) => [uniqueIndex("scan_identities_target_label_idx").on(t.targetId, sql`lower(${t.label})`)],
);

export type ImageRecord = { key: string; ref: string; id: string | null };

/** What a finished scan did, in numbers. Written once, when the scan ends. */
export type ScanSummary = {
  /**
   * How many findings the scan saw at each severity, as they were rated and joined when it ended
   * (`lib/scan/counts.ts`). Kept because both change later. Not there on a scan that ended before 2026-12-19.
   */
  seen?: Record<"info" | "low" | "medium" | "high" | "critical", number>;
  /** Requests the egress proxy forwarded and refused, and the hosts it refused. */
  egress: { allowed: number; refused: number; refusedHosts: string[]; /** Requests refused for their method, by method. Not counted in `refused`. */ refusedMethods?: Record<string, number>; /** Requests refused for a Host header that is not the target's. */ refusedHostHeaders?: number; /** Requests in which a header, the query or the body asked for another method, path or site. */ refusedOverrides?: number; /** Requests under the right host but outside the path scope. */ refusedPaths?: number; /** Addresses that were not opened because they look like they sign out or change something. */ guardedPaths?: string[]; /** How many more of them were a scanner's own guesses, such as nuclei's, and say nothing about the target. */ guardedProbes?: number; /** Why a browser would not trust the target's certificate. */ certError?: string; /** The most requests the scan might send, and how many the proxy refused once they were sent. Absent on scans without a limit. */ budget?: { limit: number; refused: number } };
  observations: number;
  findingsNew: number;
  findingsSeenBefore: number;
  /** In-scope URLs on the site map. Absent on scans from before Phase 2. */
  urls?: number;
  /** Tool steps that failed while the scan as a whole carried on. */
  stepsFailed?: number;
  /** What the write tests tried and what came of it. Only on a scan that ran them. */
  writeTests?: WriteRow[];
  /** The same for the recovery of the throwaway account. */
  recovery?: RecoveryFacts;
  /** What the guard knew from the project's source. Absent on scans from before it was read for this. */
  source?: SourceSummary;
  /** What each identity's role was given as, and what the application says about it. Only where identities were compared. */
  roles?: RoleReport[];
  /** The framework packs whose checks ran, and the signs by which each was picked (lib/engine/stack.ts). Empty: no sign of a framework that has a pack. Absent: the step did not run, or the scan is from before there were packs. */
  packs?: PackRun[];
  /** The payment pages of the target and their scripts (lib/engine/payment-page.ts). Absent: the step did not run, or the scan is from before there was one. */
  payment?: PaymentRun;
  /** What the payment checks came to (scanner-images/egress-proxy/payment-check.ts). Only on a scan that ran them. */
  paymentFlow?: PaymentFacts;
};
/** `read`: how many pages were read for the signs of a payment page. `compared`: a scan before this one had kept a list to compare with. */
export type PaymentRun = { pages: PaymentPage[]; read: number; compared: boolean };
/** `rules`: how many rules of the pack read the source, and `found`: how many places they reported. Absent: the source was not read. `live`: how many of its checks asked the running target, and how many found something. Absent: they did not run. */
export type PackRun = { pack: string; label: string; why: string[]; rules?: number; found?: number; live?: { checks: number; found: number } };
/** `none`: the project has no source folder. `no-routes`: it has one, without routes that can be read. The lists are cut, the numbers are not. */
export type SourceSummary = {
  state: "none" | "no-routes" | "read";
  routes: number;
  /** Routes that were refused. */
  changing: number;
  /** Where that comes from: a route, or a file that routes share. `covers`: how many routes it runs for. `writes`: everything it changes. `allowable`: a person may allow it. The last three are absent on scans from before they were read. */
  changingRoutes: { route: string; file: string; why: string; covers?: number; writes?: string[]; allowable?: boolean; /** For the first few writes that are not in the code of the route itself: the functions that lead there, in order. Absent on scans from before it was kept, and where every write is in the route's own code. */ ways?: { write: string; by: string[] }[] }[];
  /** How many of those places there are. */
  places?: number;
  /** Writes that the guard lets through, because applications do them on every visit. */
  letThrough?: { write: string; covers: number; places: string[] }[];
  letThroughTotal?: number;
  /** Allowed by a person, and applied. `lapsed`: the source does something else there now, or the place is gone. */
  allowed?: { place: string; reason: string }[];
  lapsed?: { place: string; reason: string }[];
  /** Places with more code than is followed. */
  unfinished?: string[];
  rewrites?: { elsewhere: number; unclear: number; middleware: boolean };
  /** Only of a Laravel app. `missed`: route definitions that were not understood. `elsewhere`: routes whose code is not in the repository. `packages`: installed ones that add routes themselves. `crowded`: more to refuse than the proxy can be told, so it refuses every address. */
  laravel?: { missed: number; missedList: string[]; elsewhere: number; packages: string[]; crowded: boolean };
  /** The same of a Yii app. `packages`: its modules whose code is in an installed package. `apps`: the folders that each hold an application. */
  yii?: { missed: number; missedList: string[]; elsewhere: number; packages: string[]; crowded: boolean; apps: string[] };
  /** Installed packages whose code was followed, and those where some of it could not be. Absent on scans from before they were read. */
  packages?: { read: number; unread: string[] };
  unread: number;
  unreadFiles: string[];
  cut: boolean;
  /** Routes in the source against routes tested: to how many of them a request of the scan went, and the first of those that none went to. Absent on a retest and on scans from before this was counted. */
  tested?: { routes: number; asked: number; never: { template: string; refused: boolean }[] };
};

/** An identity as a scan remembers it: enough to name it after it has been removed. */
export type IdentityRef = { id: string; label: string; role: string };
/** `changeTemplates`: the nuclei templates that a person reviewed as making something new, or as changing what is there. The same. */
/** `writeRecipes` and `recovery`: what a person had confirmed. Only on a scan of a disposable target. */
/** `approval`: a person's yes to the changes of this one scan. Without it the scan only reads, whatever else is there. */
/** `probes`: the nuclei templates that were allowed when the scan was queued. The worker decides again, and says when that differs. */
export type ScanConfig = { identities?: IdentityRef[]; /** The target is a container that is marked disposable: what it sends by itself is read while the scan runs. */ traffic?: true; /** Level 2: the scan was queued with the person's yes to attack requests as its identities. */ activeSignedIn?: true; writeRecipes?: WriteRecipe[]; recovery?: RecoveryConfig; /** The settings of the payment checks, as a person confirmed them. Never a secret of the stand-in. */ paymentFlow?: PaymentFlowConfig; probes?: { templates: number; digest: string }; /** For a retest: the finding, the steps that are run again for it, the steps that are run too because those work from them, the labels of the identities it signs in as, and its address when the crawl is to start there too. */ retest?: { findingId: string; steps: string[]; also?: string[]; signIn?: string[]; seed?: string }; changeTemplates?: ChangeTemplate[]; approval?: ChangeApproval };
/** `disposable`: the confirmation the scan was queued with. The worker compares it with the target before it lets the proxy write. */
/** `requestBudget`: the limit the scan was queued with. Absent on scans from before there was one. */
export type TargetSnapshot = { baseUrl: string; scope: Scope; disposable?: { confirmedAt: string }; /** Level 3: the declaration the scan was queued with. */ uncontained?: { at: string }; containerName?: string; requestBudget?: number };

export const scans = pgTable(
  "scans",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    kind: text("kind").$type<ScanKind>().notNull().default("scan"),
    /** Null only for a self-test, which belongs to the instance and not to a project. */
    projectId: uuid("project_id").references(() => projects.id, { onDelete: "cascade" }),
    targetId: uuid("target_id").references(() => targets.id, { onDelete: "cascade" }),
    status: text("status").$type<ScanStatus>().notNull().default("queued"),
    profile: text("profile").$type<Profile>(),
    /** The target exactly as it was when the scan was queued (Rule 8). */
    targetSnapshot: jsonb("target_snapshot").$type<TargetSnapshot>(),
    /** Every image the scan used, by pinned reference and resolved image id (Rule 8). */
    imageSet: jsonb("image_set").$type<ImageRecord[]>().notNull().default([]),
    /** What was decided when the scan was queued: the identities it signs in as. No secrets. */
    config: jsonb("config").$type<ScanConfig>().notNull().default({}),
    summary: jsonb("summary").$type<ScanSummary>(),
    error: text("error"),
    /** Set by the dashboard; the worker sees it and stops the scan's containers. */
    cancelRequestedAt: at("cancel_requested_at"),
    startedBy: uuid("started_by").references(() => users.id),
    queuedAt: at("queued_at").notNull(),
    startedAt: at("started_at"),
    finishedAt: at("finished_at"),
  },
  (t) => [
    index("scans_project_idx").on(t.projectId, t.queuedAt),
    index("scans_target_idx").on(t.targetId, t.queuedAt),
    check("scans_scope_ck", sql`${t.kind} = 'selftest' OR (${t.projectId} IS NOT NULL AND ${t.targetId} IS NOT NULL)`),
  ],
);

export const scanSteps = pgTable(
  "scan_steps",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    projectId: uuid("project_id").references(() => projects.id, { onDelete: "cascade" }),
    scanId: uuid("scan_id").notNull().references(() => scans.id, { onDelete: "cascade" }),
    position: integer("position").notNull(),
    tool: text("tool").notNull(),
    /** The label of the identity it runs as. Null: as a visitor, for everybody at once, or a step stored before this was kept. */
    identity: text("identity"),
    title: text("title").notNull(),
    status: text("status").$type<StepStatus>().notNull().default("queued"),
    imageRef: text("image_ref"),
    exitCode: integer("exit_code"),
    /** One plain sentence on how the step ended, shown beside the status. */
    summary: text("summary"),
    /** How many places of `scan_step_places` were kept for it. Null: none were kept, so what it asked for is not known. */
    places: integer("places"),
    startedAt: at("started_at"),
    finishedAt: at("finished_at"),
  },
  (t) => [uniqueIndex("scan_steps_scan_position_idx").on(t.scanId, t.position)],
);

/**
 * Where a step of a scan asked and was let through by the egress proxy: host, port and path, without
 * the query, once each. The comparison of scans reads it to say whether a scan looked at the place of
 * a finding (`lib/engine/diff.ts`). Nothing of an answer is here.
 */
export const scanStepPlaces = pgTable(
  "scan_step_places",
  {
    id: bigserial("id", { mode: "number" }).primaryKey(),
    scanId: uuid("scan_id").notNull().references(() => scans.id, { onDelete: "cascade" }),
    stepId: uuid("step_id").notNull().references(() => scanSteps.id, { onDelete: "cascade" }),
    place: text("place").notNull(),
  },
  (t) => [uniqueIndex("scan_step_places_step_place_idx").on(t.stepId, t.place), index("scan_step_places_scan_place_idx").on(t.scanId, t.place)],
);

export const scanStepLogs = pgTable(
  "scan_step_logs",
  {
    /** Also the read cursor for live log polling: strictly increasing across a scan. */
    id: bigserial("id", { mode: "number" }).primaryKey(),
    projectId: uuid("project_id").references(() => projects.id, { onDelete: "cascade" }),
    scanId: uuid("scan_id").notNull().references(() => scans.id, { onDelete: "cascade" }),
    stepId: uuid("step_id").notNull().references(() => scanSteps.id, { onDelete: "cascade" }),
    stream: text("stream").$type<"stdout" | "stderr" | "system">().notNull(),
    line: text("line").notNull(),
    at: at("at").notNull(),
  },
  (t) => [index("scan_step_logs_scan_idx").on(t.scanId, t.id)],
);

/**
 * The packages of the source as one scan listed them: a software bill of materials (SBOM) in the CycloneDX
 * format, one for a scan. It says what the project was made of on that day, without the source.
 */
export const scanSboms = pgTable("scan_sboms", {
  scanId: uuid("scan_id").primaryKey().references(() => scans.id, { onDelete: "cascade" }),
  projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
  /** `1.7`: the version of CycloneDX the document is written in. */
  specVersion: text("spec_version").notNull(),
  /** `syft 1.57.2`. */
  tool: text("tool").notNull(),
  /** How many packages it lists, and the files that name them. */
  packages: integer("packages").notNull(),
  files: jsonb("files").$type<string[]>().notNull().default([]),
  /** The document, with anything that looks like a credential masked before it was stored. */
  document: jsonb("document").$type<Record<string, unknown>>().notNull(),
  createdAt: at("created_at").notNull(),
});

/** The site map: every in-scope URL a scan discovered or requested. It answers "what did it look at". */
export const scanUrls = pgTable(
  "scan_urls",
  {
    id: bigserial("id", { mode: "number" }).primaryKey(),
    projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
    scanId: uuid("scan_id").notNull().references(() => scans.id, { onDelete: "cascade" }),
    method: text("method").notNull(),
    /** Without the fragment. The query string is kept: the parameters are what the active checks test. */
    url: text("url").notNull(),
    kind: text("kind").$type<SiteMapKind>().notNull(),
    /** The tool that first reported it. */
    source: text("source").notNull(),
    statusCode: integer("status_code"),
    /** Query and form parameter names. */
    params: jsonb("params").$type<string[]>().notNull().default([]),
    /** The identity whose request the status comes from. Null: nobody was signed in. */
    identity: text("identity"),
  },
  (t) => [uniqueIndex("scan_urls_scan_method_url_idx").on(t.scanId, t.method, t.url)],
);

/** A file of recorded traffic a person added to a target. Removing it removes its requests. */
export const trafficImports = pgTable(
  "traffic_imports",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
    targetId: uuid("target_id").notNull().references(() => targets.id, { onDelete: "cascade" }),
    fileName: text("file_name").notNull(),
    format: text("format").$type<"har" | "burp">().notNull(),
    kept: integer("kept").notNull(),
    offScope: integer("off_scope").notNull(),
    duplicates: integer("duplicates").notNull(),
    createdBy: uuid("created_by").references(() => users.id),
    createdAt: at("created_at").notNull(),
  },
  (t) => [index("traffic_imports_target_idx").on(t.targetId)],
);

/**
 * Recorded requests, with a redacted answer: from a scan's crawl, or from an import. What a later
 * check replays. The credentials were removed before the row was written; `identityId` says whose
 * session the request needs.
 */
export const exchanges = pgTable(
  "exchanges",
  {
    id: bigserial("id", { mode: "number" }).primaryKey(),
    projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
    targetId: uuid("target_id").notNull().references(() => targets.id, { onDelete: "cascade" }),
    scanId: uuid("scan_id").references(() => scans.id, { onDelete: "cascade" }),
    importId: uuid("import_id").references(() => trafficImports.id, { onDelete: "cascade" }),
    identityId: uuid("identity_id").references(() => scanIdentities.id, { onDelete: "set null" }),
    /** Kept when the identity is removed. Null: nobody was signed in. */
    identityLabel: text("identity_label"),
    method: text("method").notNull(),
    url: text("url").notNull(),
    requestHeaders: jsonb("request_headers").$type<Record<string, string>>().notNull(),
    requestBody: text("request_body"),
    status: integer("status"),
    responseHeaders: jsonb("response_headers").$type<Record<string, string | string[]>>().notNull(),
    /** Text only, redacted and cut to a fixed length. Always null for an import. */
    responseBody: text("response_body"),
    responseBytes: integer("response_bytes"),
    at: at("at").notNull(),
  },
  (t) => [
    index("exchanges_scan_idx").on(t.scanId, t.id),
    index("exchanges_target_idx").on(t.targetId),
    index("exchanges_import_idx").on(t.importId),
    check("exchanges_source_ck", sql`(${t.scanId} IS NULL) <> (${t.importId} IS NULL)`),
  ],
);

/** What a person decided should happen at a route, for one reader. Kept across scans. */
export const accessRules = pgTable(
  "access_rules",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
    targetId: uuid("target_id").notNull().references(() => targets.id, { onDelete: "cascade" }),
    /** `/orders/{id}`, as the access table names it. */
    route: text("route").notNull(),
    /** Null: a visitor who is not signed in. */
    identityId: uuid("identity_id").references(() => scanIdentities.id, { onDelete: "cascade" }),
    expected: text("expected").$type<Expectation>().notNull(),
    decidedBy: uuid("decided_by").references(() => users.id),
    decidedAt: at("decided_at").notNull(),
  },
  (t) => [uniqueIndex("access_rules_target_route_reader_idx").on(t.targetId, t.route, sql`coalesce(${t.identityId}::text, '')`)],
);

/**
 * A route, a layout or a middleware that the source reader refuses and a person allows, with the reason.
 * It holds for the writes that the person saw. Where the source does anything else, it no longer counts.
 */
export const guardAllowances = pgTable(
  "guard_allowances",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
    targetId: uuid("target_id").notNull().references(() => targets.id, { onDelete: "cascade" }),
    /** `/orders/{id}`, or the file of a layout or a middleware. */
    place: text("place").notNull(),
    writes: jsonb("writes").$type<string[]>().notNull(),
    reason: text("reason").notNull(),
    allowedBy: uuid("allowed_by").references(() => users.id),
    allowedAt: at("allowed_at").notNull(),
  },
  (t) => [uniqueIndex("guard_allowances_target_place_idx").on(t.targetId, t.place)],
);

/**
 * What a person said matters on a target, by route: payments, personal data, admin (ROADMAP, Phase 5, impact).
 * Only a person writes here. A finding says whether it reaches such a route (`lib/engine/impact.ts`), and no label moves a severity.
 */
export const routeLabels = pgTable(
  "route_labels",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
    targetId: uuid("target_id").notNull().references(() => targets.id, { onDelete: "cascade" }),
    kind: text("kind").$type<LabelKind>().notNull(),
    /** A path: `/checkout`, `/orders/{id}/pay`. Everything at it and under it. */
    route: text("route").notNull(),
    note: text("note"),
    labelledBy: uuid("labelled_by").references(() => users.id),
    labelledAt: at("labelled_at").notNull(),
  },
  (t) => [uniqueIndex("route_labels_target_kind_route_idx").on(t.targetId, t.kind, t.route)],
);

/** How one kind of record is made, read, changed and deleted, as proposed and then confirmed by a person (Phase 3D). Nothing is sent from one that is not confirmed. */
export const writeRecipes = pgTable(
  "write_recipes",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
    targetId: uuid("target_id").notNull().references(() => targets.id, { onDelete: "cascade" }),
    source: text("source").$type<"traffic" | "openapi">().notNull(),
    /** Its own `id` is this row's. */
    recipe: jsonb("recipe").$type<WriteRecipe>().notNull(),
    confirmedAt: at("confirmed_at"),
    confirmedBy: uuid("confirmed_by").references(() => users.id),
    createdAt: at("created_at").notNull(),
    updatedAt: at("updated_at").notNull(),
  },
  (t) => [uniqueIndex("write_recipes_target_create_idx").on(t.targetId, sql`(${t.recipe}->'create'->>'path')`, sql`md5(coalesce(${t.recipe}->'create'->>'query', ''))`)],
);

/** How the recovery of one throwaway account is tested (Phase 3D). One per target, and nothing is sent until a person confirmed it. Holds no password: the check makes up its own. */
export const recoveryChecks = pgTable("recovery_checks", {
  targetId: uuid("target_id").primaryKey().references(() => targets.id, { onDelete: "cascade" }),
  projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
  settings: jsonb("settings").$type<RecoveryConfig>().notNull(),
  /** The identity whose way of signing in was copied. */
  identityId: uuid("identity_id").references(() => scanIdentities.id, { onDelete: "set null" }),
  confirmedAt: at("confirmed_at"),
  confirmedBy: uuid("confirmed_by").references(() => users.id),
  createdAt: at("created_at").notNull(),
  updatedAt: at("updated_at").notNull(),
});

/**
 * How the payment checks of a target are run (Phase 6B). One per target, and nothing is sent until a person
 * confirmed it. `settings` holds no secret. The two secrets of the stand-in provider are encrypted with the
 * vault (lib/writes/payment-secrets.ts) and are never selected outside the worker.
 */
export const paymentChecks = pgTable("payment_checks", {
  targetId: uuid("target_id").primaryKey().references(() => targets.id, { onDelete: "cascade" }),
  projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
  settings: jsonb("settings").$type<PaymentFlowConfig>().notNull(),
  /** `v1:` and the ciphertext. What the stand-in signs its messages with. */
  webhookSecret: text("webhook_secret").notNull(),
  /** `v1:` and the ciphertext. What opens the stand-in's record of calls. */
  controlToken: text("control_token").notNull(),
  confirmedAt: at("confirmed_at"),
  confirmedBy: uuid("confirmed_by").references(() => users.id),
  createdAt: at("created_at").notNull(),
  updatedAt: at("updated_at").notNull(),
});

/**
 * planned: written down, and the create may or may not have been sent. created: read back, so it is
 * there. unknown: sent, and no proof of what came of it. not_made: it was not sent, or the target
 * refused it. removed: the owner looked, and it is gone. left: it is there or may be, and Qaphela
 * will not try again.
 */
export type CanaryState = "planned" | "created" | "unknown" | "not_made" | "removed" | "left";

/** Every record a scan made or tried to make. The row is written before the request is sent, so a crash cannot lose one. */
export const writeCanaries = pgTable(
  "write_canaries",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
    targetId: uuid("target_id").notNull().references(() => targets.id, { onDelete: "cascade" }),
    scanId: uuid("scan_id").notNull().references(() => scans.id, { onDelete: "cascade" }),
    /** The recipe as it was used. Cleaning up needs it, whatever was changed or removed since. */
    recipe: jsonb("recipe").$type<WriteRecipe>().notNull(),
    identityId: uuid("identity_id").references(() => scanIdentities.id, { onDelete: "set null" }),
    identityLabel: text("identity_label").notNull(),
    /** Random, and written in the record. Not a secret: it is how a person finds the record. */
    marker: text("marker").notNull(),
    recordId: text("record_id"),
    state: text("state").$type<CanaryState>().notNull(),
    note: text("note"),
    createdAt: at("created_at").notNull(),
    updatedAt: at("updated_at").notNull(),
  },
  (t) => [uniqueIndex("write_canaries_marker_idx").on(t.marker), index("write_canaries_scan_idx").on(t.scanId), index("write_canaries_target_state_idx").on(t.targetId, t.state)],
);

/**
 * What is known about one request that could change the target. attempted: saved before it was sent, so
 * it may have arrived. not_sent: it was held back, or no connection was opened. response_received: an
 * answer came, which says nothing about a change. effect_verified and no_effect_verified: a second,
 * independent request showed it. unresolved: it cannot be established.
 */
export type ChangeState = "attempted" | "not_sent" | "response_received" | "effect_verified" | "no_effect_verified" | "unresolved";

/**
 * What became of the thing a change left behind. none: there is nothing to remove. pending: Qaphela will
 * try. removed: Qaphela looked, and it is gone. manual: a person has to do it. reported: a person says it
 * is done, and Qaphela did not check that.
 */
export type CleanupState = "none" | "pending" | "removed" | "manual" | "reported";

/** `class`: absent on entries from before step 6, when only additive ones ran. */
export type TemplateNote = { id: string; path: string; sha256: string; reviewer: string; leaves: string; class?: ChangeClass };

/**
 * The ledger of changes (Phase 3F): one row for every request that could change a target, saved before it
 * is sent. The ids of the project, the target and the scan are plain values and no references, so a row
 * stays when they are deleted, and says with its own copy what it was about.
 */
export const changeAttempts = pgTable(
  "change_attempts",
  {
    id: uuid("id").primaryKey(),
    projectId: uuid("project_id").notNull(),
    targetId: uuid("target_id").notNull(),
    scanId: uuid("scan_id").notNull(),
    targetName: text("target_name").notNull(),
    origin: text("origin").notNull(),
    kind: text("kind").$type<HeldChange["kind"]>().notNull(),
    op: text("op").$type<HeldChange["op"]>().notNull(),
    method: text("method").notNull(),
    url: text("url").notNull(),
    identityLabel: text("identity_label"),
    /** Only of a nuclei template: which one, by the hash of its file, who approved it as what, and what it leaves. A copy, because a review can be withdrawn. */
    template: jsonb("template").$type<TemplateNote>(),
    /** How a person finds the record. Not a secret. */
    marker: text("marker"),
    /** Where the record is, once that is known. */
    artefact: text("artefact"),
    bodyExcerpt: text("body_excerpt"),
    bodySha256: text("body_sha256"),
    bodyBytes: integer("body_bytes"),
    state: text("state").$type<ChangeState>().notNull(),
    responseStatus: integer("response_status"),
    cleanup: text("cleanup").$type<CleanupState>().notNull().default("none"),
    note: text("note"),
    /** Who said that it is settled, and only then. */
    reportedBy: text("reported_by"),
    checkRequestedAt: at("check_requested_at"),
    createdAt: at("created_at").notNull(),
    updatedAt: at("updated_at").notNull(),
  },
  (t) => [index("change_attempts_scan_idx").on(t.scanId), index("change_attempts_target_idx").on(t.targetId), index("change_attempts_origin_idx").on(t.origin), index("change_attempts_marker_idx").on(t.marker)],
);

/** Everything that happened to an entry of the ledger, in order. The database refuses to change or delete a row (migration 0010). */
export const changeEvents = pgTable(
  "change_events",
  {
    id: bigserial("id", { mode: "number" }).primaryKey(),
    changeId: uuid("change_id").notNull().references(() => changeAttempts.id),
    state: text("state").$type<ChangeState>().notNull(),
    cleanup: text("cleanup").$type<CleanupState>().notNull(),
    detail: text("detail").notNull(),
    /** A person, when it was one. */
    by: text("by"),
    at: at("at").notNull(),
  },
  (t) => [index("change_events_change_idx").on(t.changeId)],
);

/** The access table of one scan: a route, and what each reader got there. */
export const accessRoutes = pgTable(
  "access_routes",
  {
    id: bigserial("id", { mode: "number" }).primaryKey(),
    projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
    targetId: uuid("target_id").notNull().references(() => targets.id, { onDelete: "cascade" }),
    scanId: uuid("scan_id").notNull().references(() => scans.id, { onDelete: "cascade" }),
    route: text("route").notNull(),
    example: text("example"),
    source: text("source").$type<AccessRow["source"]>().notNull(),
    sourceFile: text("source_file"),
    cells: jsonb("cells").$type<AccessCell[]>().notNull(),
    createdAt: at("created_at").notNull(),
  },
  (t) => [uniqueIndex("access_routes_scan_route_idx").on(t.scanId, t.route), index("access_routes_target_idx").on(t.targetId)],
);

export const findings = pgTable(
  "findings",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
    targetId: uuid("target_id").notNull().references(() => targets.id, { onDelete: "cascade" }),
    fingerprint: text("fingerprint").notNull(),
    title: text("title").notNull(),
    category: text("category").$type<Category>().notNull(),
    cwe: text("cwe"),
    severity: text("severity").$type<Severity>().notNull(),
    severityReasons: jsonb("severity_reasons").$type<string[]>().notNull().default([]),
    /** What the tool or the check said, before the rating (lib/engine/risk.ts) moved anything. Null on a row from before the rating: then `severity` is it. */
    baseSeverity: text("base_severity").$type<Severity>(),
    baseSeverityReasons: jsonb("base_severity_reasons").$type<string[]>(),
    cvssVector: text("cvss_vector"),
    confidence: text("confidence").$type<Confidence>().notNull(),
    verification: text("verification").$type<Verification>().notNull().default("unverified"),
    location: jsonb("location").$type<FindingLocation>().notNull(),
    description: text("description").notNull(),
    remediation: text("remediation").notNull(),
    references: jsonb("references").$type<string[]>().notNull().default([]),
    status: text("status").$type<FindingStatus>().notNull().default("new"),
    /** Its entry in CISA's catalogue of known exploited vulnerabilities, as of the last scan that looked it up. Null: not in it, or never looked up. */
    knownExploited: jsonb("known_exploited").$type<KnownExploited>(),
    /** What EPSS gives its CVE, as of the last scan that looked it up. Null: no score, or never looked up. */
    epss: jsonb("epss").$type<Epss>(),
    /** "version": it rests only on a version number the target named, so what is known of its CVEs raises nothing. Null: a check saw the flaw. */
    restsOn: text("rests_on").$type<RestsOn>(),
    /** For a finding of a package: whether the source imports it, as the last scan that could tell saw it. Null: not known. */
    imported: jsonb("imported").$type<ImportedUse>(),
    ai: jsonb("ai").$type<AiNote>(),
    firstSeenScanId: uuid("first_seen_scan_id").notNull().references(() => scans.id),
    lastSeenScanId: uuid("last_seen_scan_id").notNull().references(() => scans.id),
    createdAt: at("created_at").notNull(),
    updatedAt: at("updated_at").notNull(),
  },
  (t) => [
    uniqueIndex("findings_target_fingerprint_idx").on(t.targetId, t.fingerprint),
    index("findings_project_status_idx").on(t.projectId, t.status, t.severity),
  ],
);

export const observations = pgTable(
  "observations",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
    findingId: uuid("finding_id").notNull().references(() => findings.id, { onDelete: "cascade" }),
    scanId: uuid("scan_id").notNull().references(() => scans.id, { onDelete: "cascade" }),
    stepId: uuid("step_id").references(() => scanSteps.id, { onDelete: "set null" }),
    tool: text("tool").notNull(),
    ruleId: text("rule_id").notNull(),
    toolSeverity: text("tool_severity"),
    evidence: jsonb("evidence").$type<Evidence>().notNull(),
    /** The label of the identity it was seen as. Null: nobody was signed in. */
    identity: text("identity"),
    /** What the check declared for attack paths: what the finding gives and what it needs. Null: nothing. */
    facts: jsonb("facts").$type<Facts>(),
    createdAt: at("created_at").notNull(),
  },
  (t) => [index("observations_finding_idx").on(t.findingId), index("observations_scan_idx").on(t.scanId)],
);

export const findingLinks = pgTable(
  "finding_links",
  {
    projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
    findingId: uuid("finding_id").notNull().references(() => findings.id, { onDelete: "cascade" }),
    relatedFindingId: uuid("related_finding_id").notNull().references(() => findings.id, { onDelete: "cascade" }),
    kind: text("kind").$type<LinkKind>().notNull(),
    /** For "duplicates": which weakness the two are, in words (`lib/engine/same-weakness.ts`). */
    about: text("about"),
    /** For "leads_to": how sure the link is (`lib/engine/paths.ts`). Null for every other kind. */
    state: text("state").$type<LinkState>(),
    createdAt: at("created_at").notNull(),
  },
  (t) => [primaryKey({ columns: [t.findingId, t.relatedFindingId, t.kind] }), index("finding_links_related_idx").on(t.relatedFindingId)],
);

export const findingStatusHistory = pgTable(
  "finding_status_history",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    projectId: uuid("project_id").notNull().references(() => projects.id, { onDelete: "cascade" }),
    findingId: uuid("finding_id").notNull().references(() => findings.id, { onDelete: "cascade" }),
    fromStatus: text("from_status").$type<FindingStatus>(),
    toStatus: text("to_status").$type<FindingStatus>().notNull(),
    note: text("note"),
    userId: uuid("user_id").references(() => users.id),
    at: at("at").notNull(),
  },
  (t) => [index("finding_status_history_finding_idx").on(t.findingId, t.at)],
);

export const auditLog = pgTable(
  "audit_log",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    /** Null for instance-level actions (a self-test, an image pull). */
    projectId: uuid("project_id").references(() => projects.id, { onDelete: "set null" }),
    userId: uuid("user_id").references(() => users.id),
    action: text("action").notNull(),
    subjectType: text("subject_type").notNull(),
    subjectId: text("subject_id"),
    /** Never a secret (Rule 9). */
    detail: jsonb("detail").$type<Record<string, unknown>>().notNull().default({}),
    at: at("at").notNull(),
  },
  (t) => [index("audit_log_at_idx").on(t.at), index("audit_log_project_idx").on(t.projectId, t.at)],
);
