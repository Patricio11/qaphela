CREATE TABLE "change_attempts" (
	"id" uuid PRIMARY KEY NOT NULL,
	"project_id" uuid NOT NULL,
	"target_id" uuid NOT NULL,
	"scan_id" uuid NOT NULL,
	"target_name" text NOT NULL,
	"origin" text NOT NULL,
	"kind" text NOT NULL,
	"op" text NOT NULL,
	"method" text NOT NULL,
	"url" text NOT NULL,
	"identity_label" text,
	"marker" text,
	"artefact" text,
	"body_excerpt" text,
	"body_sha256" text,
	"body_bytes" integer,
	"state" text NOT NULL,
	"response_status" integer,
	"cleanup" text DEFAULT 'none' NOT NULL,
	"note" text,
	"reported_by" text,
	"check_requested_at" timestamp with time zone,
	"created_at" timestamp with time zone NOT NULL,
	"updated_at" timestamp with time zone NOT NULL
);
--> statement-breakpoint
CREATE TABLE "change_events" (
	"id" bigserial PRIMARY KEY NOT NULL,
	"change_id" uuid NOT NULL,
	"state" text NOT NULL,
	"cleanup" text NOT NULL,
	"detail" text NOT NULL,
	"by" text,
	"at" timestamp with time zone NOT NULL
);
--> statement-breakpoint
ALTER TABLE "change_events" ADD CONSTRAINT "change_events_change_id_change_attempts_id_fk" FOREIGN KEY ("change_id") REFERENCES "public"."change_attempts"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "change_attempts_scan_idx" ON "change_attempts" USING btree ("scan_id");--> statement-breakpoint
CREATE INDEX "change_attempts_target_idx" ON "change_attempts" USING btree ("target_id");--> statement-breakpoint
CREATE INDEX "change_attempts_origin_idx" ON "change_attempts" USING btree ("origin");--> statement-breakpoint
CREATE INDEX "change_attempts_marker_idx" ON "change_attempts" USING btree ("marker");--> statement-breakpoint
CREATE INDEX "change_events_change_idx" ON "change_events" USING btree ("change_id");--> statement-breakpoint
-- The history is only added to. A test database that has to be emptied is dropped, or asks for it by name (session_replication_role).
CREATE FUNCTION "refuse_change_history"() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	RAISE EXCEPTION 'The ledger of changes is only added to: % on % is refused.', TG_OP, TG_TABLE_NAME;
END;
$$;--> statement-breakpoint
CREATE TRIGGER "change_events_append_only" BEFORE UPDATE OR DELETE ON "change_events" FOR EACH ROW EXECUTE FUNCTION "refuse_change_history"();--> statement-breakpoint
CREATE TRIGGER "change_attempts_stay" BEFORE DELETE ON "change_attempts" FOR EACH ROW EXECUTE FUNCTION "refuse_change_history"();--> statement-breakpoint
-- Test records from before the ledger that were not seen to be gone.
WITH "taken" AS (
	INSERT INTO "change_attempts" ("id", "project_id", "target_id", "scan_id", "target_name", "origin", "kind", "op", "method", "url", "identity_label", "marker", "artefact", "state", "cleanup", "note", "created_at", "updated_at")
	SELECT gen_random_uuid(), c."project_id", c."target_id", c."scan_id", t."name", o."origin", 'write', 'create', c."recipe"->'create'->>'method', o."origin" || (c."recipe"->'create'->>'path'), c."identity_label", c."marker",
		CASE WHEN c."record_id" IS NULL THEN NULL ELSE o."origin" || replace(c."recipe"->'read'->>'path', '{id}', c."record_id") END,
		CASE WHEN c."record_id" IS NULL THEN 'unresolved' ELSE 'effect_verified' END,
		CASE WHEN c."state" = 'left' THEN 'manual' ELSE 'pending' END,
		c."note", c."created_at", c."updated_at"
	FROM "write_canaries" c JOIN "targets" t ON t."id" = c."target_id" CROSS JOIN LATERAL (SELECT substring(t."base_url" from '^https?://[^/?#]+') AS "origin") o
	WHERE c."state" IN ('planned', 'created', 'unknown', 'left')
	RETURNING "id", "state", "cleanup", "updated_at"
)
INSERT INTO "change_events" ("change_id", "state", "cleanup", "detail", "at") SELECT "id", "state", "cleanup", 'Taken over from the list of test records. It was made before Qaphela kept this ledger.', "updated_at" FROM "taken";
