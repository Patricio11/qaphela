CREATE TABLE "write_canaries" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"project_id" uuid NOT NULL,
	"target_id" uuid NOT NULL,
	"scan_id" uuid NOT NULL,
	"recipe" jsonb NOT NULL,
	"identity_id" uuid,
	"identity_label" text NOT NULL,
	"marker" text NOT NULL,
	"record_id" text,
	"state" text NOT NULL,
	"note" text,
	"created_at" timestamp with time zone NOT NULL,
	"updated_at" timestamp with time zone NOT NULL
);
--> statement-breakpoint
CREATE TABLE "write_recipes" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"project_id" uuid NOT NULL,
	"target_id" uuid NOT NULL,
	"source" text NOT NULL,
	"recipe" jsonb NOT NULL,
	"confirmed_at" timestamp with time zone,
	"confirmed_by" uuid,
	"created_at" timestamp with time zone NOT NULL,
	"updated_at" timestamp with time zone NOT NULL
);
--> statement-breakpoint
ALTER TABLE "targets" ADD COLUMN "disposable_confirmed_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "write_canaries" ADD CONSTRAINT "write_canaries_project_id_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "write_canaries" ADD CONSTRAINT "write_canaries_target_id_targets_id_fk" FOREIGN KEY ("target_id") REFERENCES "public"."targets"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "write_canaries" ADD CONSTRAINT "write_canaries_scan_id_scans_id_fk" FOREIGN KEY ("scan_id") REFERENCES "public"."scans"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "write_canaries" ADD CONSTRAINT "write_canaries_identity_id_scan_identities_id_fk" FOREIGN KEY ("identity_id") REFERENCES "public"."scan_identities"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "write_recipes" ADD CONSTRAINT "write_recipes_project_id_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "write_recipes" ADD CONSTRAINT "write_recipes_target_id_targets_id_fk" FOREIGN KEY ("target_id") REFERENCES "public"."targets"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "write_recipes" ADD CONSTRAINT "write_recipes_confirmed_by_users_id_fk" FOREIGN KEY ("confirmed_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "write_canaries_marker_idx" ON "write_canaries" USING btree ("marker");--> statement-breakpoint
CREATE INDEX "write_canaries_scan_idx" ON "write_canaries" USING btree ("scan_id");--> statement-breakpoint
CREATE INDEX "write_canaries_target_state_idx" ON "write_canaries" USING btree ("target_id","state");--> statement-breakpoint
CREATE UNIQUE INDEX "write_recipes_target_create_idx" ON "write_recipes" USING btree ("target_id",("recipe"->'create'->>'path'));