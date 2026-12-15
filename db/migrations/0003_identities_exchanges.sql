CREATE TABLE "exchanges" (
	"id" bigserial PRIMARY KEY NOT NULL,
	"project_id" uuid NOT NULL,
	"target_id" uuid NOT NULL,
	"scan_id" uuid,
	"import_id" uuid,
	"identity_id" uuid,
	"identity_label" text,
	"method" text NOT NULL,
	"url" text NOT NULL,
	"request_headers" jsonb NOT NULL,
	"request_body" text,
	"status" integer,
	"response_headers" jsonb NOT NULL,
	"response_body" text,
	"response_bytes" integer,
	"at" timestamp with time zone NOT NULL,
	CONSTRAINT "exchanges_source_ck" CHECK (("exchanges"."scan_id" IS NULL) <> ("exchanges"."import_id" IS NULL))
);
--> statement-breakpoint
CREATE TABLE "scan_identities" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"project_id" uuid NOT NULL,
	"target_id" uuid NOT NULL,
	"label" text NOT NULL,
	"role" text NOT NULL,
	"kind" text NOT NULL,
	"origin" text NOT NULL,
	"settings" jsonb NOT NULL,
	"secret" text NOT NULL,
	"enabled" boolean DEFAULT true NOT NULL,
	"test_account_confirmed_at" timestamp with time zone NOT NULL,
	"check_requested_at" timestamp with time zone,
	"last_login_at" timestamp with time zone,
	"last_login_ok" boolean,
	"last_login_note" text,
	"created_by" uuid,
	"created_at" timestamp with time zone NOT NULL,
	"updated_at" timestamp with time zone NOT NULL
);
--> statement-breakpoint
CREATE TABLE "traffic_imports" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"project_id" uuid NOT NULL,
	"target_id" uuid NOT NULL,
	"file_name" text NOT NULL,
	"format" text NOT NULL,
	"kept" integer NOT NULL,
	"off_scope" integer NOT NULL,
	"duplicates" integer NOT NULL,
	"created_by" uuid,
	"created_at" timestamp with time zone NOT NULL
);
--> statement-breakpoint
ALTER TABLE "observations" ADD COLUMN "identity" text;--> statement-breakpoint
ALTER TABLE "scan_urls" ADD COLUMN "identity" text;--> statement-breakpoint
ALTER TABLE "exchanges" ADD CONSTRAINT "exchanges_project_id_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "exchanges" ADD CONSTRAINT "exchanges_target_id_targets_id_fk" FOREIGN KEY ("target_id") REFERENCES "public"."targets"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "exchanges" ADD CONSTRAINT "exchanges_scan_id_scans_id_fk" FOREIGN KEY ("scan_id") REFERENCES "public"."scans"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "exchanges" ADD CONSTRAINT "exchanges_import_id_traffic_imports_id_fk" FOREIGN KEY ("import_id") REFERENCES "public"."traffic_imports"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "exchanges" ADD CONSTRAINT "exchanges_identity_id_scan_identities_id_fk" FOREIGN KEY ("identity_id") REFERENCES "public"."scan_identities"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "scan_identities" ADD CONSTRAINT "scan_identities_project_id_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "scan_identities" ADD CONSTRAINT "scan_identities_target_id_targets_id_fk" FOREIGN KEY ("target_id") REFERENCES "public"."targets"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "scan_identities" ADD CONSTRAINT "scan_identities_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "traffic_imports" ADD CONSTRAINT "traffic_imports_project_id_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "traffic_imports" ADD CONSTRAINT "traffic_imports_target_id_targets_id_fk" FOREIGN KEY ("target_id") REFERENCES "public"."targets"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "traffic_imports" ADD CONSTRAINT "traffic_imports_created_by_users_id_fk" FOREIGN KEY ("created_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE INDEX "exchanges_scan_idx" ON "exchanges" USING btree ("scan_id","id");--> statement-breakpoint
CREATE INDEX "exchanges_target_idx" ON "exchanges" USING btree ("target_id");--> statement-breakpoint
CREATE INDEX "exchanges_import_idx" ON "exchanges" USING btree ("import_id");--> statement-breakpoint
CREATE UNIQUE INDEX "scan_identities_target_label_idx" ON "scan_identities" USING btree ("target_id",lower("label"));--> statement-breakpoint
CREATE INDEX "traffic_imports_target_idx" ON "traffic_imports" USING btree ("target_id");