CREATE TABLE "recovery_checks" (
	"target_id" uuid PRIMARY KEY NOT NULL,
	"project_id" uuid NOT NULL,
	"settings" jsonb NOT NULL,
	"identity_id" uuid,
	"confirmed_at" timestamp with time zone,
	"confirmed_by" uuid,
	"created_at" timestamp with time zone NOT NULL,
	"updated_at" timestamp with time zone NOT NULL
);
--> statement-breakpoint
ALTER TABLE "recovery_checks" ADD CONSTRAINT "recovery_checks_target_id_targets_id_fk" FOREIGN KEY ("target_id") REFERENCES "public"."targets"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "recovery_checks" ADD CONSTRAINT "recovery_checks_project_id_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "recovery_checks" ADD CONSTRAINT "recovery_checks_identity_id_scan_identities_id_fk" FOREIGN KEY ("identity_id") REFERENCES "public"."scan_identities"("id") ON DELETE set null ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "recovery_checks" ADD CONSTRAINT "recovery_checks_confirmed_by_users_id_fk" FOREIGN KEY ("confirmed_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;