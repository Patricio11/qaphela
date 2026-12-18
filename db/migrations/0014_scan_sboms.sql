CREATE TABLE "scan_sboms" (
	"scan_id" uuid PRIMARY KEY NOT NULL,
	"project_id" uuid NOT NULL,
	"spec_version" text NOT NULL,
	"tool" text NOT NULL,
	"packages" integer NOT NULL,
	"files" jsonb DEFAULT '[]'::jsonb NOT NULL,
	"document" jsonb NOT NULL,
	"created_at" timestamp with time zone NOT NULL
);
--> statement-breakpoint
ALTER TABLE "scan_sboms" ADD CONSTRAINT "scan_sboms_scan_id_scans_id_fk" FOREIGN KEY ("scan_id") REFERENCES "public"."scans"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "scan_sboms" ADD CONSTRAINT "scan_sboms_project_id_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE cascade ON UPDATE no action;