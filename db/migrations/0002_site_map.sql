CREATE TABLE "scan_urls" (
	"id" bigserial PRIMARY KEY NOT NULL,
	"project_id" uuid NOT NULL,
	"scan_id" uuid NOT NULL,
	"method" text NOT NULL,
	"url" text NOT NULL,
	"kind" text NOT NULL,
	"source" text NOT NULL,
	"status_code" integer,
	"params" jsonb DEFAULT '[]'::jsonb NOT NULL
);
--> statement-breakpoint
ALTER TABLE "scan_urls" ADD CONSTRAINT "scan_urls_project_id_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "scan_urls" ADD CONSTRAINT "scan_urls_scan_id_scans_id_fk" FOREIGN KEY ("scan_id") REFERENCES "public"."scans"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "scan_urls_scan_method_url_idx" ON "scan_urls" USING btree ("scan_id","method","url");