CREATE TABLE "scan_step_places" (
	"id" bigserial PRIMARY KEY NOT NULL,
	"scan_id" uuid NOT NULL,
	"step_id" uuid NOT NULL,
	"place" text NOT NULL
);
--> statement-breakpoint
ALTER TABLE "scan_steps" ADD COLUMN "places" integer;--> statement-breakpoint
ALTER TABLE "scan_step_places" ADD CONSTRAINT "scan_step_places_scan_id_scans_id_fk" FOREIGN KEY ("scan_id") REFERENCES "public"."scans"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "scan_step_places" ADD CONSTRAINT "scan_step_places_step_id_scan_steps_id_fk" FOREIGN KEY ("step_id") REFERENCES "public"."scan_steps"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "scan_step_places_step_place_idx" ON "scan_step_places" USING btree ("step_id","place");--> statement-breakpoint
CREATE INDEX "scan_step_places_scan_place_idx" ON "scan_step_places" USING btree ("scan_id","place");