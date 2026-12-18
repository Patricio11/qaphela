ALTER TABLE "finding_links" ADD COLUMN "about" text;--> statement-breakpoint
CREATE INDEX "finding_links_related_idx" ON "finding_links" USING btree ("related_finding_id");