ALTER TABLE "finding_links" ADD COLUMN "state" text;--> statement-breakpoint
ALTER TABLE "observations" ADD COLUMN "facts" jsonb;