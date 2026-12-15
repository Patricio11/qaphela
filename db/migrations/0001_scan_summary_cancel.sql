ALTER TABLE "scans" ADD COLUMN "summary" jsonb;--> statement-breakpoint
ALTER TABLE "scans" ADD COLUMN "cancel_requested_at" timestamp with time zone;