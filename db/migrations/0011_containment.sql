ALTER TABLE "targets" ADD COLUMN "container_name" text;--> statement-breakpoint
ALTER TABLE "targets" ADD COLUMN "containment" jsonb;--> statement-breakpoint
ALTER TABLE "targets" ADD COLUMN "containment_requested_at" timestamp with time zone;