ALTER TABLE "findings" ADD COLUMN "base_severity" text;--> statement-breakpoint
ALTER TABLE "findings" ADD COLUMN "base_severity_reasons" jsonb;--> statement-breakpoint
ALTER TABLE "findings" ADD COLUMN "epss" jsonb;--> statement-breakpoint
UPDATE "findings" SET "base_severity" = "severity", "base_severity_reasons" = "severity_reasons" WHERE "base_severity" IS NULL;