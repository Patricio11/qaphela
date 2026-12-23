ALTER TABLE "targets" ADD COLUMN "active_deep_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "targets" ADD COLUMN "active_deep_by" uuid;--> statement-breakpoint
ALTER TABLE "targets" ADD CONSTRAINT "targets_active_deep_by_users_id_fk" FOREIGN KEY ("active_deep_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;