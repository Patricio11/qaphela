ALTER TABLE "targets" ADD COLUMN "uncontained_at" timestamp with time zone;--> statement-breakpoint
ALTER TABLE "targets" ADD COLUMN "uncontained_by" uuid;--> statement-breakpoint
ALTER TABLE "targets" ADD CONSTRAINT "targets_uncontained_by_users_id_fk" FOREIGN KEY ("uncontained_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;