CREATE TABLE "route_labels" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"project_id" uuid NOT NULL,
	"target_id" uuid NOT NULL,
	"kind" text NOT NULL,
	"route" text NOT NULL,
	"note" text,
	"labelled_by" uuid,
	"labelled_at" timestamp with time zone NOT NULL
);
--> statement-breakpoint
ALTER TABLE "route_labels" ADD CONSTRAINT "route_labels_project_id_projects_id_fk" FOREIGN KEY ("project_id") REFERENCES "public"."projects"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "route_labels" ADD CONSTRAINT "route_labels_target_id_targets_id_fk" FOREIGN KEY ("target_id") REFERENCES "public"."targets"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "route_labels" ADD CONSTRAINT "route_labels_labelled_by_users_id_fk" FOREIGN KEY ("labelled_by") REFERENCES "public"."users"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "route_labels_target_kind_route_idx" ON "route_labels" USING btree ("target_id","kind","route");