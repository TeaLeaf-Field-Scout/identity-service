CREATE TYPE "public"."user_role" AS ENUM('ADMINISTRATOR', 'SUPERVISOR', 'DISEASE_EXPERT', 'REPORTING_USER', 'FIELD_WORKER');--> statement-breakpoint
CREATE TABLE "users" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"company_user_id" varchar(64) NOT NULL,
	"full_name" varchar(150) NOT NULL,
	"email" varchar(255),
	"password_hash" text NOT NULL,
	"role" "user_role" NOT NULL,
	"is_active" boolean DEFAULT true NOT NULL,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "users_company_user_id_unique" UNIQUE("company_user_id")
);
