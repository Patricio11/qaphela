import { sql } from "drizzle-orm";
import { closeDb, databaseUrl, getDb } from "./client";
import { runMigrations } from "./migrate";

/** Drops everything and rebuilds from the migrations. Refuses to run against anything but a local database. */
async function main() {
  const host = new URL(databaseUrl()).hostname;
  if (host !== "localhost" && host !== "127.0.0.1") {
    throw new Error(`db:reset only runs against a local database, not ${host}.`);
  }
  const db = getDb();
  await db.execute(sql`DROP SCHEMA IF EXISTS public CASCADE`);
  await db.execute(sql`DROP SCHEMA IF EXISTS drizzle CASCADE`);
  await db.execute(sql`DROP SCHEMA IF EXISTS pgboss CASCADE`);
  await db.execute(sql`CREATE SCHEMA public`);
  await runMigrations();
  console.log("Database reset.");
}

main()
  .catch((error) => {
    console.error(error);
    process.exitCode = 1;
  })
  .finally(closeDb);
