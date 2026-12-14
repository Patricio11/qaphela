import { migrate } from "drizzle-orm/node-postgres/migrator";
import { systemClock } from "@/lib/clock";
import { closeDb, getDb } from "./client";
import { ensureLocalUser } from "./seed";

export async function runMigrations(): Promise<void> {
  const db = getDb();
  await migrate(db, { migrationsFolder: "db/migrations" });
  await ensureLocalUser(db, systemClock);
}

if (process.argv[1]?.replace(/\\/g, "/").endsWith("db/migrate.ts")) {
  runMigrations()
    .then(() => console.log("Migrations applied."))
    .catch((error) => {
      console.error(error);
      process.exitCode = 1;
    })
    .finally(closeDb);
}
