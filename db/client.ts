import { drizzle, type NodePgDatabase } from "drizzle-orm/node-postgres";
import { Pool } from "pg";
import * as schema from "./schema";

export type Db = NodePgDatabase<typeof schema>;

export function databaseUrl(): string {
  const url = process.env.DATABASE_URL;
  if (!url) throw new Error("DATABASE_URL is not set. Copy .env.example to .env and run `npm run db:up`.");
  return url;
}

// One pool per process. Kept on globalThis so a hot reload in development does not leak pools.
const globalForDb = globalThis as unknown as { qaphelaPool?: Pool; qaphelaDb?: Db };

export function getPool(): Pool {
  globalForDb.qaphelaPool ??= new Pool({ connectionString: databaseUrl(), max: 10 });
  return globalForDb.qaphelaPool;
}

export function getDb(): Db {
  globalForDb.qaphelaDb ??= drizzle(getPool(), { schema });
  return globalForDb.qaphelaDb;
}

export async function closeDb(): Promise<void> {
  const pool = globalForDb.qaphelaPool;
  globalForDb.qaphelaPool = undefined;
  globalForDb.qaphelaDb = undefined;
  await pool?.end();
}

export { schema };
