/**
 * Starts Vitest with an upper-case drive letter in the working directory.
 *
 * On Windows a shell may report the directory as `c:\...` while Node resolves modules as `C:\...`.
 * Vitest then loads its runner twice and every test file fails with
 * "Cannot read properties of undefined (reading 'config')". Normalising the drive letter avoids it.
 */
import { spawnSync } from "node:child_process";
import { join } from "node:path";

const cwd = process.cwd().replace(/^[a-z]:/, (drive) => drive.toUpperCase());
const vitest = join(cwd, "node_modules", "vitest", "vitest.mjs");
const result = spawnSync(process.execPath, [vitest, ...process.argv.slice(2)], { cwd, stdio: "inherit" });
process.exit(result.status ?? 1);
