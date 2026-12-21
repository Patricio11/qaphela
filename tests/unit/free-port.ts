import net from "node:net";

// A port for a test server. Asking the system for any free port, letting it go and taking it again
// is a race: with one process per test file, another file can be given the same port in between.
// So each test process takes its ports from a block of its own, below the range the system hands
// out by itself, and skips one that something else on this computer already holds.
const BLOCK = 40;
const first = 21_000 + (Number(process.env.VITEST_POOL_ID ?? 0) % 500) * BLOCK;
let next = 0;

const isFree = (port: number) =>
  new Promise<boolean>((resolve) => {
    const probe = net.createServer();
    probe.once("error", () => resolve(false));
    probe.listen(port, "127.0.0.1", () => probe.close(() => resolve(true)));
  });

export async function freePort(): Promise<number> {
  for (let tries = 0; tries < BLOCK; tries++) {
    const port = first + (next++ % BLOCK);
    if (await isFree(port)) return port;
  }
  throw new Error("No free port in the block of this test process.");
}
