/** One scan in a process of its own, for a test that kills it. The containment is a stand-in, because the app is in the test. */
import { getDb } from "@/db/client";
import { systemClock } from "@/lib/clock";
import { getDocker } from "@/lib/docker/client";
import { runScan } from "@/lib/scan/run-scan";
import { standIn } from "../e2e/contained";

void runScan({ db: getDb(), clock: systemClock, docker: getDocker(), workerStartedAt: systemClock.now(), verify: () => Promise.resolve(standIn()) }, process.argv[2] ?? "").then(() => process.exit(0));
