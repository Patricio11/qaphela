import { randomBytes } from "node:crypto";
import { IMAGES } from "@/lib/docker/images";
import { startService } from "@/lib/docker/run";
import { normaliseOob } from "@/lib/engine/normalisers/oob";
import { reachedByAnyone } from "@/lib/engine/sitemap";
import { matchOobCallbacks, type OobCallback, oobCandidates, oobProbes, parseOobCallback } from "@/lib/runners/oob";
import { StepError, StepSkip } from "../steps";
import { plural, runTool, storedSentence, type ToolStep } from "../tool-env";

const LOOPBACK = new Set(["localhost", "127.0.0.1", "::1", "[::1]", "host.docker.internal"]);
const LISTENER_PORT = 8080;

/**
 * The out-of-band check. The listener is published on this machine's loopback address only, so it
 * can be called by a target that runs on this machine (directly, or in a container) and by nothing
 * else. A target elsewhere could not reach it, so for such a target the step says so and does not
 * run: a probe that can never be answered would only look like a clean result.
 */
export const oobStep: ToolStep = async (env) => {
  const host = new URL(env.baseUrl).hostname.toLowerCase();
  if (env.proxy.route) throw new StepSkip("Not run: this target is a container on a network of its own, and the out-of-band listener is not on it. A blind request forgery on it would go unseen, so it is not reported as tested.");
  if (!LOOPBACK.has(host) && !env.proxy.localNames.includes(host)) {
    throw new StepSkip("Not run: the out-of-band listener is only reachable from this machine, and this target is somewhere else. A blind request forgery on it would go unseen, so it is not reported as tested.");
  }
  const candidates = oobCandidates(reachedByAnyone(env.state.siteMap));
  if (candidates.length === 0) throw new StepSkip("Not run: the crawl found no GET parameter that takes a URL.");

  const callbacks: OobCallback[] = [];
  const listener = await startService(
    {
      scanId: env.scanId,
      image: IMAGES.oob.ref,
      role: "oob-listener",
      // On Docker's default bridge, not the scan network: the target has to be able to reach it.
      network: "bridge",
      publishPort: LISTENER_PORT,
      env: { QAPHELA_OOB_MODE: "listener", QAPHELA_OOB_PORT: String(LISTENER_PORT) },
      memoryMb: 128,
      onLog: (stream, line) => {
        const callback = stream === "stdout" ? parseOobCallback(line) : null;
        if (callback) callbacks.push(callback);
        env.log.sink(stream, line);
      },
    },
    env.docker,
  );
  try {
    await listener.waitForLine((line) => line.includes('"event":"listening"'), 20_000);
    const port = await listener.hostPort(LISTENER_PORT);
    if (!port) throw new StepError("The out-of-band listener started but Docker gave it no port on this machine.");
    // The same listener under the two names a local target can know this machine by.
    const bases = [`http://localhost:${port}`, `http://host.docker.internal:${port}`];
    const probes = oobProbes(candidates, bases, () => randomBytes(12).toString("hex"));
    env.log.system(`Listener on loopback port ${port}. Sending ${plural(probes.length, "probe")} for ${plural(candidates.length, "parameter")}.`);

    const result = await runTool(env, {
      image: IMAGES.oob.ref,
      env: { QAPHELA_OOB_MODE: "probe", QAPHELA_OOB_PROBE: JSON.stringify({ proxy: env.proxy.proxyUrl, requests: probes.map((p) => ({ id: p.id, url: p.url })) }) },
      memoryMb: 256,
      timeoutMs: 5 * 60_000,
    });
    if (result.exitCode !== 0) throw new StepError(`The probe exited with code ${result.exitCode}.`, result.exitCode);
    // A server-side fetch can lag behind the response that triggered it.
    await new Promise((resolve) => setTimeout(resolve, 3000));
    if (env.signal.aborted) throw new StepError("Cancelled.");

    const hits = matchOobCallbacks(probes, callbacks);
    const strays = callbacks.length - callbacks.filter((c) => probes.some((p) => c.path.includes(p.id))).length;
    if (strays > 0) env.log.system(`${strays} request(s) reached the listener without a token from this scan. They are ignored.`);
    const stored = await env.store(normaliseOob(hits));
    return {
      summary: `${plural(probes.length, "probe")} sent for ${plural(candidates.length, "parameter")}; ${plural(hits.length, "parameter")} called back. ${storedSentence(stored)}`,
      exitCode: 0,
      value: undefined,
    };
  } finally {
    await listener.stop();
  }
};
