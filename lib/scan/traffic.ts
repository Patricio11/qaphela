import type Docker from "dockerode";
import type { Route } from "@/lib/containment/verify";
import { IMAGES } from "@/lib/docker/images";
import { captureProblem, startCapture } from "@/lib/docker/run";
import type { Heard, TrafficHeard } from "@/lib/engine/normalisers/traffic";
import type { Fact } from "@/scanner-images/capture/facts";

/**
 * What the container of a disposable target itself sends, while a scan runs (ROADMAP.md, Phase 8).
 *
 * The egress proxy sees everything that the scan sends. It does not see what the application does
 * because of it: the database it signs in to, the name it looks up. That is read from inside the
 * network of the container, by the one container that may read packets (scanner-images/capture). It
 * prints cleaned facts and nothing else, and each is joined here to the step that ran when it came.
 */
export interface TrafficCapture {
  /** The id of its container, which is none of the target's. */
  id: string;
  /** The step that runs from now on. `madeUp`: it sends requests of its own invention, which can make a target do what it never does. */
  during(step: { title: string; madeUp: boolean }): void;
  /** Nothing counts from here until `goOn`: Qaphela itself sends from inside the container of the target. */
  hold(): Promise<void>;
  goOn(): Promise<void>;
  /** Read what is still on its way, and stop. `failed` says why when it had stopped by itself: then what it did not hear is not known. */
  finish(): Promise<TrafficHeard>;
}

type Line = Fact | { event: "listening" } | { event: "held" } | { event: "going on" } | { event: "end"; packets: number; full: boolean } | { event: "failed"; why: string };

const READY_MS = 30_000;
const ANSWER_MS = 15_000;

export async function startTraffic(options: { docker: Docker; scanId: string; route: Route; proxyId: string }): Promise<TrafficCapture | { refused: string }> {
  const { docker, scanId, route, proxyId } = options;
  const problem = await captureProblem(route.container, docker).catch((error: unknown) => (error instanceof Error ? error.message : "Docker could not be asked"));
  if (problem) return { refused: `Not read: ${problem}.` };

  const heard = new Map<string, Heard>();
  let step = { title: "Start the egress proxy", madeUp: false };
  let failed: string | null = null;
  let end: { packets: number; full: boolean } | null = null;
  const waiting = new Map<string, () => void>();

  const take = (line: Line) => {
    switch (line.event) {
      case "failed":
        failed ??= line.why;
        for (const go of waiting.values()) go();
        return;
      case "end":
        end = { packets: line.packets, full: line.full };
        waiting.get("end")?.();
        return;
      case "listening":
      case "held":
      case "going on":
        waiting.get(line.event)?.();
        return;
      default: {
        const key = JSON.stringify(line);
        const before = heard.get(key);
        if (before) {
          if (!before.steps.some((one) => one.title === step.title)) before.steps.push(step);
        } else heard.set(key, { fact: line, steps: [step] });
      }
    }
  };

  try {
    // The proxy of the scan stands on the same networks: what the target answers it is known already.
    const proxy = await docker.getContainer(proxyId).inspect();
    const skip = Object.values(proxy.NetworkSettings.Networks).flatMap((at) => (at.IPAddress ? [at.IPAddress] : []));
    const service = await startCapture(
      {
        scanId,
        image: IMAGES.capture.ref,
        targetContainerId: route.container,
        env: { QAPHELA_CAPTURE_SKIP: JSON.stringify(skip) },
        onLog: (stream, line) => {
          if (stream !== "stdout" || !line.startsWith("{")) return;
          let parsed: Line;
          try {
            parsed = JSON.parse(line) as Line;
          } catch {
            return;
          }
          take(parsed);
        },
      },
      docker,
    );
    /** Send a word and wait for its answer. False: none came. */
    const ask = (word: string, answer: string): Promise<boolean> =>
      new Promise((resolve) => {
        const done = (value: boolean) => {
          clearTimeout(timer);
          waiting.delete(answer);
          resolve(value);
        };
        const timer = setTimeout(() => done(false), ANSWER_MS);
        waiting.set(answer, () => done(failed === null));
        try {
          service.send(word);
        } catch {
          done(false);
        }
      });
    try {
      await service.waitForLine((line) => line.includes('"event":"listening"') || line.includes('"event":"failed"'), READY_MS);
      if (failed) throw new Error(failed);
    } catch (error) {
      await service.stop();
      throw error;
    }
    const orFail = async (word: string, answer: string) => {
      if (!(await ask(word, answer))) failed ??= "it did not answer in time";
    };
    return {
      id: service.id,
      during: (next) => {
        step = next;
      },
      hold: () => orFail("hold", "held"),
      goOn: () => orFail("go on", "going on"),
      async finish() {
        if (!failed) await orFail("finish", "end");
        await service.stop();
        return { facts: [...heard.values()], packets: end?.packets ?? 0, full: end?.full ?? false, failed: end ? null : (failed ?? "it stopped without a word") };
      },
    };
  } catch (error) {
    return { refused: `What reads it could not be started: ${error instanceof Error ? error.message : String(error)}` };
  }
}
