import type { DockerHealth } from "./client";

/** The small, serialisable view of Docker health the shell needs for the dot and the banner. */
export interface DockerSummary {
  state: DockerHealth["state"];
  version: string | null;
  missing: string[];
}

export function summarise(health: DockerHealth): DockerSummary {
  if (health.state === "down") return { state: "down", version: null, missing: [] };
  return {
    state: health.state,
    version: health.engine.version,
    missing: health.images.filter((i) => !i.present).map((i) => i.label),
  };
}
