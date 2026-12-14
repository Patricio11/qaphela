/**
 * Builds the images Qaphela owns (today: the egress proxy). Third-party scanner images are never
 * built here; they are pulled by digest from the Integrations screen.
 */
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { LOCAL_IMAGES } from "../lib/docker/images";

for (const image of LOCAL_IMAGES) {
  const context = fileURLToPath(new URL(`./${image.context}`, import.meta.url));
  console.log(`Building ${image.ref} from ${context}`);
  const result = spawnSync("docker", ["build", "-t", image.ref, context], { stdio: "inherit" });
  if (result.status !== 0) process.exit(result.status ?? 1);
}
