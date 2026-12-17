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

// A decision about a template is for one exact file. If the new image holds another, nobody has reviewed it.
const check = spawnSync(process.execPath, ["--import", "tsx", "scripts/nuclei-review.ts", "check"], { stdio: "inherit", cwd: fileURLToPath(new URL("..", import.meta.url)) });
if (check.status !== 0) process.exit(check.status ?? 1);
