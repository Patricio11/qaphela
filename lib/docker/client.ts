import Docker from "dockerode";
import { ALL_IMAGES, IMAGES, type ImageKey, type PinnedImage } from "./images";

// dockerode picks the right default per platform: the named pipe on Windows, the socket elsewhere.
const globalForDocker = globalThis as unknown as { qaphelaDocker?: Docker };

export function getDocker(): Docker {
  globalForDocker.qaphelaDocker ??= new Docker();
  return globalForDocker.qaphelaDocker;
}

export type EngineStatus = { reachable: true; version: string; os: string } | { reachable: false; error: string };

function withTimeout<T>(promise: Promise<T>, ms: number, what: string): Promise<T> {
  let timer: NodeJS.Timeout;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${what} timed out after ${ms} ms`)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

export async function engineStatus(docker: Docker = getDocker()): Promise<EngineStatus> {
  try {
    const version = await withTimeout(docker.version(), 3000, "Docker engine");
    return { reachable: true, version: version.Version, os: version.Os };
  } catch (error) {
    return { reachable: false, error: error instanceof Error ? error.message : String(error) };
  }
}

export interface ImageStatus {
  key: string;
  kind: PinnedImage["kind"];
  ref: string;
  /** The human-readable `name:tag`. */
  label: string;
  purpose: string;
  present: boolean;
  /** The local image id when present. */
  id: string | null;
  sizeBytes: number | null;
}

function labelOf(image: PinnedImage): string {
  return image.kind === "remote" ? `${image.name}:${image.tag}` : image.ref;
}

export async function imageStatus(image: PinnedImage, docker: Docker = getDocker()): Promise<ImageStatus> {
  const base = { key: image.key, kind: image.kind, ref: image.ref, label: labelOf(image), purpose: image.purpose };
  try {
    const info = await docker.getImage(image.ref).inspect();
    return { ...base, present: true, id: info.Id, sizeBytes: info.Size };
  } catch {
    return { ...base, present: false, id: null, sizeBytes: null };
  }
}

export function listImageStatus(docker: Docker = getDocker()): Promise<ImageStatus[]> {
  return Promise.all(ALL_IMAGES.map((image) => imageStatus(image, docker)));
}

export type DockerHealth =
  | { state: "down"; engine: Extract<EngineStatus, { reachable: false }>; images: [] }
  | { state: "images_missing" | "ready"; engine: Extract<EngineStatus, { reachable: true }>; images: ImageStatus[] };

/** The three states of the rail's Docker dot (DESIGN.md 5.1). */
export async function dockerHealth(docker: Docker = getDocker()): Promise<DockerHealth> {
  const engine = await engineStatus(docker);
  if (!engine.reachable) return { state: "down", engine, images: [] };
  const images = await listImageStatus(docker);
  return { state: images.every((i) => i.present) ? "ready" : "images_missing", engine, images };
}

/** Pull a remote image by its pinned digest. Local images are built, never pulled. */
export async function pullImage(key: ImageKey, docker: Docker = getDocker()): Promise<void> {
  const image: PinnedImage = IMAGES[key];
  if (image.kind !== "remote") throw new Error(`${image.ref} is built locally: run \`npm run images:build\`.`);
  const stream = await docker.pull(image.ref);
  await new Promise<void>((resolve, reject) => {
    docker.modem.followProgress(stream, (error) => (error ? reject(error) : resolve()));
  });
}
