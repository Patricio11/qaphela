import { createWriteStream, promises as fs } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { pipeline } from "node:stream/promises";
import type Docker from "dockerode";

/**
 * A container image of the project, as one archive in a folder of its own, for a scanner that is given
 * neither Docker nor a network. Only an image that is already on this computer: nothing is pulled.
 */

export const MOST_IMAGE_BYTES = 6 * 1024 ** 3;

/** A name as Docker writes it: a registry, a path, a tag or a digest. Nothing that could be read as an option. */
export const IMAGE_NAME = /^[a-z0-9][a-z0-9._/:@-]{0,199}$/i;

/** The start of the name of the folder an image is saved in. */
const FOLDER_PREFIX = "qaphela-image-";

/** `why`: the rest of a sentence after "because". */
export type SavedImage = { ok: true; folder: string; file: string; id: string; remove: () => Promise<void> } | { ok: false; why: string };

export async function saveImage(docker: Docker, name: string, signal?: AbortSignal): Promise<SavedImage> {
  if (!IMAGE_NAME.test(name)) return { ok: false, why: "this is not the name of an image" };
  const image = docker.getImage(name);
  const found = await image.inspect().catch(() => null);
  if (!found) return { ok: false, why: "this computer does not have it (nothing is pulled: build or pull it first)" };
  if (found.Size > MOST_IMAGE_BYTES) return { ok: false, why: "it is larger than 6 GB" };
  const folder = await fs.mkdtemp(path.join(tmpdir(), FOLDER_PREFIX));
  const remove = () => fs.rm(folder, { recursive: true, force: true }).catch(() => undefined);
  try {
    await pipeline(await image.get(), createWriteStream(path.join(folder, "image.tar")), { signal });
    return { ok: true, folder, file: "image.tar", id: found.Id, remove };
  } catch {
    await remove();
    return { ok: false, why: "it could not be saved from Docker to a file" };
  }
}

/** Images that a worker had saved when it died. Each can be gigabytes. Called when a worker starts, before any scan. Returns how many. */
export async function removeLeftoverImages(root = tmpdir()): Promise<number> {
  const names = (await fs.readdir(root).catch(() => [])).filter((name) => name.startsWith(FOLDER_PREFIX));
  for (const name of names) await fs.rm(path.join(root, name), { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }).catch(() => console.error(`[images] A saved image could not be deleted. Delete it by hand: ${path.join(root, name)}`));
  return names.length;
}
