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

export type SavedImage = { ok: true; folder: string; file: string; id: string; remove: () => Promise<void> } | { ok: false; why: string };

export async function saveImage(docker: Docker, name: string, signal?: AbortSignal): Promise<SavedImage> {
  if (!IMAGE_NAME.test(name)) return { ok: false, why: "This is not the name of an image." };
  const image = docker.getImage(name);
  const found = await image.inspect().catch(() => null);
  if (!found) return { ok: false, why: "This computer does not have the image. Nothing is pulled: build or pull it first." };
  if (found.Size > MOST_IMAGE_BYTES) return { ok: false, why: "The image is larger than 6 GB and was not read." };
  const folder = await fs.mkdtemp(path.join(tmpdir(), "qaphela-image-"));
  const remove = () => fs.rm(folder, { recursive: true, force: true }).catch(() => undefined);
  try {
    await pipeline(await image.get(), createWriteStream(path.join(folder, "image.tar")), { signal });
    return { ok: true, folder, file: "image.tar", id: found.Id, remove };
  } catch {
    await remove();
    return { ok: false, why: "The image could not be saved from Docker to a file." };
  }
}
