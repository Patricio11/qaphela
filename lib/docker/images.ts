/**
 * The pinned image set. A remote image is pinned by digest, never by tag alone: a tag can be
 * moved to different content, a digest cannot. The tag is kept only so a person can read it.
 *
 * To add or bump an image: pull the tag, read its digest with
 * `docker images --digests`, and change it here in the same commit as the runner that uses it.
 */
export interface RemoteImage {
  kind: "remote";
  key: string;
  name: string;
  tag: string;
  digest: string;
  purpose: string;
  /** `name@sha256:...`, the only reference ever passed to Docker. */
  ref: string;
}

export interface LocalImage {
  kind: "local";
  key: string;
  /** `name:tag`. Built from this repository, so there is no registry digest; the image id is recorded per scan. */
  ref: string;
  /** Build context, relative to scanner-images/. */
  context: string;
  purpose: string;
}

export type PinnedImage = RemoteImage | LocalImage;

function remote(key: string, name: string, tag: string, digest: string, purpose: string): RemoteImage {
  return { kind: "remote", key, name, tag, digest, purpose, ref: `${name}@${digest}` };
}

export const IMAGES = {
  helloWorld: remote(
    "helloWorld",
    "hello-world",
    "linux",
    "sha256:5e22040d441e5fb3aed38368acbe8486b575d7018df38dbdfbc7311fbb2ef3a9",
    "Self-test: proves a container can run and its output can be read",
  ),
  httpx: remote(
    "httpx",
    "projectdiscovery/httpx",
    "v1.7.1",
    "sha256:4458ef60897c6abd1d93f7efa82c10c23b783d8ec974e2abd17e4711ff52cb41",
    "Recon: live hosts and technology fingerprint",
  ),
  egressProxy: {
    kind: "local",
    key: "egressProxy",
    ref: "qaphela/egress-proxy:0.1.0",
    context: "egress-proxy",
    purpose: "Scope enforcement: the only way out of a scan network",
  } satisfies LocalImage as LocalImage,
} as const;

export type ImageKey = keyof typeof IMAGES;

export const ALL_IMAGES: PinnedImage[] = Object.values(IMAGES);
export const LOCAL_IMAGES: LocalImage[] = ALL_IMAGES.filter((i): i is LocalImage => i.kind === "local");
