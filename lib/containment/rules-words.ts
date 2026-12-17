/** The words of the containment check, for the browser as well. The rules are in rules.ts. */

/** The option of a Docker network that takes away its gateway. */
export const ISOLATED = "com.docker.network.bridge.gateway_mode_ipv4";

export const CHECK_TITLE = {
  container: "The container is running",
  address: "The address of the target leads to it",
  networks: "Every network is internal",
  gateway: "No network has a gateway to this computer",
  modes: "Nothing shares the network, processes or users of this computer",
  privileges: "Nothing has extra rights",
  socket: "Nothing can reach Docker itself",
  mounts: "Nothing can write to a folder of this computer",
  volumes: "No volume is shared with anything outside the group",
  internet: "It cannot reach the internet",
  host: "It cannot reach this computer",
  same: "Nothing changed while this was checked",
} as const;
export type CheckId = keyof typeof CHECK_TITLE;
/** `detail`: what was found. On a no, also what to do about it. */
export interface Check {
  id: CheckId;
  ok: boolean;
  detail: string;
}
