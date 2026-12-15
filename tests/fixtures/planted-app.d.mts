import type http from "node:http";

export const OFF_SCOPE_HOST: string;
/** The planted app, not yet listening. `otherPort` is the unregistered port its front page links to. */
export function createPlantedApp(port: number, otherPort?: number): http.Server;
