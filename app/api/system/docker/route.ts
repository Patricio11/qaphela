import { dockerHealth } from "@/lib/docker/client";
import { summarise } from "@/lib/docker/summary";

export const dynamic = "force-dynamic";

export async function GET() {
  return Response.json(summarise(await dockerHealth()), { headers: { "cache-control": "no-store" } });
}
