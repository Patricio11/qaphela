/** Liveness. Also the in-scope endpoint the self-test probes through the egress proxy. */
export function GET() {
  return Response.json({ ok: true, service: "qaphela" });
}
