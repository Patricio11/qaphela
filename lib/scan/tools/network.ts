import { normaliseNetwork, portsFor } from "@/lib/engine/normalisers/network";
import { StepError } from "../steps";
import { storedSentence, type ToolStep } from "../tool-env";

/**
 * What listens beside the web application (ROADMAP.md, Phase 8). The egress proxy opens one connection
 * to each port of the list, on the host of the target and on no other, reads what the service says, and
 * sends one line that only reads to the few services that wait for the client. No container of a tool is
 * given a way to a port: the proxy does it, so the scope holds whatever a tool would have asked for.
 */
export const networkStep: ToolStep = async (env) => {
  const url = new URL(env.baseUrl);
  const host = url.hostname;
  const own = Number(url.port || (url.protocol === "https:" ? 443 : 80));
  const ports = portsFor(env.profile).filter((port) => port !== own);
  const facts = await env.proxy.checkPorts(host, ports).catch((error: unknown) => {
    throw new StepError(error instanceof Error ? error.message : "The ports could not be asked.");
  });
  for (const fact of facts.open) env.log.system(`Port ${fact.port} is open.${fact.banner ? ` It said: ${fact.banner}` : ""}${fact.hello ? ` Sent ${fact.hello.kind}, answer: ${fact.hello.answer || "none"}` : ""}`);
  const local = env.proxy.nearby.includes(host);
  const stored = await env.store(normaliseNetwork(facts, { ownPorts: [own], local }));
  const notes = [
    facts.silent > 0 ? `${facts.silent} port(s) gave no answer in time, as behind a firewall that drops the request: for those it could not be told whether they are open.` : null,
    facts.leftOut > 0 ? `${facts.leftOut} port(s) were left out: the scan had sent as many requests as it may.` : null,
    `Only TCP was asked, on ${host} and on no other host, and ${env.profile === "deep" ? "every port up to 1024 and the usual ports of services above it" : "the usual ports of services"}: a service on another port was not looked for.`,
  ].filter((one) => one !== null);
  return { summary: `Asked ${facts.asked} port(s) of ${host}: ${facts.open.length} open beside the application's own. ${storedSentence(stored)} ${notes.join(" ")}`, value: undefined };
};
