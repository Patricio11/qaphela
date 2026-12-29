import { normaliseTraffic } from "@/lib/engine/normalisers/traffic";
import { StepError, StepSkip } from "../steps";
import { storedSentence, type ToolStep } from "../tool-env";

/**
 * What the target itself sent while the scan ran (ROADMAP.md, Phase 8). It was read from the first
 * step on (lib/scan/traffic.ts); this last step ends the reading and says what was heard. Nothing is
 * sent to the target for it.
 */
export const trafficStep: ToolStep = async (env) => {
  const { traffic } = env.state;
  if (!traffic) throw new StepSkip("Not run: nothing was read of what the target sends.");
  if ("refused" in traffic) throw new StepSkip(`Not run: ${traffic.refused}`);
  const heard = await traffic.finish();
  const read = normaliseTraffic(heard, { target: new URL(env.baseUrl).hostname, names: env.proxy.route?.names ?? {} });
  for (const one of read.connections) env.log.system(`The target opened a connection to ${one}.`);
  for (const one of read.unanswered) env.log.system(`The target asked for the name ${one}, and nothing on its networks has it.`);
  const stored = await env.store(read.drafts);
  // What was heard until then is kept. The step failed all the same, so that nothing it did not hear counts as gone.
  if (heard.failed) throw new StepError(`What reads the traffic of the target stopped before the end of the scan: ${heard.failed}. ${storedSentence(stored)} What the target sent after that is not known.`);
  const notes = [
    read.unanswered.length > 0 ? `It asked for ${read.unanswered.length} name(s) that nothing on its networks has: ${read.unanswered.slice(0, 5).join(", ")}.` : null,
    read.more > 0 ? `${read.more} more name(s) outside its networks were asked for and are not listed.` : null,
    heard.full ? "It sent more different things than are kept, so the rest was not listed." : null,
    "A connection to a bare address outside leaves no trace here and was not seen, because these networks have no way out.",
  ].filter((one) => one !== null);
  return { summary: `Read ${heard.packets.toLocaleString("en-US")} packets of the target: it opened connections to ${read.connections.length === 0 ? "nothing else" : read.connections.slice(0, 8).join(", ")}${read.connections.length > 8 ? ` and ${read.connections.length - 8} more` : ""}. ${storedSentence(stored)} ${notes.join(" ")}`, value: undefined };
};
