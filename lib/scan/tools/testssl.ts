import { IMAGES } from "@/lib/docker/images";
import { normaliseTestssl, testsslProblems } from "@/lib/engine/normalisers/testssl";
import { parseTestsslOutput, testsslCommand } from "@/lib/runners/testssl";
import { StepError, StepSkip } from "../steps";
import { runTool, storedSentence, type ToolStep } from "../tool-env";

export const testsslStep: ToolStep = async (env) => {
  const url = new URL(env.baseUrl);
  if (url.protocol !== "https:") throw new StepSkip("Not run: the target is served over plain HTTP, so there is no TLS to test.");
  const port = Number(url.port || 443);
  // testssl speaks raw TCP. Its only way to the target is the proxy's relay on the target's own port.
  if (!env.proxy.ip || !env.proxy.relayPorts.includes(port)) {
    throw new StepSkip(`Not run: the egress proxy has no TCP relay for port ${port}.`);
  }

  // What goes through the relay cannot be read, so it is open for this step and no longer.
  await env.proxy.relay(true);
  const result = await runTool(env, {
    image: IMAGES.testssl.ref,
    ...testsslCommand({ url: env.baseUrl, relayIp: env.proxy.ip }),
    // The image's files are readable only by its own unprivileged user.
    user: "1000:1000",
    timeoutMs: 8 * 60_000,
  }).finally(() => env.proxy.relay(false));
  const entries = parseTestsslOutput(result.stdout);
  if (!entries) throw new StepError(result.timedOut ? "testssl.sh did not finish within eight minutes and was stopped." : `testssl.sh exited with code ${result.exitCode} and wrote no report.`, result.exitCode);
  const problems = testsslProblems(entries);
  for (const warning of problems.warnings) env.log.system(`testssl warning: ${warning}`);
  if (problems.fatal.length > 0) throw new StepError(`testssl.sh could not test ${url.host}: ${problems.fatal.join("; ")}`, result.exitCode);

  const stored = await env.store(normaliseTestssl(entries, { host: url.hostname, port, local: env.proxy.localNames.includes(url.hostname) }));
  return { summary: `${entries.length} TLS checks on ${url.host}. ${storedSentence(stored)}`, exitCode: result.exitCode, value: undefined };
};
