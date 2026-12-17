import type { Subject } from "@/lib/engine/access";
import { type RoleReport, roleReport } from "@/lib/engine/roles";
import { roleFacts } from "@/scanner-images/egress-proxy/roles";
import { askAs } from "../ask";
import type { ToolEnv } from "../tool-env";

/** Addresses that answer about the account itself. */
const ABOUT_ME = /\/(me|whoami|profile|account|userinfo|session|current[-_]?user)\/?$/i;
const MOST_ASKED = 4;

/**
 * What the application says about the role of each identity: its own signed-in check, up to four addresses
 * about the account that its crawl came to, and its token. Read once for each scan. Reads only.
 */
export async function withRoles(env: ToolEnv, subjects: Subject[]): Promise<Subject[]> {
  const out: Subject[] = [];
  for (const subject of subjects) {
    if (subject.id === null) {
      out.push(subject);
      continue;
    }
    const report = env.state.roles.get(subject.id) ?? (await readRole(env, subject, subject.id));
    env.state.roles.set(subject.id, report);
    out.push({ ...subject, ...(report.likely ? { likely: report.likely } : {}) });
  }
  return out;
}

async function readRole(env: ToolEnv, subject: Subject, id: string): Promise<RoleReport> {
  const own = env.state.reached.filter((one) => one.by === id && one.status === 200 && /json/i.test(one.contentType) && ABOUT_ME.test(new URL(one.url).pathname)).map((one) => one.url);
  const told: { where: string; facts: ReturnType<typeof roleFacts> }[] = [];
  for (const url of [...new Set([...(subject.checkUrl ? [subject.checkUrl] : []), ...own.slice(0, MOST_ASKED)])]) {
    const answer = await askAs(env, id, url);
    if (answer.blocked || answer.status !== 200) continue;
    try {
      told.push({ where: `The answer at ${new URL(url).pathname}`, facts: roleFacts(JSON.parse(answer.body)) });
    } catch {
      // A page and not data. What a page shows about a role is not read.
    }
  }
  told.push({ where: "Its token", facts: await env.proxy.tokenRoles(id) });
  return { ...roleReport({ id, label: subject.label, role: subject.role }, told, env.state.reached), ...(subject.passwordOnly ? { passwordOnly: true } : {}) };
}
