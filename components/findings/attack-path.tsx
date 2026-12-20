import Link from "next/link";
import type { AttackPaths } from "@/db/queries";
import { type Path, ratePath } from "@/lib/engine/paths";
import type { LinkState } from "@/lib/engine/types";
import { locationText, STATUS_WORD } from "@/lib/findings/view";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { EvidenceBlock } from "./evidence-block";
import { SeverityMark, severityWord } from "./severity";

type Joined = AttackPaths["links"][number];
type Step = AttackPaths["steps"][number];

export const STATE_WORD: Record<LinkState, string> = { proven: "Proven", supported: "Supported, not proven", unproven: "Not proven" };
/** A line that is whole, broken or dotted. The word stands beside it, so the line never says it alone. */
const DASH: Record<LinkState, string | undefined> = { proven: undefined, supported: "6 4", unproven: "2 4" };

const [WIDTH, BOX, GAP] = [232, 44, 52];
const short = (text: string) => (text.length > 30 ? `${text.slice(0, 29)}…` : text);

/** The same steps as the list, as boxes and arrows. */
function Drawing({ steps, links }: { steps: Step[]; links: Joined[] }) {
  const height = steps.length * BOX + (steps.length - 1) * GAP + 2;
  return (
    <svg role="img" aria-label={`A drawing of the ${steps.length} steps, in the same order as the list.`} viewBox={`0 0 ${WIDTH} ${height}`} width={WIDTH} height={height} className="max-w-full shrink-0">
      {steps.map((step, index) => {
        const top = 1 + index * (BOX + GAP);
        const link = links[index];
        return (
          <g key={step.id}>
            <rect x={1} y={top} width={WIDTH - 2} height={BOX} rx={6} className="fill-panel stroke-rule" strokeWidth={1} />
            <text x={12} y={top + 18} className="fill-ink-2 font-mono text-[12px]">
              Step {index + 1}, {severityWord(step.severity).toLowerCase()}
            </text>
            <text x={12} y={top + 34} className="fill-ink text-[12px]">
              {short(step.title)}
            </text>
            {link ? (
              <>
                <line x1={24} y1={top + BOX} x2={24} y2={top + BOX + GAP - 7} className="stroke-ink-2" strokeWidth={1.5} strokeDasharray={DASH[link.state]} />
                <path d={`M 19 ${top + BOX + GAP - 8} L 24 ${top + BOX + GAP - 1} L 29 ${top + BOX + GAP - 8} Z`} className="fill-ink-2" />
                <text x={38} y={top + BOX + GAP / 2 + 4} className="fill-ink-2 text-[12px]">
                  {STATE_WORD[link.state]}
                </text>
              </>
            ) : null}
          </g>
        );
      })}
    </svg>
  );
}

/** One path: its steps with the evidence of each first, and the drawing beside them. */
export function AttackPath({ path, steps: all, number }: { path: Path<Joined>; steps: Step[]; number: number }) {
  const steps = path.steps.flatMap((id) => all.find((step) => step.id === id) ?? []);
  if (steps.length !== path.steps.length) return null;
  const rating = ratePath(path, (id) => all.find((step) => step.id === id)?.severity);
  const proven = path.links.filter((link) => link.state === "proven").length;
  return (
    <Panel>
      <PanelHeader
        title={`Path ${number}: ${steps.length} steps on ${steps[0]?.targetName ?? "the target"}`}
        note={
          rating
            ? `Rated ${severityWord(rating)}, by the findings that its ${proven === 1 ? "one proven link joins" : `${proven} proven links join`}. No finding's own severity was changed.`
            : "Not rated: no link of it is proven. No finding's own severity was changed."
        }
      />
      <div className="flex flex-wrap items-start gap-6 px-5 py-4">
        <ol className="flex min-w-0 flex-1 basis-96 flex-col gap-4">
          {steps.map((step, index) => {
            const link = path.links[index];
            // The observation that the sentence of the link is about: what this step gave, or for the last step what it used.
            const shown = link?.gave ?? path.links[index - 1]?.needed ?? null;
            return (
              <li key={step.id} className="flex min-w-0 flex-col gap-2">
                <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-1">
                  <p className="min-w-0 flex-1 basis-64 break-words text-ink">
                    <span className="font-mono text-[13px] text-ink-2">Step {index + 1}. </span>
                    <Link href={`/findings/${step.id}`} className="font-medium">
                      {step.title}
                    </Link>
                  </p>
                  <SeverityMark severity={step.severity} />
                </div>
                {shown ? null : <p className="font-mono text-[13px] break-all text-ink-2">{locationText(step.location)}</p>}
                {shown ? <EvidenceBlock evidence={shown.evidence} source={shown.ruleId} /> : null}
                <p className="text-[13px] text-ink-2">
                  {shown ? (shown.reader ? `Seen signed in as ${shown.reader}. ` : "Seen without signing in. ") : ""}
                  {step.verification === "verified" ? "The finding is verified." : step.verification === "refuted" ? "A second method did not find this finding again." : "The finding is not verified."} Status: {STATUS_WORD[step.status]}.
                </p>
                {link ? (
                  <p className="break-words border-l-2 border-rule pl-3 text-ink">
                    <span className="font-medium">Leads to step {index + 2}: {STATE_WORD[link.state].toLowerCase()}.</span> {link.about}
                    {link.test ? <span className="mt-1 block text-ink-2">{link.test}</span> : null}
                  </p>
                ) : null}
              </li>
            );
          })}
        </ol>
        <Drawing steps={steps} links={path.links} />
      </div>
    </Panel>
  );
}
