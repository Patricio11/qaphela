"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useTransition } from "react";
import { reviewTargetAction, setGroupAction } from "@/app/(app)/ai/actions";
import { Button } from "@/components/ui/button";
import { LocalTime } from "@/components/ui/local-time";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { useToast } from "@/components/ui/toast";

export interface ReviewFinding {
  id: string;
  title: string;
  severity: string;
}

export interface AiReviewView {
  first: { finding: ReviewFinding; why: string }[];
  groups: { findings: ReviewFinding[]; why: string; accepted: boolean; index: number }[];
  shown: number;
  open: number;
  model: string;
  generatedAt: string;
}

const Named = ({ finding }: { finding: ReviewFinding }) => (
  <>
    <Link href={`/findings/${finding.id}`} className="font-medium">
      {finding.title}
    </Link>{" "}
    <span className="text-[13px] text-ink-3 capitalize">{finding.severity}</span>
  </>
);

/** What a model proposes to look at first, and which findings it reads as one. A person decides. */
export function AiReviewPanel({ targetId, review }: { targetId: string; review: AiReviewView | null }) {
  const router = useRouter();
  const toast = useToast();
  const [pending, startTransition] = useTransition();
  const run = (work: () => Promise<{ ok: true } | { ok: false; error: string }>, failed: string) =>
    startTransition(async () => {
      const result = await work();
      if (!result.ok) toast({ title: failed, detail: result.error, tone: "error" });
      router.refresh();
    });

  return (
    <Panel aria-label="AI review">
      <PanelHeader
        title="AI: what to look at first"
        note={review ? "Proposed by a model. No severity and no status is changed by it." : "Not asked. It is sent one line for each open finding: title, place and rating."}
        action={
          <Button disabled={pending} onClick={() => run(() => reviewTargetAction(targetId), "The AI gave nothing that could be kept.")}>
            {pending ? "Working" : review ? "Ask again" : "Ask the AI to sort"}
          </Button>
        }
      />
      {review ? (
        <div className="flex flex-col gap-4 px-5 py-4">
          <ol className="flex list-decimal flex-col gap-2 pl-5">
            {review.first.map((one) => (
              <li key={one.finding.id} className="break-words text-ink">
                <Named finding={one.finding} />
                <p className="text-[13px] text-ink-2">{one.why}</p>
              </li>
            ))}
          </ol>
          {review.groups.map((group) => (
            <div key={group.index} className="flex flex-col gap-2 border-t border-rule pt-3">
              <p className="break-words text-ink-2">{group.accepted ? "Shown as one. " : "Proposed as one. "}{group.why}</p>
              <ul className="flex list-disc flex-col gap-1 pl-5">
                {group.findings.map((finding) => (
                  <li key={finding.id} className="break-words text-ink">
                    <Named finding={finding} />
                  </li>
                ))}
              </ul>
              <div>
                <Button size="sm" disabled={pending} onClick={() => run(() => setGroupAction(targetId, group.index, !group.accepted), "Nothing was changed.")}>
                  {group.accepted ? "Take apart" : "Show as one"}
                </Button>
              </div>
            </div>
          ))}
          <p className="text-[13px] text-ink-2">
            {review.model}, <LocalTime iso={review.generatedAt} />. It was shown {review.shown} of {review.open} open findings.
          </p>
        </div>
      ) : null}
    </Panel>
  );
}
