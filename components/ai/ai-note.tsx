"use client";

import { useRouter } from "next/navigation";
import { useTransition } from "react";
import { explainFindingAction, markAiReadAction, removeAiNoteAction } from "@/app/(app)/ai/actions";
import { Button } from "@/components/ui/button";
import { LocalTime } from "@/components/ui/local-time";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { useToast } from "@/components/ui/toast";

export interface AiSentenceView {
  text: string;
  evidence: string[];
}

export interface AiNoteView {
  explained: AiSentenceView[];
  reproduce: AiSentenceView[];
  fix: AiSentenceView[];
  severity: { suggested: string; why: AiSentenceView[] } | null;
  reachability: { verdict: "reachable" | "cleaned" | "unclear"; why: AiSentenceView[] } | null;
  check: AiSentenceView[];
  patch: { diff: string; evidence: string[] } | null;
  patchLeft: boolean;
  /** What each evidence number is, in words: "E1" to "zap, rule 10038". */
  evidence: { id: string; word: string }[];
  model: string;
  generatedAt: string;
  readAt: string | null;
}

function Sentences({ title, lines }: { title: string; lines: AiSentenceView[] }) {
  if (lines.length === 0) return null;
  return (
    <div className="flex flex-col gap-1.5">
      <h3 className="text-[12px] font-medium tracking-[0.04em] text-ink-3 uppercase">{title}</h3>
      <ul className="flex flex-col gap-1.5">
        {lines.map((line, index) => (
          <li key={index} className="break-words whitespace-pre-line text-ink">
            {line.text} <span className="font-mono text-[12px] whitespace-nowrap text-ink-3">[{line.evidence.join(", ")}]</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

const REACH_WORD = { reachable: "It reads the code as reachable", cleaned: "It reads the value as cleaned before it gets there", unclear: "The lines do not show whether it is reachable" };

/**
 * What the AI wrote beside a finding, and the button that asks it. It is marked AI, and "not read yet"
 * until a person says they read it. Nothing here changes the finding.
 */
export function AiNotePanel({ findingId, on, note }: { findingId: string; on: boolean; note: AiNoteView | null }) {
  const router = useRouter();
  const toast = useToast();
  const [pending, startTransition] = useTransition();
  const run = (work: () => Promise<{ ok: true } | { ok: false; error: string }>, failed: string) =>
    startTransition(async () => {
      const result = await work();
      if (!result.ok) toast({ title: failed, detail: result.error, tone: "error" });
      router.refresh();
    });
  const ask = () => run(() => explainFindingAction(findingId), "The AI gave nothing that could be kept.");

  if (!note) {
    if (!on) return null;
    return (
      <Panel aria-label="AI">
        <PanelHeader title="AI" note="Not asked about this finding." />
        <div className="flex flex-col gap-3 px-5 py-4">
          <p className="text-ink-2">Asking sends the words of this finding and its evidence, cleaned of secrets and personal data, to the model. For a finding in the source, the lines around it are sent too, cleaned the same way. It can explain, say how to see it again and draft a fix. It cannot change the finding.</p>
          <div>
            <Button disabled={pending} onClick={ask}>
              {pending ? "Asking, this can take a minute" : "Ask the AI to explain"}
            </Button>
          </div>
        </div>
      </Panel>
    );
  }

  return (
    <Panel aria-label="AI">
      <PanelHeader
        title="AI"
        note={note.readAt ? "Written by a model. A person read it." : "Written by a model. Not read by a person yet."}
        action={<span className="rounded-panel border border-rule-strong px-2 py-0.5 font-mono text-[12px] text-ink-2">AI</span>}
      />
      <div className="flex flex-col gap-4 px-5 py-4">
        <Sentences title="What it is" lines={note.explained} />
        <Sentences title="How to see it again" lines={note.reproduce} />
        <Sentences title="A draft of a fix" lines={note.fix} />
        {note.patch ? (
          <div className="flex min-w-0 flex-col gap-1.5">
            <h3 className="text-[12px] font-medium tracking-[0.04em] text-ink-3 uppercase">A draft diff [{note.patch.evidence.join(", ")}]</h3>
            <pre className="overflow-x-auto rounded-panel border border-rule-strong p-3 font-mono text-[12px] text-ink">{note.patch.diff}</pre>
            <p className="text-[13px] text-ink-2">Not applied and not tested. Read it before using any of it.</p>
          </div>
        ) : null}
        {note.patchLeft ? <p className="text-[13px] text-ink-2">It also drafted a diff. The diff did not fit the lines of the source, so it was not kept.</p> : null}
        <Sentences title="How to find out whether it is real" lines={note.check} />
        {note.reachability ? (
          <div className="flex flex-col gap-1.5">
            <Sentences title={REACH_WORD[note.reachability.verdict]} lines={note.reachability.why} />
            <p className="text-[13px] text-ink-2">A suggestion from the lines around the finding. It confirms nothing and closes nothing.</p>
          </div>
        ) : null}
        {note.severity ? (
          <div className="flex flex-col gap-1.5">
            <Sentences title={`It suggests the severity ${note.severity.suggested}`} lines={note.severity.why} />
            <p className="text-[13px] text-ink-2">A suggestion only. The severity of the finding is not changed.</p>
          </div>
        ) : null}
        {note.evidence.length > 0 ? (
          <p className="text-[13px] break-words text-ink-2">
            F is the finding as stored. {note.evidence.map((item) => `${item.id} is ${item.word}`).join("; ")}.
          </p>
        ) : null}
        <p className="text-[13px] text-ink-2">
          {note.model}, <LocalTime iso={note.generatedAt} />.
        </p>
        <div className="flex flex-wrap gap-3">
          {note.readAt ? null : (
            <Button variant="primary" disabled={pending} onClick={() => run(() => markAiReadAction(findingId), "Not marked.")}>
              I have read this
            </Button>
          )}
          {on ? (
            <Button disabled={pending} onClick={ask}>
              {pending ? "Working" : "Ask again"}
            </Button>
          ) : null}
          <Button variant="ghost" disabled={pending} onClick={() => run(() => removeAiNoteAction(findingId), "Not removed.")}>
            Remove
          </Button>
        </div>
      </div>
    </Panel>
  );
}
