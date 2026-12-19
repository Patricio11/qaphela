import { Panel, PanelHeader } from "@/components/ui/panel";
import { Table, Td, Th } from "@/components/ui/table";
import type { WriteOutcome, WriteRow } from "@/lib/engine/write-tests";
import type { RecoveryCheck, RecoveryFacts, RecoveryResult } from "@/scanner-images/egress-proxy/recovery-rules";

/** In the order a reader needs them: what got through, what a person has to judge, what is not known, what held. */
const OUTCOMES: WriteOutcome[] = ["broken", "ask", "unclear", "untested", "held"];
const WORD: Record<WriteOutcome, string> = { broken: "Got through", ask: "For you to judge", unclear: "Not known", untested: "Not tested", held: "Held" };
const ACTION: Record<WriteRow["action"], string> = { read: "Read", update: "Change", delete: "Delete", render: "Show in a browser" };

/** Who tried what with whose test record, and what the owner found afterwards. */
export function WriteResults({ rows }: { rows: WriteRow[] }) {
  const count = (outcome: WriteOutcome) => rows.filter((row) => row.outcome === outcome).length;
  const sorted = [...rows].sort((a, b) => OUTCOMES.indexOf(a.outcome) - OUTCOMES.indexOf(b.outcome));
  return (
    <Panel aria-label="Write tests">
      <PanelHeader
        title="Write tests"
        note={`Who else could read, change or delete a record that this scan made${rows.some((row) => row.action === "render") ? ", and whether a page shows its text as text" : ""}. ${count("broken")} got through, ${count("held")} held, ${count("ask")} for you to judge, ${count("unclear") + count("untested")} not known. The proof is always what the owner read back${rows.some((row) => row.action === "render") ? ", or for a page what a browser made of it" : ""}.`}
      />
      <Table>
        <thead>
          <tr>
            <Th>Result</Th>
            <Th>Attempt</Th>
            <Th>Tried as</Th>
            <Th>Record of</Th>
            <Th>What happened</Th>
          </tr>
        </thead>
        <tbody>
          {sorted.map((row) => (
            <tr key={`${row.recipe} ${row.action} ${row.request} ${row.as ?? ""}`}>
              <Td className={row.outcome === "broken" ? "font-medium whitespace-nowrap text-sev-high" : row.outcome === "held" ? "whitespace-nowrap" : "font-medium whitespace-nowrap"}>{WORD[row.outcome]}</Td>
              <Td className="min-w-48 py-2">
                {ACTION[row.action]} <span className="block font-mono text-[13px] break-all text-ink-2">{row.request}</span>
              </Td>
              <Td className="break-words">{row.as ?? "Signed out"}</Td>
              <Td className="break-words">{row.owner}</Td>
              <Td className="min-w-64 py-2 break-words text-ink-2">{row.detail}</Td>
            </tr>
          ))}
        </tbody>
      </Table>
    </Panel>
  );
}

const CHECK: Record<RecoveryCheck, string> = {
  "made-up": "A made-up token",
  reuse: "A used token",
  older: "An older token",
  sessions: "Open sessions after a reset",
  "link-host": "Where the link leads",
  answer: "Token in the answer",
  accounts: "Which accounts exist",
  "other-account": "A token for another account",
  lifetime: "How long a token lives",
  guessing: "A limit on wrong codes",
};
const FOUND: Record<RecoveryResult["outcome"], string> = { weak: "Weak", unknown: "Not known", sound: "Held" };

export function RecoveryResults({ facts }: { facts: RecoveryFacts }) {
  return (
    <Panel aria-label="Account recovery">
      <PanelHeader title="Account recovery" note="Tested with the throwaway account and the local mailbox. No token, password or message was kept." />
      {facts.notes.map((note) => (
        <p key={note} className="border-b border-rule px-5 py-3 text-ink last:border-b-0">
          {note}
        </p>
      ))}
      {facts.results.length > 0 ? (
        <Table>
          <thead>
            <tr>
              <Th>Result</Th>
              <Th>Check</Th>
              <Th>What happened</Th>
            </tr>
          </thead>
          <tbody>
            {facts.results.map((one) => (
              <tr key={one.check}>
                <Td className={one.outcome === "weak" ? "font-medium whitespace-nowrap text-sev-high" : one.outcome === "sound" ? "whitespace-nowrap" : "font-medium whitespace-nowrap"}>{FOUND[one.outcome]}</Td>
                <Td className="min-w-40">{CHECK[one.check]}</Td>
                <Td className="min-w-64 py-2 break-words text-ink-2">{one.detail}</Td>
              </tr>
            ))}
          </tbody>
        </Table>
      ) : null}
    </Panel>
  );
}
