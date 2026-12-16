import { Panel, PanelHeader } from "@/components/ui/panel";
import { Table, Td, Th } from "@/components/ui/table";
import type { CanaryState, writeCanaries } from "@/db/schema";

const WORD: Record<CanaryState, string> = {
  planned: "Being made",
  created: "Still there",
  unknown: "Not known",
  not_made: "Not made",
  removed: "Removed",
  left: "Left behind",
};

/** Every record the scan made or tried to make, and what became of it. */
export function CanaryList({ canaries }: { canaries: (typeof writeCanaries.$inferSelect)[] }) {
  const removed = canaries.filter((one) => one.state === "removed").length;
  const there = canaries.filter((one) => one.state !== "removed" && one.state !== "not_made").length;
  return (
    <Panel aria-label="Test records">
      <PanelHeader title="Test records" note={`Records this scan made on the target, to change and delete them. ${removed} removed, ${there} not removed. Search the target for a marker to find its record.`} />
      <Table>
        <thead>
          <tr>
            <Th>State</Th>
            <Th>Record</Th>
            <Th>Marker</Th>
            <Th>Made as</Th>
            <Th>Note</Th>
          </tr>
        </thead>
        <tbody>
          {canaries.map((one) => (
            <tr key={one.id}>
              <Td className={one.state === "removed" || one.state === "not_made" ? "whitespace-nowrap" : "font-medium whitespace-nowrap text-sev-high"}>{WORD[one.state]}</Td>
              <Td className="min-w-40 font-mono text-[13px] break-all">{one.recordId ? one.recipe.read.path.replace("{id}", one.recordId) : one.recipe.create.path}</Td>
              <Td className="font-mono text-[13px] break-all">{one.marker}</Td>
              <Td className="break-words">{one.identityLabel}</Td>
              <Td className="min-w-40 break-words text-ink-2">{one.note}</Td>
            </tr>
          ))}
        </tbody>
      </Table>
    </Panel>
  );
}
