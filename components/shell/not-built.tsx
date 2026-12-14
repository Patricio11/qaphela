import { Panel } from "@/components/ui/panel";
import { Page, TopBar } from "./top-bar";

/** House rule: never ship a decorative control. A screen that is not wired says so, and says when it will be. */
export function NotBuilt({ title, phase, what }: { title: string; phase: number; what: string }) {
  return (
    <>
      <TopBar title={title} />
      <Page>
        <Panel className="p-5">
          <p className="font-medium text-ink">Not built yet.</p>
          <p className="mt-1 text-ink-2">
            {what} It arrives in Phase {phase} of the roadmap.
          </p>
        </Panel>
      </Page>
    </>
  );
}
