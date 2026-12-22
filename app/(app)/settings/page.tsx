import { Page, TopBar } from "@/components/shell/top-bar";
import { RequireOwnershipSwitch } from "@/components/targets/ownership";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { getDb } from "@/db/client";
import { ownershipRequired } from "@/lib/ownership/check";
import { PROOF_PATH } from "@/lib/ownership/proof";

export const metadata = { title: "Settings" };
export const dynamic = "force-dynamic";

export default async function SettingsPage() {
  const required = await ownershipRequired(getDb());
  return (
    <>
      <TopBar title="Settings" />
      <Page>
        <Panel aria-label="Proof of ownership">
          <PanelHeader
            title="Proof of ownership"
            note="For the platform admin. When it is on, no target is scanned before it is proven to belong to whoever registered it, and the proof is asked for again before every scan."
            action={<RequireOwnershipSwitch on={required} />}
          />
          <div className="space-y-2 px-5 py-4 text-ink-2">
            <p>
              <span className={required ? "font-medium text-ink" : "font-medium text-sev-high"}>{required ? "On." : "Off."}</span>{" "}
              {required
                ? "A scan or a retest of a target that is not proven is refused, and says why."
                : "Registering a target is the authorisation, as while the platform is being built and tested. Turn it on before people outside the team use it."}
            </p>
            <p>
              One of two is enough, and the page of each target shows its own line: a text file at <span className="font-mono text-[13px]">{PROOF_PATH}</span>, or a TXT record of the name of the target.
            </p>
            <p>Never asked of this computer itself (localhost, or a name that its hosts file gives to it), nor of a Docker container that is named for a target. Changing this switch is written to the audit log.</p>
          </div>
        </Panel>
        <Panel className="p-5">
          <p className="font-medium text-ink">Not built yet.</p>
          <p className="mt-1 text-ink-2">The default scan profile, and the concurrency and time caps for scans. They arrive in Phase 14 of the roadmap. Projects and their repo paths are on the Projects screen.</p>
        </Panel>
      </Page>
    </>
  );
}
