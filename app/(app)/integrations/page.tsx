import { Page, TopBar } from "@/components/shell/top-bar";
import { type EngineView, ImagesPanel } from "@/components/system/images-panel";
import { SelfTestPanel } from "@/components/system/selftest-panel";
import { Panel } from "@/components/ui/panel";
import { getDb } from "@/db/client";
import { latestSelfTest, scanProgress } from "@/db/queries";
import { dockerHealth } from "@/lib/docker/client";
import { toScanProgress } from "@/lib/scan/progress";

export const metadata = { title: "Integrations" };

export default async function IntegrationsPage() {
  const db = getDb();
  const [health, latest] = await Promise.all([dockerHealth(), latestSelfTest(db)]);
  const rows = latest ? await scanProgress(db, latest.id, 0) : null;
  const engine: EngineView = health.engine.reachable
    ? { reachable: true, version: health.engine.version, os: health.engine.os, error: null }
    : { reachable: false, version: null, os: null, error: health.engine.error };

  return (
    <>
      <TopBar title="Integrations" />
      <Page>
        <ImagesPanel engine={engine} images={health.images} />
        <SelfTestPanel initial={rows ? toScanProgress(rows) : null} />
        <Panel className="p-5">
          <p className="font-medium text-ink">AI: not built yet.</p>
          <p className="mt-1 text-ink-2">The model, the key and the Test button arrive in Phase 7 of the roadmap.</p>
        </Panel>
      </Page>
    </>
  );
}
