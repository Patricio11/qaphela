import { AiSettingsPanel } from "@/components/ai/ai-settings";
import { Page, TopBar } from "@/components/shell/top-bar";
import { type EngineView, ImagesPanel } from "@/components/system/images-panel";
import { SelfTestPanel } from "@/components/system/selftest-panel";
import { getDb } from "@/db/client";
import { latestSelfTest, scanProgress } from "@/db/queries";
import { MODELS, PROVIDER_WORD, PROVIDERS } from "@/lib/ai/model";
import { aiSettings } from "@/lib/ai/settings";
import { dockerHealth } from "@/lib/docker/client";
import { toScanProgress } from "@/lib/scan/progress";

export const metadata = { title: "Integrations" };

export default async function IntegrationsPage() {
  const db = getDb();
  const [health, latest, ai] = await Promise.all([dockerHealth(), latestSelfTest(db), aiSettings(db)]);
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
        <AiSettingsPanel
          settings={{
            ...ai,
            providers: PROVIDERS.map((value) => ({ value, label: PROVIDER_WORD[value] })),
            models: Object.fromEntries(PROVIDERS.map((provider) => [provider, MODELS[provider].map((one) => ({ value: one.id, label: one.label }))])),
          }}
        />
      </Page>
    </>
  );
}
