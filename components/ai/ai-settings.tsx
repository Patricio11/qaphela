"use client";

import { useRouter } from "next/navigation";
import { useState, useTransition } from "react";
import { removeAiKeyAction, saveAiAction, setAiEnabledAction, testAiAction } from "@/app/(app)/ai/actions";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { LocalTime } from "@/components/ui/local-time";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { Select } from "@/components/ui/select";
import { useToast } from "@/components/ui/toast";

export interface AiSettingsView {
  provider: string;
  model: string;
  enabled: boolean;
  hasKey: boolean;
  keySavedAt: string | null;
  providers: { value: string; label: string }[];
  /** The models of each provider, by its id. */
  models: Record<string, { value: string; label: string }[]>;
}

/** The AI layer: the provider, the model, the key and the switch. The key is typed in and never shown again. */
export function AiSettingsPanel({ settings }: { settings: AiSettingsView }) {
  const router = useRouter();
  const toast = useToast();
  const [pending, startTransition] = useTransition();
  const [provider, setProvider] = useState(settings.provider);
  const [model, setModel] = useState(settings.model);
  const [key, setKey] = useState("");
  const [tested, setTested] = useState<{ ok: boolean; note: string } | null>(null);

  // A key belongs to one provider: another one needs its own key.
  const keyOfThis = settings.hasKey && provider === settings.provider;
  const choose = (next: string) => {
    setProvider(next);
    setModel(next === settings.provider ? settings.model : (settings.models[next]?.[0]?.value ?? ""));
    setKey("");
    setTested(null);
  };

  const run = (work: () => Promise<{ ok: true } | { ok: false; error: string }>, failed: string, done?: () => void) =>
    startTransition(async () => {
      const result = await work();
      if (!result.ok) toast({ title: failed, detail: result.error, tone: "error" });
      else done?.();
      router.refresh();
    });

  return (
    <Panel aria-label="AI">
      <PanelHeader
        title="AI"
        note={settings.enabled ? "On. It is asked only when a person presses the button on a finding." : "Off. Nothing is sent to a model."}
        action={
          settings.hasKey ? (
            <Button variant={settings.enabled ? "secondary" : "primary"} aria-pressed={settings.enabled} disabled={pending} onClick={() => run(() => setAiEnabledAction(!settings.enabled), "The switch was not changed.")}>
              {settings.enabled ? "Switch the AI off" : "Switch the AI on"}
            </Button>
          ) : null
        }
      />
      <div className="flex flex-col gap-4 px-5 py-4">
        <ul className="flex list-disc flex-col gap-1 pl-5 text-ink-2">
          <li>The model is sent the stored words of one finding and its evidence, cleaned of secrets and personal data a second time. It is never sent a password, a session or a key.</li>
          <li>It gets no tool and cannot act. It cannot make a finding, and it cannot change a severity or a status.</li>
          <li>Every sentence it writes must name the evidence it rests on. An answer that does not is refused whole.</li>
          <li>What it writes is marked AI until a person has read it. Every request is in the audit log.</li>
        </ul>
        <div className="grid grid-cols-2 gap-4 max-md:grid-cols-1">
          <Select label="Provider" options={settings.providers} value={provider} onValueChange={choose} />
          <Select label="Model" options={settings.models[provider] ?? []} value={model} onValueChange={setModel} />
        </div>
        <Input
          label={keyOfThis ? "A new key (leave empty to keep the saved one)" : "Key"}
          type="password"
          autoComplete="off"
          spellCheck={false}
          mono
          value={key}
          // Dots only: nothing of the saved key, not even encrypted, is ever handed to the page.
          placeholder={keyOfThis ? "\u2022".repeat(32) : undefined}
          onChange={(event) => setKey(event.target.value)}
          hint={keyOfThis ? "A key is saved, encrypted. It is not shown again." : settings.hasKey ? "Saving a key here replaces the one that is saved, and switches the AI off." : "The key is encrypted before it is stored and is not shown again."}
        />
        {keyOfThis && settings.keySavedAt ? (
          <p className="text-[13px] text-ink-2">
            Key saved <LocalTime iso={settings.keySavedAt} />.
          </p>
        ) : null}
        <div className="flex flex-wrap gap-3">
          <Button
            variant="primary"
            disabled={pending || (key.trim() === "" && (!keyOfThis || model === settings.model))}
            onClick={() =>
              run(
                () => saveAiAction({ provider, model, ...(key.trim() ? { key: key.trim() } : {}) }),
                "Not saved.",
                () => {
                  setKey("");
                  setTested(null);
                  toast({ title: "Saved.", detail: key.trim() ? "The AI stays off until you switch it on." : undefined });
                },
              )
            }
          >
            Save
          </Button>
          {settings.hasKey ? (
            <>
              <Button
                disabled={pending}
                onClick={() =>
                  startTransition(async () => {
                    const result = await testAiAction();
                    setTested(result.ok ? result.value : { ok: false, note: result.error });
                  })
                }
              >
                {pending ? "Working" : "Test"}
              </Button>
              <Button variant="ghost" disabled={pending} onClick={() => run(() => removeAiKeyAction(), "The key was not removed.", () => setTested(null))}>
                Remove the key
              </Button>
            </>
          ) : null}
        </div>
        {tested ? (
          <p role="status" className={tested.ok ? "text-ink" : "text-sev-high"}>
            {tested.ok ? "It works. " : "It does not work. "}
            {tested.note}
          </p>
        ) : null}
      </div>
    </Panel>
  );
}
