"use client";

import { useRouter } from "next/navigation";
import { type FormEvent, useState, useTransition } from "react";
import { importTrafficAction, removeImportAction } from "@/app/(app)/targets/[id]/actions";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useToast } from "@/components/ui/toast";
import { formatCount } from "@/lib/format";
import { MAX_IMPORT_BYTES, MAX_IMPORT_REQUESTS } from "@/lib/traffic/import";

export function TrafficImportForm({ targetId }: { targetId: string }) {
  const router = useRouter();
  const toast = useToast();
  const [pending, startTransition] = useTransition();
  const [error, setError] = useState<string>();
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const file = data.get("file");
    // Checked here too, so a file that is too large is refused before it is sent.
    if (!(file instanceof File) || file.size === 0) return setError("Choose a file first.");
    if (file.size > MAX_IMPORT_BYTES) return setError(`The file is larger than ${MAX_IMPORT_BYTES / 1024 / 1024} MB. Export a shorter recording.`);
    startTransition(async () => {
      const result = await importTrafficAction(targetId, data);
      if (!result.ok) return setError(result.error);
      setError(undefined);
      form.reset();
      const { kept, offScope, duplicates, unreadable, truncated } = result.value;
      const left = [offScope > 0 ? `${formatCount(offScope)} outside the scope` : "", duplicates > 0 ? `${formatCount(duplicates)} repeated` : "", unreadable > 0 ? `${formatCount(unreadable)} unreadable` : ""].filter(Boolean);
      toast({
        title: `Imported ${formatCount(kept)} request${kept === 1 ? "" : "s"}.`,
        detail: `${left.length > 0 ? `Left out: ${left.join(", ")}. ` : ""}${truncated ? `Only the first ${formatCount(MAX_IMPORT_REQUESTS)} different requests were kept.` : ""}`.trim() || undefined,
      });
      router.refresh();
    });
  };
  return (
    <form onSubmit={submit} className="flex flex-wrap items-start gap-3" noValidate>
      <div className="min-w-0 flex-1 basis-72">
        <Input label="HAR file or saved Burp items" name="file" type="file" accept=".har,.xml,.json" error={error} className="py-[7px]" />
      </div>
      <Button type="submit" disabled={pending} className="mt-[25px] max-sm:mt-0">
        {pending ? "Importing" : "Import"}
      </Button>
    </form>
  );
}

export function RemoveImportButton({ targetId, id, fileName }: { targetId: string; id: string; fileName: string }) {
  const router = useRouter();
  const toast = useToast();
  const [pending, startTransition] = useTransition();
  return (
    <Button
      size="sm"
      variant="ghost"
      disabled={pending}
      aria-label={`Remove the import ${fileName}`}
      onClick={() =>
        startTransition(async () => {
          const result = await removeImportAction(targetId, id);
          if (result.ok) {
            toast({ title: `Removed ${fileName}.` });
            router.refresh();
          } else toast({ title: "The import was not removed.", detail: result.error, tone: "error" });
        })
      }
    >
      Remove
    </Button>
  );
}
