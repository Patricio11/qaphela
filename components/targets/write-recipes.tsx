"use client";

import { useRouter } from "next/navigation";
import { type FormEvent, type ReactNode, useState, useTransition } from "react";
import { confirmRecipeAction, findRecipesAction, removeRecipeAction, uploadSpecAction } from "@/app/(app)/targets/[id]/writes/actions";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useToast } from "@/components/ui/toast";
import { NONE, RECIPE_CONFIRMATION, type RecipeInput } from "@/lib/writes/input";
import { MAX_SPEC_BYTES } from "@/lib/writes/limits";

export function FindRecipes({ targetId }: { targetId: string }) {
  const router = useRouter();
  const toast = useToast();
  const [pending, startTransition] = useTransition();
  const [error, setError] = useState<string>();
  const told = (result: Awaited<ReturnType<typeof findRecipesAction>>, nothing: string) => {
    if (!result.ok) return false;
    const { added, known } = result.value;
    toast({
      title: added > 0 ? `Found ${added} recipe${added === 1 ? "" : "s"}.` : "Nothing new was found.",
      detail: added > 0 ? "Check each one before you confirm it." : known > 0 ? `${known} of them ${known === 1 ? "is" : "are"} listed already.` : nothing,
    });
    router.refresh();
    return true;
  };
  const upload = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const file = data.get("file");
    if (!(file instanceof File) || file.size === 0) return setError("Choose a file first.");
    if (file.size > MAX_SPEC_BYTES) return setError(`The file is larger than ${MAX_SPEC_BYTES / 1024 / 1024} MB.`);
    startTransition(async () => {
      const result = await uploadSpecAction(targetId, data);
      if (!result.ok) return setError(result.error);
      setError(undefined);
      form.reset();
      told(result, "The specification has no address that makes a record and takes fields.");
    });
  };
  const find = () =>
    startTransition(async () => {
      const result = await findRecipesAction(targetId);
      if (!told(result, "Import a recording in which you make, change and delete a record.") && !result.ok) toast({ title: "Nothing was found.", detail: result.error, tone: "error" });
    });
  return (
    <div className="flex flex-col items-start gap-4">
      <Button onClick={find} disabled={pending}>
        Find in recorded traffic
      </Button>
      <form onSubmit={upload} className="flex w-full flex-wrap items-start gap-3" noValidate>
        <div className="min-w-0 flex-1 basis-72">
          <Input label="OpenAPI file (JSON)" name="file" type="file" accept=".json" error={error} className="py-[7px]" />
        </div>
        <Button type="submit" disabled={pending} className="mt-[25px] max-sm:mt-0">
          Read file
        </Button>
      </form>
    </div>
  );
}

const TYPES = [
  { value: "json", label: "JSON" },
  { value: "form", label: "Form" },
];
const ID_PLACES = [
  { value: "json", label: "A field of the answer" },
  { value: "location", label: "The Location header" },
];
const UPDATES = [NONE, "PATCH", "PUT", "POST"].map((value) => ({ value, label: value === NONE ? "No update" : value }));
const REMOVES = [NONE, "DELETE", "POST"].map((value) => ({ value, label: value === NONE ? "No delete" : value }));

export function RecipeDialog({ targetId, id, initial, trigger }: { targetId: string; id: string; initial: RecipeInput; trigger: ReactNode }) {
  const router = useRouter();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [pending, startTransition] = useTransition();
  const [input, setInput] = useState(initial);
  // Never pre-ticked: whatever was changed has to be confirmed again.
  const [confirmed, setConfirmed] = useState(false);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [problem, setProblem] = useState<string>();
  const set = (name: keyof RecipeInput) => (value: string) => {
    setInput((before) => ({ ...before, [name]: value }));
    setConfirmed(false);
    setProblem(undefined);
  };
  const field = (name: keyof RecipeInput) => ({ name, value: input[name], onChange: (event: { target: { value: string } }) => set(name)(event.target.value), error: errors[name], autoComplete: "off" });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    startTransition(async () => {
      const result = await confirmRecipeAction(targetId, id, input, confirmed);
      if (result.ok) {
        setErrors({});
        setProblem(undefined);
        setOpen(false);
        toast({ title: "Recipe confirmed." });
        router.refresh();
      } else {
        setErrors(result.fieldErrors ?? {});
        setProblem(result.fieldErrors ? undefined : result.error);
      }
    });
  };
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>{trigger}</DialogTrigger>
      <DialogContent title="Check this recipe" description="These are the only requests Qaphela may send to change something here. {id} stands for the record that was made.">
        <form onSubmit={submit} className="flex flex-col gap-4" noValidate>
          <Input label="Name" {...field("name")} />
          <Select label="Fields are sent as" options={TYPES} value={input.type} onValueChange={set("type")} />
          <Input label="Create: POST to" mono {...field("createPath")} />
          <Textarea label="Create: fields" mono rows={5} {...field("createFields")} hint="One JSON object. Use harmless values. Leave out fields that are not needed." />
          <Input label="Field for the marker" mono {...field("markerField")} hint="A text field of the record. Qaphela writes a random marker in it, and recognises the record by it." />
          <Select label="Where the new record's id is" options={ID_PLACES} value={input.idPlace} onValueChange={set("idPlace")} />
          {input.idPlace === "json" ? <Input label="Id field" mono {...field("idField")} hint="With dots for a field inside another, such as data.id." /> : null}
          <Input label="Read back: GET" mono {...field("readPath")} hint="It has to answer with JSON." />
          <Input label="Marker in the answer" mono {...field("readField")} hint="The field of that answer that holds the marker." />
          <Select label="Update" options={UPDATES} value={input.updateMethod} onValueChange={set("updateMethod")} />
          {input.updateMethod !== NONE ? (
            <>
              <Input label="Update: address" mono {...field("updatePath")} />
              <Textarea label="Update: fields" mono rows={4} {...field("updateFields")} hint="The marker field has to be one of them." />
            </>
          ) : null}
          <Select label="Delete" options={REMOVES} value={input.removeMethod} onValueChange={set("removeMethod")} hint={input.removeMethod === NONE ? "Without a delete, the records stay on the target and are listed as left behind." : undefined} />
          {input.removeMethod !== NONE ? <Input label="Delete: address" mono {...field("removePath")} /> : null}
          <div className="flex flex-col gap-3 rounded-panel border border-sev-medium bg-sev-medium-soft px-4 py-3">
            <p className="text-ink">Qaphela cannot know what the application does with a request. An address that replaces an existing record instead of making a new one must not be confirmed.</p>
            <Checkbox label={RECIPE_CONFIRMATION} checked={confirmed} onCheckedChange={setConfirmed} error={errors.confirmed} />
          </div>
          {problem ? (
            <p role="alert" className="break-words text-sev-high">
              {problem}
            </p>
          ) : null}
          <div className="flex justify-end gap-2">
            <Button onClick={() => setOpen(false)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={pending}>
              Confirm recipe
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function RemoveRecipeButton({ targetId, id, name }: { targetId: string; id: string; name: string }) {
  const router = useRouter();
  const toast = useToast();
  const [pending, startTransition] = useTransition();
  return (
    <Button
      size="sm"
      variant="ghost"
      disabled={pending}
      aria-label={`Remove recipe ${name}`}
      onClick={() =>
        startTransition(async () => {
          const result = await removeRecipeAction(targetId, id);
          if (result.ok) {
            toast({ title: "Recipe removed." });
            router.refresh();
          } else toast({ title: "The recipe was not removed.", detail: result.error, tone: "error" });
        })
      }
    >
      Remove
    </Button>
  );
}
