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
import { type LookupInput, namedInBody, NO_TOKEN, NO_VIEW, NONE, RECIPE_CONFIRMATION, type RecipeInput } from "@/lib/writes/input";
import { MAX_SPEC_BYTES } from "@/lib/writes/limits";
import { MOST_LOOKUPS } from "@/scanner-images/egress-proxy/recipes";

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
  { value: "multipart", label: "Form with a file" },
  { value: "graphql", label: "GraphQL" },
];
const OTHER_TYPES = TYPES.slice(0, 2);
const FILES = [
  { value: "txt", label: "Text (.txt)" },
  { value: "png", label: "Picture (.png)" },
  { value: "pdf", label: "PDF (.pdf)" },
];
const RECORD_HINT = "{id} can be in the path or in the query string, such as /note?id={id}.";
const TOKEN_FROM = [
  { value: NO_TOKEN, label: "None" },
  { value: "input", label: "A hidden field of a page" },
  { value: "meta", label: "A meta tag of a page" },
  { value: "cookie", label: "A cookie" },
];
const TOKEN_TO = [
  { value: "field", label: "A field" },
  { value: "header", label: "A header" },
];
const QUERY_HINT = "One operation, with every value as a variable.";
const VARIABLES_HINT = "The variables as one JSON object. Write input.title for a value inside another.";
const ID_PLACES = [
  { value: "json", label: "A field of the answer" },
  { value: "location", label: "The Location header" },
];
const READS = ["GET", "POST"].map((value) => ({ value, label: value }));
const READERS = [
  { value: "no", label: "Others may read it, or not sure" },
  { value: "yes", label: "Only its owner" },
];
const ID_HINT = "The field of the body that names the record.";
const VIEWS = [
  { value: NO_VIEW, label: "Not tested" },
  { value: "read", label: "The address where it is read" },
  { value: "page", label: "Another page" },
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
  type TextName = Exclude<keyof RecipeInput, "lookups">;
  const setLookups = (lookups: LookupInput[]) => {
    setInput((before) => ({ ...before, lookups }));
    setConfirmed(false);
    setProblem(undefined);
  };
  const lookup = (n: number, name: keyof LookupInput) => ({
    name: `lookups.${n}.${name}`,
    value: input.lookups[n]?.[name] ?? "",
    onChange: (event: { target: { value: string } }) => setLookups(input.lookups.map((one, at) => (at === n ? { ...one, [name]: event.target.value } : one))),
    autoComplete: "off",
  });
  const set = (name: TextName) => (value: string) => {
    setInput((before) => ({ ...before, [name]: value }));
    setConfirmed(false);
    setProblem(undefined);
  };
  const field = (name: TextName) => ({ name, value: input[name], onChange: (event: { target: { value: string } }) => set(name)(event.target.value), error: errors[name], autoComplete: "off" });
  // Every GraphQL request goes to one address and is a POST, so neither is asked for again.
  const graphql = input.type === "graphql";
  const query = (name: TextName, what: string) => (graphql ? <Textarea label={`${what}: document`} mono rows={4} {...field(name)} hint={QUERY_HINT} /> : null);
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
          {query("createQuery", "Create")}
          <Textarea label="Create: fields" mono rows={5} {...field("createFields")} hint={graphql ? VARIABLES_HINT : "One JSON object. Use harmless values. Leave out fields that are not needed."} />
          {input.type === "multipart" ? (
            <>
              <Input label="File: field" mono {...field("fileField")} hint="The field that carries the file. Leave empty when the form is sent without one." />
              <Select label="File: kind" options={FILES} value={input.fileKind} onValueChange={set("fileKind")} hint="Qaphela makes a small harmless file. When the record is deleted, the application may still keep the file. Qaphela cannot see that." />
              <Select label="The other requests send their fields as" options={OTHER_TYPES} value={input.otherType} onValueChange={set("otherType")} />
            </>
          ) : null}
          <Input label="Field for the marker" mono {...field("markerField")} hint={input.type === "multipart" ? "A text field of the record, or the file's field when the record only shows the file's name." : "A text field of the record, with dots for a field inside another, such as note.title. Qaphela writes a random marker in it, and recognises the record by it."} />
          <Select label="Where the new record's id is" options={ID_PLACES} value={input.idPlace} onValueChange={set("idPlace")} />
          {input.idPlace === "json" ? <Input label="Id field" mono {...field("idField")} hint="With dots for a field inside another, such as data.id." /> : null}
          {graphql ? null : (
            <>
              <Select label="Read back with" options={READS} value={input.readMethod} onValueChange={set("readMethod")} />
              <Input label="Read back: address" mono {...field("readPath")} hint={`It has to answer with JSON. ${RECORD_HINT}`} />
            </>
          )}
          {query("readQuery", "Read back")}
          {graphql || input.readMethod === "POST" ? (
            <>
              <Textarea label="Read back: fields" mono rows={3} {...field("readFields")} hint="With an example of an id, written as the application writes it: 1 or &quot;1&quot;." />
              <Input label="Read back: id field" mono {...field("readIdField")} hint={ID_HINT} />
            </>
          ) : null}
          <Input label="Marker in the answer" mono {...field("readField")} hint="The field of that answer that holds the marker." />
          <Select label="Update" options={UPDATES} value={input.updateMethod} onValueChange={set("updateMethod")} />
          {input.updateMethod !== NONE ? (
            <>
              {graphql ? null : <Input label="Update: address" mono {...field("updatePath")} hint={RECORD_HINT} />}
              {query("updateQuery", "Update")}
              <Textarea label="Update: fields" mono rows={4} {...field("updateFields")} hint="The marker field has to be one of them." />
              {graphql || namedInBody(input.updatePath) ? <Input label="Update: id field" mono {...field("updateIdField")} hint={ID_HINT} /> : null}
            </>
          ) : null}
          <Select label="Delete" options={REMOVES} value={input.removeMethod} onValueChange={set("removeMethod")} hint={input.removeMethod === NONE ? "Without a delete, the records stay on the target and are listed as left behind." : undefined} />
          {input.removeMethod !== NONE && !graphql ? <Input label="Delete: address" mono {...field("removePath")} hint={RECORD_HINT} /> : null}
          {input.removeMethod !== NONE && (graphql || namedInBody(input.removePath)) ? (
            <>
              {query("removeQuery", "Delete")}
              <Textarea label="Delete: fields" mono rows={3} {...field("removeFields")} />
              <Input label="Delete: id field" mono {...field("removeIdField")} hint={ID_HINT} />
            </>
          ) : null}
          <Select label="Form token (CSRF)" options={TOKEN_FROM} value={input.tokenFrom} onValueChange={set("tokenFrom")} hint={input.tokenFrom === NO_TOKEN ? "Choose one when the application refuses a change without it." : "Qaphela fetches a new one before each request, as whoever sends it. It is never kept."} />
          {input.tokenFrom !== NO_TOKEN ? (
            <>
              <Input label="Form token: page" mono {...field("tokenPage")} hint="A page that everybody who is tested can open, such as a form." />
              <Input label="Form token: name there" mono {...field("tokenName")} hint="The name of the field, the meta tag or the cookie." />
              <Select label="Form token: sent in" options={TOKEN_TO} value={input.tokenTo} onValueChange={set("tokenTo")} />
              <Input label="Form token: name when sent" mono {...field("tokenAs")} hint="Such as _csrf or X-CSRF-Token." />
            </>
          ) : null}
          <Select
            label="Page that shows the text"
            options={VIEWS}
            value={input.view}
            onValueChange={set("view")}
            hint={input.view === NO_VIEW ? "Choose one to test whether a page shows the text of the marker's field as text, and not as HTML." : "Qaphela makes one more record, with a harmless mark for a browser in that field, and loads the page in a browser as its owner. The mark shows no dialog and sends nothing. The record is deleted again, so the recipe needs a delete."}
          />
          {input.view === "page" ? <Input label="Page: address" mono {...field("viewPath")} hint="A page that shows the record, such as /notes/{id}, or a list that holds it, such as /notes." /> : null}
          <Select
            label="Who may read such a record"
            options={READERS}
            value={input.ownerOnly}
            onValueChange={set("ownerOnly")}
            hint={input.ownerOnly === "yes" ? "Qaphela checks that nobody else can." : "Reading one is then not reported. Changing and deleting still are."}
          />
          {input.ownerOnly === "yes" ? (
            <fieldset className="flex flex-col gap-4">
              <legend className="mb-1.5 text-[12px] font-medium tracking-[0.04em] text-ink-3 uppercase">More reads by POST</legend>
              <p className="text-ink-2">Addresses that only read, such as a search. They may not change anything.</p>
              {input.lookups.map((_one, n) => (
                <div key={n} className="flex flex-col gap-4 rounded-panel border border-rule px-4 py-3">
                  {graphql ? <Textarea label={`Read ${n + 1}: document`} mono rows={4} {...lookup(n, "query")} hint={QUERY_HINT} /> : <Input label={`Read ${n + 1}: address`} mono {...lookup(n, "path")} />}
                  <Textarea label={`Read ${n + 1}: fields`} mono rows={3} {...lookup(n, "fields")} error={errors[`lookups.${n}`]} />
                  <Input label={`Read ${n + 1}: id field`} mono {...lookup(n, "idField")} hint="Leave empty for a list or a search." />
                  <Button size="sm" variant="ghost" className="self-start" onClick={() => setLookups(input.lookups.filter((_other, at) => at !== n))}>
                    Take out read {n + 1}
                  </Button>
                </div>
              ))}
              {input.lookups.length < MOST_LOOKUPS ? (
                <Button size="sm" className="self-start" onClick={() => setLookups([...input.lookups, { path: "", fields: "{}", idField: "", query: "" }])}>
                  Add a read
                </Button>
              ) : null}
            </fieldset>
          ) : null}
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
