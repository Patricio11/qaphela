"use client";

import { useRouter } from "next/navigation";
import { type FormEvent, type ReactNode, useState, useTransition } from "react";
import { type ProjectInput, saveProjectAction, switchProjectAction } from "@/app/(app)/projects/actions";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useToast } from "@/components/ui/toast";

const STACK_OPTIONS = [
  { value: "none", label: "Not set" },
  { value: "Next.js", label: "Next.js" },
  { value: "Laravel", label: "Laravel" },
  { value: "Yii", label: "Yii" },
  { value: "Other", label: "Other" },
];

export function ProjectDialog({ project, trigger }: { project?: ProjectInput; trigger: ReactNode }) {
  const router = useRouter();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [pending, startTransition] = useTransition();
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [stack, setStack] = useState(project?.stack || "none");

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    startTransition(async () => {
      const result = await saveProjectAction({
        id: project?.id,
        name: String(form.get("name") ?? ""),
        stack: stack === "none" ? "" : stack,
        repoPath: String(form.get("repoPath") ?? ""),
        images: String(form.get("images") ?? ""),
      });
      if (result.ok) {
        setErrors({});
        setOpen(false);
        toast({ title: project ? "Project saved." : "Project created." });
        router.refresh();
      } else {
        setErrors(result.fieldErrors ?? {});
        if (!result.fieldErrors) toast({ title: "The project was not saved.", detail: result.error, tone: "error" });
      }
    });
  };

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>{trigger}</DialogTrigger>
      <DialogContent title={project ? "Edit project" : "New project"} description="A project groups the targets of one application.">
        <form onSubmit={submit} className="flex flex-col gap-4" noValidate>
          <Input label="Name" name="name" defaultValue={project?.name} error={errors.name} autoComplete="off" required />
          <Select label="Stack" options={STACK_OPTIONS} value={stack} onValueChange={setStack} error={errors.stack} hint="Used from Phase 6 to pick the framework checks." />
          <Input
            label="Repo path (optional)"
            name="repoPath"
            mono
            defaultValue={project?.repoPath}
            error={errors.repoPath}
            hint="A folder on this machine. A scan mounts it read-only and reads it. It applies to every target of the project."
            autoComplete="off"
          />
          <Input
            label="Container images (optional)"
            name="images"
            mono
            defaultValue={project?.images}
            error={errors.images}
            hint="Images of the application that are on this machine, separated by commas. A scan checks their packages. Nothing is pulled."
            autoComplete="off"
          />
          <div className="flex justify-end gap-2">
            <Button onClick={() => setOpen(false)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={pending}>
              {project ? "Save project" : "Create project"}
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function UseProjectButton({ id, name }: { id: string; name: string }) {
  const router = useRouter();
  const toast = useToast();
  const [pending, startTransition] = useTransition();
  return (
    <Button
      size="sm"
      disabled={pending}
      aria-label={`Switch to project ${name}`}
      onClick={() =>
        startTransition(async () => {
          const result = await switchProjectAction(id);
          if (result.ok) router.refresh();
          else toast({ title: "Could not switch project.", detail: result.error, tone: "error" });
        })
      }
    >
      Switch to
    </Button>
  );
}
