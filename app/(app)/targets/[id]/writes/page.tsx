import { eq } from "drizzle-orm";
import Link from "next/link";
import { notFound } from "next/navigation";
import { z } from "zod";
import { Page, TopBar } from "@/components/shell/top-bar";
import { RecoveryDialog, RemoveRecoveryButton } from "@/components/targets/recovery-check";
import { FindRecipes, RecipeDialog, RemoveRecipeButton } from "@/components/targets/write-recipes";
import { Button } from "@/components/ui/button";
import { LocalTime } from "@/components/ui/local-time";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { getDb } from "@/db/client";
import { scanIdentities, targets } from "@/db/schema";
import { inputOf } from "@/lib/writes/input";
import { disposableProblem, recoveryProblemOn } from "@/lib/writes/permission";
import { waitedMinutes } from "@/scanner-images/egress-proxy/recovery-rules";
import { recoveryRow } from "@/lib/writes/recovery";
import { EMPTY_RECOVERY, recoveryInputOf } from "@/lib/writes/recovery-input";
import { recipesOf } from "@/lib/writes/store";
import { MOST_WRITES, MOST_WRITES_EACH, NEVER, requestName } from "@/scanner-images/egress-proxy/recipes";

export const metadata = { title: "Write recipes" };

type Recipe = Awaited<ReturnType<typeof recipesOf>>[number];

function Requests({ recipe }: { recipe: Recipe["recipe"] }) {
  const { create, read, update, remove, lookups = [], ownerOnly, formToken } = recipe;
  const by = (idField: string | null | undefined) => (idField ? `, id in ${idField}` : "");
  const lines: [string, string | null][] = [
    ["Create", `${requestName("POST", create.path, create.query)}${create.file ? `, a ${create.file.kind} file in ${create.file.field}` : ""}`],
    ["Read back", `${requestName(read.post ? "POST" : "GET", read.path, read.post?.query)}${by(read.post?.idField)}`],
    ["Update", update ? `${requestName(update.method, update.path, update.query)}${by(update.idField)}` : null],
    ["Delete", remove ? `${requestName(remove.method, remove.path, remove.body?.query)}${by(remove.body?.idField)}` : null],
    ...lookups.map((one, n): [string, string] => [`Read ${n + 1}`, `${requestName("POST", one.path, one.query)}${by(one.idField)}`]),
    ...(formToken ? [["Form token", `${formToken.from.name} of ${formToken.page}, sent as ${formToken.to.name}`] as [string, string]] : []),
  ];
  return (
    <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-5 gap-y-1">
      {lines.map(([word, request]) => (
        <div key={word} className="contents">
          <dt className="text-ink-3">{word}</dt>
          <dd className={request ? "font-mono text-[13px] break-all" : "text-ink-2"}>{request ?? (word === "Delete" ? "None. A record it makes stays on the target." : "None")}</dd>
        </div>
      ))}
      <dt className="text-ink-3">Readers</dt>
      <dd>{ownerOnly ? "Only its owner may read it" : <span className="text-ink-2">Others may read it, or not sure</span>}</dd>
    </dl>
  );
}

export default async function WritesPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuid().safeParse(id).success) notFound();
  const db = getDb();
  const [target] = await db.select().from(targets).where(eq(targets.id, id)).limit(1);
  if (!target) notFound();
  const all = await recipesOf(db, target);
  const recipes = all.filter((row) => !row.manual);
  const manual = all.filter((row) => row.manual);
  const closed = disposableProblem(target);
  const [recovery, identities] = await Promise.all([
    recoveryRow(db, target.id),
    db.select({ id: scanIdentities.id, label: scanIdentities.label, kind: scanIdentities.kind, settings: scanIdentities.settings }).from(scanIdentities).where(eq(scanIdentities.targetId, target.id)).orderBy(scanIdentities.createdAt),
  ]);
  const signsIn = identities.filter((one) => (one.kind === "json" || one.kind === "form") && !one.settings.otpField);
  const recoveryProblem = recovery ? recoveryProblemOn(target, recovery.settings, identities.flatMap((one) => one.settings.username ?? [])) : null;

  return (
    <>
      <TopBar title={`Write recipes of ${target.name}`}>
        <Link href={`/targets/${target.id}`} className="font-medium whitespace-nowrap">
          Back to the target
        </Link>
      </TopBar>
      <Page>
        <Panel aria-label="About write tests">
          <div className="flex flex-col gap-2 px-5 py-4">
            <p className="text-ink">
              A write test makes a record of its own, then checks whether another account can read, change or delete it. A recipe says which requests do that here. At most {MOST_WRITES_EACH} changes are sent for each recipe and {MOST_WRITES} in one scan, and only to
              records that the scan made. They are removed at the end, and the scan lists each of them.
            </p>
            <p className="text-ink-2">
              It needs an identity that is signed in, and a second one to compare with. One recipe takes about 10 changes with three identities. What does not fit is listed as not tested, and goes first in the next scan.
            </p>
            {closed ? (
              <p className="text-sev-high">
                {closed} Recipes can be collected here, but not confirmed. <Link href="/targets">Edit the target</Link> to change that.
              </p>
            ) : null}
          </div>
        </Panel>

        <Panel aria-label="Find recipes">
          <PanelHeader title="Find recipes" note="From traffic you imported on the target page, or from an OpenAPI specification in JSON. Nothing is sent. What is found is a guess, for you to check." />
          <div className="px-5 py-4">
            <FindRecipes targetId={target.id} />
          </div>
        </Panel>

        <Panel aria-label="Recipes">
          <PanelHeader title="Recipes" note="Only a confirmed recipe can ever be used. Changing the address, the scope or the disposable setting of the target takes every confirmation away." />
          {recipes.length === 0 ? (
            <p className="px-5 py-4 text-ink-2">None yet.</p>
          ) : (
            <ul>
              {recipes.map((row) => (
                <li key={row.id} className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3 border-b border-rule px-5 py-4 last:border-b-0">
                  <div className="min-w-0 flex-1 basis-72">
                    <h3 className="font-semibold break-words text-ink">{row.recipe.name}</h3>
                    <Requests recipe={row.recipe} />
                    <p className="mt-2 text-ink-2">
                      {row.confirmedAt ? (
                        <>
                          <span className="font-medium text-ink">Confirmed</span> <LocalTime iso={row.confirmedAt.toISOString()} />
                        </>
                      ) : row.problem ? (
                        <>
                          <span className="font-medium text-ink">Needs changes.</span> {row.problem}
                        </>
                      ) : (
                        <span className="font-medium text-ink">Not confirmed yet</span>
                      )}
                    </p>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <RemoveRecipeButton targetId={target.id} id={row.id} name={row.recipe.name} />
                    {closed ? null : (
                      <RecipeDialog
                        key={row.updatedAt.toISOString()}
                        targetId={target.id}
                        id={row.id}
                        initial={inputOf(row.recipe)}
                        trigger={
                          <Button size="sm" aria-label={`Check recipe ${row.recipe.name}`}>
                            {row.confirmedAt ? "Edit" : "Check and confirm"}
                          </Button>
                        }
                      />
                    )}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Panel>

        <Panel aria-label="Account recovery">
          <PanelHeader title="Account recovery" note="Resets the password of a throwaway account, and looks at what still works afterwards. Its messages go to a mailbox on this computer, never to a person." />
          <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3 px-5 py-4">
            <div className="min-w-0 flex-1 basis-72">
              {recovery ? (
                <>
                  <dl className="grid grid-cols-[auto_1fr] gap-x-5 gap-y-1">
                    <dt className="text-ink-3">Account</dt>
                    <dd className="font-mono text-[13px] break-all">{[recovery.settings.email, recovery.settings.second].filter(Boolean).join(", ")}</dd>
                    <dt className="text-ink-3">Lifetime</dt>
                    <dd>{recovery.settings.lifetimeMinutes ? `${recovery.settings.lifetimeMinutes} min${waitedMinutes(recovery.settings) === 0 ? ", tried by the first scan after that time" : ""}` : <span className="text-ink-2">Not tested</span>}</dd>
                    <dt className="text-ink-3">Mailbox</dt>
                    <dd className="font-mono text-[13px] break-all">{recovery.settings.mailbox}</dd>
                    <dt className="text-ink-3">Requests</dt>
                    <dd className="font-mono text-[13px] break-all">
                      POST {recovery.settings.request.path}, POST {recovery.settings.reset.path}
                    </dd>
                  </dl>
                  <p className="mt-2 text-ink-2">
                    {recoveryProblem ? (
                      <>
                        <span className="font-medium text-ink">Needs changes.</span> {recoveryProblem}
                      </>
                    ) : recovery.confirmedAt ? (
                      <>
                        <span className="font-medium text-ink">Confirmed</span> <LocalTime iso={recovery.confirmedAt.toISOString()} />
                      </>
                    ) : (
                      <span className="font-medium text-ink">Not confirmed</span>
                    )}
                  </p>
                </>
              ) : (
                <p className="text-ink-2">
                  Not set up.{" "}
                  {closed
                    ? "It is tested only on a disposable target."
                    : signsIn.length === 0
                      ? "Add an identity that signs in with a form or with JSON first, so Qaphela knows how an account signs in here."
                      : "It needs an account that can be thrown away, and an application that sends its mail to a local Mailpit."}
                </p>
              )}
            </div>
            <div className="flex flex-wrap gap-2">
              {recovery ? <RemoveRecoveryButton targetId={target.id} /> : null}
              {closed || signsIn.length === 0 ? null : (
                <RecoveryDialog
                  key={recovery?.updatedAt.toISOString() ?? "new"}
                  targetId={target.id}
                  identities={signsIn.map((one) => ({ value: one.id, label: one.label }))}
                  initial={recovery ? recoveryInputOf(recovery.settings, recovery.identityId) : { ...EMPTY_RECOVERY, identityId: signsIn[0]?.id ?? "" }}
                  trigger={
                    <Button size="sm" aria-label={recovery ? "Edit account recovery" : "Set up account recovery"}>
                      {recovery?.confirmedAt ? "Edit" : recovery ? "Check and confirm" : "Set up"}
                    </Button>
                  }
                />
              )}
            </div>
          </div>
        </Panel>

        {manual.length > 0 ? (
          <Panel aria-label="Needs manual testing">
            <PanelHeader title="Needs manual testing" note="Qaphela never sends these, on any target. They are about accounts, roles, passwords, payments or messages. Test them by hand." />
            <ul>
              {manual.map((row) => (
                <li key={row.id} className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3 border-b border-rule px-5 py-4 last:border-b-0">
                  <div className="min-w-0 flex-1 basis-72">
                    <p className="font-mono text-[13px] break-all">POST {row.recipe.create.path}</p>
                    <p className="mt-1 break-words text-ink-2">{row.problem?.slice(NEVER.length).trim().replace(/^the field/, "The field")}</p>
                  </div>
                  <RemoveRecipeButton targetId={target.id} id={row.id} name={row.recipe.name} />
                </li>
              ))}
            </ul>
          </Panel>
        ) : null}
      </Page>
    </>
  );
}
