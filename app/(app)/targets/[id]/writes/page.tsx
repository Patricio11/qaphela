import { eq } from "drizzle-orm";
import Link from "next/link";
import { notFound } from "next/navigation";
import { z } from "zod";
import { Page, TopBar } from "@/components/shell/top-bar";
import { FindRecipes, RecipeDialog, RemoveRecipeButton } from "@/components/targets/write-recipes";
import { Button } from "@/components/ui/button";
import { LocalTime } from "@/components/ui/local-time";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { getDb } from "@/db/client";
import { targets } from "@/db/schema";
import { inputOf } from "@/lib/writes/input";
import { disposableProblem } from "@/lib/writes/permission";
import { recipesOf } from "@/lib/writes/store";
import { MOST_WRITES, NEVER } from "@/scanner-images/egress-proxy/recipes";

export const metadata = { title: "Write recipes" };

type Recipe = Awaited<ReturnType<typeof recipesOf>>[number];

function Requests({ recipe }: { recipe: Recipe["recipe"] }) {
  const { create, read, update, remove } = recipe;
  const lines = [["Create", `POST ${create.path}`], ["Read back", `GET ${read.path}`], ["Update", update ? `${update.method} ${update.path}` : null], ["Delete", remove ? `${remove.method} ${remove.path}` : null]] as const;
  return (
    <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-5 gap-y-1">
      {lines.map(([word, request]) => (
        <div key={word} className="contents">
          <dt className="text-ink-3">{word}</dt>
          <dd className={request ? "font-mono text-[13px] break-all" : "text-ink-2"}>{request ?? (word === "Delete" ? "None. A record it makes stays on the target." : "None")}</dd>
        </div>
      ))}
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
              A write test makes a record of its own, then checks whether another account can change or delete it. A recipe says which requests do that here. At most {MOST_WRITES} changes are sent in one scan, and only to
              records that the scan made.
            </p>
            <p className="font-medium text-ink">The step that runs these recipes is not built yet. Until it is, a scan changes nothing, whatever you confirm here.</p>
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
