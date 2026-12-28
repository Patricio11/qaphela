import { ProjectDialog, UseProjectButton } from "@/components/projects/project-form";
import { Page, TopBar } from "@/components/shell/top-bar";
import { Button } from "@/components/ui/button";
import { Panel } from "@/components/ui/panel";
import { Table, Td, Th } from "@/components/ui/table";
import { getDb } from "@/db/client";
import { listProjects } from "@/db/queries";
import { formatCount } from "@/lib/format";
import { currentProject } from "@/lib/project";

export const metadata = { title: "Projects" };

export default async function ProjectsPage() {
  const [all, current] = await Promise.all([listProjects(getDb()), currentProject()]);
  return (
    <>
      <TopBar title="Projects">
        <ProjectDialog trigger={<Button variant="primary">New project</Button>} />
      </TopBar>
      <Page>
        {all.length === 0 ? (
          <Panel className="p-5">
            <p className="font-medium text-ink">No projects yet.</p>
            <p className="mt-1 text-ink-2">Create a project for the application you want to scan, then register its targets.</p>
          </Panel>
        ) : (
          <Panel>
            <Table>
              <thead>
                <tr>
                  <Th>Project</Th>
                  <Th>Stack</Th>
                  <Th>Repo path</Th>
                  <Th className="text-right">Targets</Th>
                  <Th>
                    <span className="sr-only">Actions</span>
                  </Th>
                </tr>
              </thead>
              <tbody>
                {all.map((project) => (
                  <tr key={project.id}>
                    <Td className="font-medium whitespace-nowrap">
                      {project.name}
                      {project.id === current?.id ? <span className="ml-2 font-normal text-ink-3">Current</span> : null}
                    </Td>
                    <Td className="whitespace-nowrap text-ink-2">{project.stack ?? "Not set"}</Td>
                    <Td className="font-mono text-[13px] text-ink-2">{project.repoPath ?? ""}</Td>
                    <Td className="text-right font-mono text-[13px] tabular-nums">{formatCount(project.targets)}</Td>
                    <Td>
                      <div className="flex justify-end gap-2">
                        {project.id === current?.id ? null : <UseProjectButton id={project.id} name={project.name} />}
                        <ProjectDialog
                          project={{ id: project.id, name: project.name, stack: project.stack ?? "", repoPath: project.repoPath ?? "", images: project.images?.join(", ") ?? "" }}
                          trigger={
                            <Button size="sm" aria-label={`Edit project ${project.name}`}>
                              Edit
                            </Button>
                          }
                        />
                      </div>
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          </Panel>
        )}
      </Page>
    </>
  );
}
