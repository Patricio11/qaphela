import { NotBuilt } from "@/components/shell/not-built";

export const metadata = { title: "Targets" };

export default function TargetsPage() {
  return <NotBuilt title="Targets" phase={1} what="The target registry: the base URL, the scope and the profile of each app you scan." />;
}
