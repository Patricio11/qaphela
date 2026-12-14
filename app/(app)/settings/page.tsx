import { NotBuilt } from "@/components/shell/not-built";

export const metadata = { title: "Settings" };

export default function SettingsPage() {
  return <NotBuilt title="Settings" phase={1} what="Project profile, the repo paths Docker may mount, and the default scan profile." />;
}
