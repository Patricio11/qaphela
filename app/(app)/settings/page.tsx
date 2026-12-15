import { NotBuilt } from "@/components/shell/not-built";

export const metadata = { title: "Settings" };

export default function SettingsPage() {
  return <NotBuilt title="Settings" phase={14} what="The default scan profile, and the concurrency and time caps for scans. Projects and their repo paths are on the Projects screen." />;
}
