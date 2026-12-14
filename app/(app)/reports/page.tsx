import { NotBuilt } from "@/components/shell/not-built";

export const metadata = { title: "Reports" };

export default function ReportsPage() {
  return <NotBuilt title="Reports" phase={9} what="Scan reports and the JSON, SARIF and CSV exports." />;
}
