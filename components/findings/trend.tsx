import { LocalTime } from "@/components/ui/local-time";
import { sayNotKept, trendShape } from "@/lib/findings/trend";
import { formatCount } from "@/lib/format";

export interface TrendScan {
  id: string;
  at: Date;
  profile: string | null;
  /** How many findings the scan saw. */
  seen: number;
  /** How many of them were rated High or Critical. */
  high: number;
  /** "then": kept by the scan when it ended. "today": worked out from how its findings are rated today. */
  asOf: "then" | "today";
}

const [WIDTH, HEIGHT, PAD] = [240, 64, 8];

/**
 * What the last scans of one target saw: a small line of counts, oldest on the left, with the same
 * numbers as a table under it. One series, so no legend. The line is in the ink of the text and carries
 * no severity colour: it says how many, not how bad.
 */
export function Trend({ target, scans }: { target: string; scans: TrendScan[] }) {
  const shape = trendShape(scans.map((scan) => scan.seen), WIDTH, HEIGHT, PAD);
  const last = shape.points.at(-1);
  const first = scans[0];
  const latest = scans.at(-1);
  if (!last || !first || !latest) return null;
  // A scan of another profile looks for other things, so its count is not to be read against the others.
  const other = (scan: TrendScan | undefined) => scan !== undefined && scan.profile !== latest.profile;
  const others = scans.filter(other).length;
  // A scan from before the counts were kept. Its numbers are not history, and the page says so.
  const today = scans.filter((scan) => scan.asOf === "today").length;
  return (
    <div className="flex max-w-md min-w-0 flex-col gap-1">
      <div className="flex items-end gap-3">
        <svg
          viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
          width={WIDTH}
          height={HEIGHT}
          role="img"
          aria-label={`Findings seen by the last ${scans.length} finished scan${scans.length === 1 ? "" : "s"} of ${target}: from ${first.seen} to ${latest.seen}.${others > 0 ? ` ${others} of them ${others === 1 ? "is" : "are"} of another profile than the last one.` : ""} The numbers are in the table under the drawing.`}
          className="max-w-full shrink text-ink-2"
        >
          <line x1={PAD} x2={WIDTH - PAD} y1={HEIGHT - PAD} y2={HEIGHT - PAD} stroke="var(--rule-strong)" strokeWidth="1" />
          {shape.points.length > 1 ? <polyline points={shape.line} fill="none" stroke="currentColor" strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" /> : null}
          {shape.points.map((point, index) => {
            const scan = scans[index];
            return (
              <g key={scan?.id ?? index}>
                {other(scan) ? <circle cx={point.x} cy={point.y} r="4" fill="var(--panel)" stroke="currentColor" strokeWidth="2" /> : <circle cx={point.x} cy={point.y} r="4" fill="currentColor" stroke="var(--panel)" strokeWidth="2" />}
                {/* A larger target than the mark, for the pointer. */}
                <circle cx={point.x} cy={point.y} r="10" fill="transparent">
                  <title>{`${scan?.at.toISOString().slice(0, 16).replace("T", " ")} UTC, ${scan?.profile ?? "scan"}: ${point.value} seen, ${scan?.high ?? 0} at High or above${scan?.asOf === "today" ? ", as rated today" : ""}`}</title>
                </circle>
              </g>
            );
          })}
        </svg>
        <p className="pb-1 font-mono text-[13px] font-medium whitespace-nowrap text-ink tabular-nums">{formatCount(latest.seen)} seen</p>
      </div>
      {others > 0 ? <p className="text-[13px] text-ink-2">A hollow point is a scan of another profile than the last one. It looked for other things.</p> : null}
      {today > 0 ? <p className="text-[13px] text-ink-2">{sayNotKept(today, scans.length)}</p> : null}
      <details className="text-[13px] text-ink-2">
        <summary className="cursor-pointer">The numbers</summary>
        <table className="mt-1 w-full max-w-md border-collapse text-left">
          <thead>
            <tr className="border-b border-rule">
              <th scope="col" className="py-1 pr-4 font-medium">Scan</th>
              <th scope="col" className="py-1 pr-4 font-medium">Profile</th>
              <th scope="col" className="py-1 pr-4 text-right font-medium">Findings seen</th>
              <th scope="col" className="py-1 text-right font-medium">High or above</th>
            </tr>
          </thead>
          <tbody>
            {scans.map((scan) => (
              <tr key={scan.id} className="border-b border-rule last:border-b-0">
                <td className="py-1 pr-4"><LocalTime iso={scan.at.toISOString()} /></td>
                <td className="py-1 pr-4">{scan.profile ?? ""}</td>
                <td className="py-1 pr-4 text-right font-mono tabular-nums">{formatCount(scan.seen)}{scan.asOf === "today" ? "*" : ""}</td>
                <td className="py-1 text-right font-mono tabular-nums">{formatCount(scan.high)}{scan.asOf === "today" ? "*" : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </details>
    </div>
  );
}
