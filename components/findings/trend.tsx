import { LocalTime } from "@/components/ui/local-time";
import { trendShape } from "@/lib/findings/trend";
import { formatCount } from "@/lib/format";

export interface TrendScan {
  id: string;
  at: Date;
  profile: string | null;
  /** How many findings the scan saw. */
  seen: number;
  /** How many of them are rated High or Critical today. */
  high: number;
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
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <div className="flex items-end gap-3">
        <svg
          viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
          width={WIDTH}
          height={HEIGHT}
          role="img"
          aria-label={`Findings seen by the last ${scans.length} finished scan${scans.length === 1 ? "" : "s"} of ${target}: from ${first.seen} to ${latest.seen}. The numbers are in the table under the drawing.`}
          className="max-w-full shrink text-ink-2"
        >
          <line x1={PAD} x2={WIDTH - PAD} y1={HEIGHT - PAD} y2={HEIGHT - PAD} stroke="var(--rule-strong)" strokeWidth="1" />
          {shape.points.length > 1 ? <polyline points={shape.line} fill="none" stroke="currentColor" strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" /> : null}
          {shape.points.map((point, index) => {
            const scan = scans[index];
            return (
              <g key={scan?.id ?? index}>
                <circle cx={point.x} cy={point.y} r="4" fill="currentColor" stroke="var(--panel)" strokeWidth="2" />
                {/* A larger target than the mark, for the pointer. */}
                <circle cx={point.x} cy={point.y} r="10" fill="transparent">
                  <title>{`${scan?.at.toISOString().slice(0, 16).replace("T", " ")} UTC, ${scan?.profile ?? "scan"}: ${point.value} seen, ${scan?.high ?? 0} at High or above`}</title>
                </circle>
              </g>
            );
          })}
        </svg>
        <p className="pb-1 font-mono text-[13px] font-medium whitespace-nowrap text-ink tabular-nums">{formatCount(latest.seen)} seen</p>
      </div>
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
                <td className="py-1 pr-4 text-right font-mono tabular-nums">{formatCount(scan.seen)}</td>
                <td className="py-1 text-right font-mono tabular-nums">{formatCount(scan.high)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </details>
    </div>
  );
}
