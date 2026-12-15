import { cn } from "@/lib/cn";
import type { SiteMapNode } from "@/lib/engine/sitemap";
import type { SiteMapEntry, SiteMapKind } from "@/lib/engine/types";
import { formatCount } from "@/lib/format";

const KIND_WORD: Record<SiteMapKind, string> = { page: "page", api: "API", form: "form", script: "script", asset: "asset", other: "other" };

function Count({ n, label }: { n: number; label: string }) {
  return (
    <span className="whitespace-nowrap text-ink-2">
      <span className="font-mono text-[13px] font-medium text-ink tabular-nums">{formatCount(n)}</span> {label}
    </span>
  );
}

function EntryRow({ entry }: { entry: SiteMapEntry }) {
  const url = new URL(entry.url);
  return (
    <li className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5 py-1 pl-6">
      <span className="font-mono text-[13px] break-all text-ink">
        <span className="text-ink-2">{entry.method}</span> {url.pathname}
        {url.search}
      </span>
      <span className="min-w-0 text-[13px] break-words text-ink-2">
        {KIND_WORD[entry.kind]}
        {entry.statusCode !== null ? `, ${entry.statusCode}` : ", not requested"}
        {entry.params.length > 0 ? `, parameters: ${entry.params.join(", ")}` : ""}
        {`, from ${entry.source}`}
        {entry.identity ? `, as ${entry.identity}` : ""}
      </span>
    </li>
  );
}

function Node({ node, depth }: { node: SiteMapNode; depth: number }) {
  const label = depth === 0 ? node.name : `/${node.name}`;
  const leaf = node.children.length === 0 && node.entries.length <= 1;
  const summary = (
    <span className="inline-flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
      <span className={cn("font-mono text-[13px] break-all", depth === 0 ? "font-medium text-ink" : "text-ink")}>{label}</span>
      <Count n={node.total} label={node.total === 1 ? "URL" : "URLs"} />
      {node.findings > 0 ? <Count n={node.findings} label={node.findings === 1 ? "finding" : "findings"} /> : null}
    </span>
  );
  if (leaf) {
    const only = node.entries[0];
    return (
      <li className="py-1 pl-[22px]">
        {summary}
        {only ? (
          <span className="ml-3 text-[13px] text-ink-2">
            {only.method}, {KIND_WORD[only.kind]}
            {only.statusCode !== null ? `, ${only.statusCode}` : ", not requested"}
            {only.params.length > 0 ? `, parameters: ${only.params.join(", ")}` : ""}
            {only.identity ? `, as ${only.identity}` : ""}
          </span>
        ) : null}
      </li>
    );
  }
  return (
    <li>
      {/* Open to two levels by default, so a first look shows the shape without a wall of rows. */}
      <details open={depth < 2}>
        <summary className="flex cursor-pointer list-none items-baseline gap-2 rounded-mark py-1 hover:bg-panel-2 [&::-webkit-details-marker]:hidden">
          <span aria-hidden="true" className="inline-block w-3.5 shrink-0 font-mono text-[13px] text-ink-3 [details[open]>summary>&]:rotate-90">
            &gt;
          </span>
          {summary}
        </summary>
        <ul className="ml-[7px] border-l border-rule pl-3">
          {node.entries.map((entry) => (
            <EntryRow key={`${entry.method} ${entry.url}`} entry={entry} />
          ))}
          {node.children.map((child) => (
            <Node key={child.path} node={child} depth={depth + 1} />
          ))}
        </ul>
      </details>
    </li>
  );
}

/**
 * DESIGN.md section 6, the site map panel: what the scan actually looked at, as a tree of paths
 * with the number of URLs and findings under each. It is why an empty result can be trusted.
 */
export function SiteMap({ roots }: { roots: SiteMapNode[] }) {
  return (
    <ul className="px-5 py-3">
      {roots.map((root) => (
        <Node key={root.name} node={root} depth={0} />
      ))}
    </ul>
  );
}
