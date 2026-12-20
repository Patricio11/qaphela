"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { type FormEvent, useTransition } from "react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { LABEL_WORD, type LabelKind } from "@/lib/engine/impact";
import { type Category, FINDING_STATUSES, SEVERITIES } from "@/lib/engine/types";
import { CATEGORY_WORD, FINDING_SORTS, type FindingFilters, STATUS_WORD } from "@/lib/findings/view";
import { severityWord } from "./severity";

const ANY = "any";

export interface FilterFacets {
  tools: string[];
  targets: { id: string; name: string }[];
  categories: Category[];
  /** The kinds of label that a person gave a route of this project. None: the filter by them is not shown. */
  labels?: LabelKind[];
}

/**
 * The explorer's filter bar. The filters live in the URL, so a filtered list can be bookmarked or
 * sent to someone, and the server does the filtering.
 */
export function FindingFilterBar({ filters, facets }: { filters: FindingFilters; facets: FilterFacets }) {
  const router = useRouter();
  const pathname = usePathname();
  const [pending, startTransition] = useTransition();
  const active = Object.entries(filters).some(([key, value]) => key !== "sort" && value);

  const go = (next: FindingFilters) => {
    const params = new URLSearchParams();
    for (const [key, value] of Object.entries(next)) if (value && value !== ANY) params.set(key, value);
    const query = params.toString();
    startTransition(() => router.replace(query ? `${pathname}?${query}` : pathname, { scroll: false }));
  };
  const set = (key: keyof FindingFilters) => (value: string) => go({ ...filters, [key]: value === ANY ? undefined : value });
  const search = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    go({ ...filters, q: String(new FormData(event.currentTarget).get("q") ?? "").trim() || undefined });
  };

  return (
    <div className="flex flex-col gap-3 border-b border-rule px-5 py-4" aria-busy={pending}>
      <form onSubmit={search} role="search" className="flex items-end gap-2">
        <div className="min-w-0 flex-1">
          <Input key={filters.q ?? ""} label="Search" name="q" defaultValue={filters.q ?? ""} placeholder="Title, description, URL or CWE" autoComplete="off" />
        </div>
        <Button type="submit">Search</Button>
      </form>
      <div className="grid grid-cols-6 gap-3 max-lg:grid-cols-3 max-sm:grid-cols-2">
        <Select
          label="Severity"
          value={filters.severity ?? ANY}
          onValueChange={set("severity")}
          options={[{ value: ANY, label: "Any" }, ...[...SEVERITIES].reverse().map((s) => ({ value: s, label: severityWord(s) }))]}
        />
        <Select
          label="Status"
          value={filters.status ?? ANY}
          onValueChange={set("status")}
          options={[{ value: ANY, label: "Any" }, { value: "open", label: "Open" }, ...FINDING_STATUSES.map((s) => ({ value: s, label: STATUS_WORD[s] }))]}
        />
        <Select
          label="Category"
          value={filters.category ?? ANY}
          onValueChange={set("category")}
          options={[{ value: ANY, label: "Any" }, ...facets.categories.map((c) => ({ value: c, label: CATEGORY_WORD[c] })).sort((a, b) => a.label.localeCompare(b.label))]}
        />
        <Select label="Tool" value={filters.tool ?? ANY} onValueChange={set("tool")} options={[{ value: ANY, label: "Any" }, ...facets.tools.map((t) => ({ value: t, label: t }))]} />
        <Select
          label="Target"
          value={filters.targetId ?? ANY}
          onValueChange={set("targetId")}
          options={[{ value: ANY, label: "Any" }, ...facets.targets.map((t) => ({ value: t.id, label: t.name }))]}
        />
        {facets.labels && facets.labels.length > 0 ? (
          <Select
            label="Reaches"
            value={filters.label ?? ANY}
            onValueChange={set("label")}
            options={[{ value: ANY, label: "Any or nothing" }, { value: "any", label: "A labelled route" }, ...facets.labels.map((kind) => ({ value: kind, label: LABEL_WORD[kind] }))]}
          />
        ) : null}
        <Select label="Sort" value={filters.sort ?? "severity"} onValueChange={set("sort")} options={FINDING_SORTS.map((s) => ({ value: s.value, label: s.label }))} />
      </div>
      {active ? (
        <p>
          <Link href={pathname} className="font-medium">
            Clear filters
          </Link>
        </p>
      ) : null}
    </div>
  );
}
