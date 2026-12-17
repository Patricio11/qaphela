import { visitorGuardReason } from "@/scanner-images/egress-proxy/identity";

/**
 * The addresses that a nuclei template asks for, read from its text. Two forms are known: a `path`
 * entry, and the first line of a raw request. Where a value is filled in when the template runs, the name
 * of the value stays in the address.
 */
export function addressesOf(template: string): string[] {
  const found: string[] = [];
  for (const line of template.split(/\r?\n/)) {
    const raw = /^\s+(?:- )?(?:GET|HEAD|OPTIONS|POST) ((?:\/|\{\{|https?:).*?)(?: HTTP\/[\d.]+)?\s*$/.exec(line)?.[1];
    const entry = /^\s+- (["']?)(\{\{(?:BaseURL|RootURL)\}\}.*?|(?:https?|\{\{Scheme\}\}):\/\/\{\{Hostname\}\}.*?)\1\s*$/.exec(line)?.[2];
    const address = (raw ?? entry)?.replace(/^(?:(?:https?|\{\{Scheme\}\}):\/\/)?\{\{(?:BaseURL|RootURL|Hostname)\}\}/, "");
    if (address !== undefined) found.push(address.startsWith("/") ? address : `/${address}`);
  }
  return found;
}

/** The ones that the guard refuses. */
export const heldRequests = (template: string): string[] => addressesOf(template).filter((address) => visitorGuardReason(address) !== null);
