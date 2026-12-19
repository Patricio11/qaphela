import { RENDER_ATTRIBUTE, renderedAttribute, renderNumbers } from "@/scanner-images/egress-proxy/recipes";

/**
 * How a page shows the text of a record (ROADMAP.md, Phase 5, the verification stage). The record is one
 * that the scan made, and its text is `renderText`: the marker, and one element with a mark. A browser
 * loaded the page, and this reads what the browser made of it. Pure.
 *
 *   ran      the script of the mark ran: it multiplied the two numbers of this marker and wrote the product
 *            to the page. Only a script that ran can do that.
 *   blocked  the element is in the page as an element, with its script, and the script did not run.
 *            Something else stopped it. The text is not escaped, and nothing is proven.
 *   cleaned  the element is in the page as an element, and its script was taken out.
 *   text     the page shows the marker, and no element came of the text.
 *   absent   the page does not show the marker at all.
 *   none     the browser showed no page.
 */
export type Shown = "ran" | "blocked" | "cleaned" | "text" | "absent" | "none";

/** What a browser writes out as it stands, and not as text: there a "<" of the text is still a "<". */
const RAW_TEXT = /<(script|style|xmp|iframe|noembed|noframes|noscript|plaintext)\b[^>]*>[\s\S]*?<\/\1\s*>/gi;

/** `dom`: the page as the browser had it after its scripts ran, or null when it showed none. */
export function judgeRender(marker: string, dom: string | null): { shown: Shown; product: string } {
  const [a, b] = renderNumbers(marker);
  const product = String(a * b);
  if (dom === null || !/<html[\s>]/i.test(dom)) return { shown: "none", product };
  const html = /<html\b[^>]*>/i.exec(dom)?.[0] ?? "";
  if (new RegExp(`\\s${renderedAttribute(marker)}="${product}"`).test(html)) return { shown: "ran", product };
  // In the text of a page a browser writes "<" as "&lt;", and in the value of an attribute it writes a quote as "&quot;". So this is an element.
  const element = new RegExp(`<img\\b[^>]*\\s${RENDER_ATTRIBUTE}="${marker}"[^>]*>`, "i").exec(dom.replace(RAW_TEXT, ""))?.[0];
  if (element) return { shown: /\sonerror\s*=/i.test(element) ? "blocked" : "cleaned", product };
  return { shown: dom.includes(marker) ? "text" : "absent", product };
}
