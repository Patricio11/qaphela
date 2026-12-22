/**
 * OWASP ZAP, driven by its Automation Framework: ZAP is handed a plan, runs it, writes a report,
 * and exits. One container per scan, started for the scan and gone after it.
 *
 * What the plan does and does not do:
 *   - It requests the URLs the crawl found and runs ZAP's own spider over them, then waits for the
 *     passive scanner. This only reads.
 *   - The spider never submits a POST form (`postForm: false`), so nothing ZAP records is a
 *     request that writes. The active scanner attacks only what was recorded, so it only ever
 *     sends GET requests with changed parameters (Rule 7).
 *   - The active scan runs only when asked (the Deep profile), with a time limit, two threads and
 *     a delay between requests, and with the rules whose method is to exhaust or crash the target
 *     switched off.
 *   - No OpenAPI import: ZAP would request, and then attack, every operation in the specification,
 *     including DELETE and PUT.
 *
 * ZAP reaches the target only through the egress proxy, set as its upstream proxy. `-silent`
 * stops ZAP's own calls home.
 */
import type { Scope } from "@/lib/scope";

export const ZAP_REPORT_MARKER = "==QAPHELA-ZAP-REPORT==";

/** Active scan rules that are never run: their method is to exhaust or crash the target (Rule 7). */
export const ZAP_DISABLED_ACTIVE_RULES: { id: number; name: string }[] = [
  { id: 30001, name: "Buffer Overflow" },
  { id: 30002, name: "Format String Error" },
  { id: 40044, name: "Exponential Entity Expansion (Billion Laughs Attack)" },
  // Noise, not harm: hundreds of requests that vary only the User-Agent.
  { id: 10104, name: "User Agent Fuzzer" },
  // Needs a browser inside the ZAP container. Not run until that is proven in the sandbox.
  { id: 40026, name: "Cross Site Scripting (DOM Based)" },
];

export interface ZapPlanOptions {
  baseUrl: string;
  scope: Scope;
  active: boolean;
  /** Default true. Off: only the imported URLs are requested. */
  spider?: boolean;
  /** Level 2 only: the spider sends the POST forms it finds, as an identity. */
  postForms?: boolean;
  spiderMinutes?: number;
  activeMinutes?: number;
}

const escapeRegex = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** The regular expressions that tell ZAP what is in scope: the base URL's origin under each path prefix. */
export function zapIncludePaths(baseUrl: string, scope: Scope): string[] {
  const origin = escapeRegex(new URL(baseUrl).origin);
  return scope.pathPrefixes.map((prefix) => {
    const path = prefix === "/" ? "" : escapeRegex(prefix.replace(/\/$/, ""));
    return `${origin}${path}([/?#].*)?`;
  });
}

/** The Automation Framework plan. ZAP reads YAML, and JSON is YAML, so the plan is plain JSON. */
export function zapPlan(options: ZapPlanOptions): Record<string, unknown> {
  const spider = {
    type: "spider",
    parameters: {
      context: "target",
      url: options.baseUrl,
      maxDuration: options.spiderMinutes ?? 2,
      maxDepth: 5,
      maxChildren: 50,
      // A POST form is never sent, because that can create data on the target. Only level 2 sends them, as an identity, after the yes of a person.
      postForm: options.postForms === true,
      processForm: true,
      parseRobotsTxt: true,
      parseSitemapXml: true,
    },
  };
  const jobs: Record<string, unknown>[] = [
    { type: "passiveScan-config", parameters: { maxAlertsPerRule: 10, scanOnlyInScope: true } },
    { type: "import", parameters: { type: "url", fileName: "/tmp/urls.txt" } },
    ...(options.spider === false ? [] : [spider]),
    { type: "passiveScan-wait", parameters: { maxDuration: 5 } },
  ];
  if (options.active) {
    jobs.push({
      type: "activeScan",
      parameters: {
        context: "target",
        maxScanDurationInMins: options.activeMinutes ?? 15,
        maxRuleDurationInMins: 3,
        threadPerHost: 2,
        delayInMs: 20,
      },
      policyDefinition: {
        defaultStrength: "medium",
        defaultThreshold: "medium",
        rules: ZAP_DISABLED_ACTIVE_RULES.map((rule) => ({ id: rule.id, threshold: "off" })),
      },
    });
    jobs.push({ type: "passiveScan-wait", parameters: { maxDuration: 2 } });
  }
  jobs.push({ type: "report", parameters: { template: "traditional-json-plus", reportDir: "/tmp/zap-out", reportFile: "report" } });
  return {
    env: {
      contexts: [{ name: "target", urls: [options.baseUrl], includePaths: zapIncludePaths(options.baseUrl, options.scope), excludePaths: [] }],
      parameters: { failOnError: false, failOnWarning: false, progressToStdout: true },
    },
    jobs,
  };
}

/**
 * The report carries the whole body of every request and response behind every alert. On a site
 * with large pages that is hundreds of megabytes, more than can be read back. Only the part of a
 * body around the evidence is ever shown, so each body is cut to that part inside the container,
 * before the report is printed. Python is part of the ZAP image.
 */
export const ZAP_BODY_KEEP = 6000;
export const ZAP_TRIM_SCRIPT = [
  "import json, sys",
  "d = json.load(open('/tmp/zap-out/report.json'))",
  `N = ${ZAP_BODY_KEEP}`,
  "def cut(body, ev):",
  "    if not isinstance(body, str) or len(body) <= N: return body",
  "    at = body.find(ev) if ev else -1",
  "    start = max(0, at - N // 2) if at >= 0 else 0",
  "    return body[start:start + N]",
  "sites = d.get('site', [])",
  "sites = sites if isinstance(sites, list) else [sites]",
  "for s in sites:",
  "    for a in s.get('alerts', []):",
  "        for i in a.get('instances', []):",
  "            for k in ('request-body', 'response-body'):",
  "                if k in i: i[k] = cut(i[k], i.get('evidence', ''))",
  "json.dump(d, sys.stdout)",
].join("\n");

/** Linux allows about 128 KB for one environment variable. The URL list is cut well under it. */
const MAX_URLS_BYTES = 96 * 1024;

export function zapEnv(plan: Record<string, unknown>, urls: string[]): Record<string, string> {
  const kept: string[] = [];
  let size = 0;
  for (const url of urls) {
    if (/[\r\n]/.test(url)) continue;
    size += url.length + 1;
    if (size > MAX_URLS_BYTES) break;
    kept.push(url);
  }
  return { QAPHELA_ZAP_PLAN: JSON.stringify(plan), QAPHELA_ZAP_URLS: kept.join("\n"), QAPHELA_ZAP_TRIM: ZAP_TRIM_SCRIPT };
}

/**
 * The container's command. The plan and the URL list arrive in the environment and are written to
 * the in-memory scratch space; ZAP's home is there too, because the root filesystem is read-only.
 * The report is printed after a marker line, since nothing can be copied out of a tmpfs.
 */
export function zapCommand(proxyUrl: string, heapMb = 1536): { entrypoint: string[]; cmd: string[] } {
  const { hostname: proxyHost, port: proxyPort } = new URL(proxyUrl);
  const script = [
    "mkdir -p /tmp/zap-out",
    'printf "%s" "$QAPHELA_ZAP_PLAN" > /tmp/plan.yaml',
    'printf "%s\\n" "$QAPHELA_ZAP_URLS" > /tmp/urls.txt',
    [
      "/zap/zap.sh -cmd -silent",
      `-Xmx${heapMb}m`,
      "-dir /tmp/zaphome",
      "-autorun /tmp/plan.yaml",
      `-config network.connection.httpProxy.host=${proxyHost}`,
      `-config network.connection.httpProxy.port=${proxyPort}`,
      "-config network.connection.httpProxy.enabled=true",
    ].join(" "),
    "status=$?",
    `echo; echo ${ZAP_REPORT_MARKER}`,
    // Trimmed when it can be; whole if the trim fails, so a report is never lost to it.
    'python3 -c "$QAPHELA_ZAP_TRIM" 2>/dev/null || cat /tmp/zap-out/report.json 2>/dev/null',
    "exit $status",
  ].join("; ");
  return { entrypoint: ["sh", "-c"], cmd: [script] };
}

export interface ZapInstance {
  uri: string;
  method: string;
  param: string;
  attack: string;
  evidence: string;
  otherInfo: string;
  requestHeader: string;
  requestBody: string;
  responseHeader: string;
  responseBody: string;
}

export interface ZapAlert {
  pluginId: number;
  alertRef: string;
  name: string;
  /** 0 informational, 1 low, 2 medium, 3 high. */
  risk: number;
  /** 0 false positive, 1 low, 2 medium, 3 high, 4 confirmed by the user. */
  confidence: number;
  description: string;
  solution: string;
  references: string[];
  cwe: number | null;
  /** How many instances ZAP saw. It reports at most ten of them. */
  count: number;
  instances: ZapInstance[];
}

export interface ZapReport {
  version: string | null;
  alerts: ZapAlert[];
  planWarnings: string[];
  planErrors: string[];
}

const str = (v: unknown): string => (typeof v === "string" ? v : "");
const obj = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);

const ENTITIES: Record<string, string> = { "&lt;": "<", "&gt;": ">", "&amp;": "&", "&quot;": '"', "&#39;": "'", "&apos;": "'", "&nbsp;": " " };

/** ZAP writes its descriptions as small HTML fragments. This turns one into plain text with paragraph breaks. */
export function htmlToText(html: string): string {
  return html
    .replace(/<\/p>\s*<p>/gi, "\n\n")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<[^>]+>/g, "")
    .replace(/&(lt|gt|amp|quot|#39|apos|nbsp);/g, (entity) => ENTITIES[entity] ?? entity)
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function urlsIn(html: string): string[] {
  const found = htmlToText(html).match(/https?:\/\/[^\s<>"')]+/g) ?? [];
  return [...new Set(found.map((url) => url.replace(/[.,;]+$/, "")))];
}

/** Parse what the ZAP container printed. Null when there is no report after the marker. */
export function parseZapReport(stdout: string): ZapReport | null {
  const at = stdout.lastIndexOf(ZAP_REPORT_MARKER);
  if (at < 0) return null;
  let root: Record<string, unknown>;
  try {
    root = obj(JSON.parse(stdout.slice(at + ZAP_REPORT_MARKER.length)));
  } catch {
    return null;
  }
  const alerts: ZapAlert[] = [];
  for (const site of list(root.site)) {
    for (const raw of list(obj(site).alerts)) {
      const alert = obj(raw);
      const cwe = Number(str(alert.cweid));
      alerts.push({
        pluginId: Number(str(alert.pluginid)),
        alertRef: str(alert.alertRef) || str(alert.pluginid),
        name: str(alert.name) || str(alert.alert),
        risk: Number(str(alert.riskcode)) || 0,
        confidence: Number(str(alert.confidence)) || 0,
        description: htmlToText(str(alert.desc)),
        solution: htmlToText(str(alert.solution)),
        references: urlsIn(str(alert.reference)),
        cwe: Number.isInteger(cwe) && cwe > 0 ? cwe : null,
        count: Number(str(alert.count)) || list(alert.instances).length,
        instances: list(alert.instances).map((item) => {
          const instance = obj(item);
          return {
            uri: str(instance.uri),
            method: str(instance.method) || "GET",
            param: str(instance.param),
            attack: str(instance.attack),
            evidence: str(instance.evidence),
            otherInfo: str(instance.otherinfo),
            requestHeader: str(instance["request-header"]),
            requestBody: str(instance["request-body"]),
            responseHeader: str(instance["response-header"]),
            responseBody: str(instance["response-body"]),
          };
        }),
      });
    }
  }
  return {
    version: str(root["@version"]) || null,
    alerts,
    planWarnings: list(root.afPlanWarns).filter((w): w is string => typeof w === "string"),
    planErrors: list(root.afPlanErrors).filter((e): e is string => typeof e === "string"),
  };
}
