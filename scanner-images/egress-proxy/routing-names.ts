/**
 * The names behind routing.ts: which headers and fields say a second time what a request does, where it
 * goes, or who sent it. Apart from the rules, and free of Node, because the identity form uses it in the
 * browser too.
 */

/** Say which method is really meant. The value has to be a method the profile sends. */
export const METHOD_HEADERS = new Set(["x-http-method-override", "x-http-method", "x-method-override", "x-original-method", "x-forwarded-method"]);
/** Say which path is really meant, or what comes before it. The value has to be a path in scope that the signed-in guard would open. */
const PATH_HEADERS = new Set(["x-original-url", "x-rewrite-url", "x-original-uri", "x-rewrite-uri", "x-forwarded-uri", "x-forwarded-url", "x-forwarded-path", "x-forwarded-prefix", "x-override-url", "x-request-uri", "x-envoy-original-path", "x-proxy-path"]);
/** Say which site is really meant. The value has to be a registered host. */
const HOST_HEADERS = new Set(["x-forwarded-host", "x-host", "x-original-host", "x-forwarded-server", "x-http-host-override", "x-host-override"]);
/** The same in a form, a query or a JSON body. Compared after `fieldName`. */
export const METHOD_FIELDS = new Set(["_method", "_httpmethod", "$httpmethod", "x_http_method_override", "x_http_method", "x_method_override"]);

/** Not on the lists above, but named like it: `X-Real-Method`, `X-Acme-Original-Path`, `X-Upstream-Host`. */
const METHOD_LIKE = /(^|-)(method|verb)(-|$)/;
const PLACE = "(original|orig|rewrite|rewritten|override|overridden|forwarded|forward|upstream|internal|effective|real|target|routed?)";
const PATH_LIKE = new RegExp(`(^|-)${PLACE}-([a-z0-9]+-)*(url|uri|path|route)$`);
const HOST_LIKE = new RegExp(`(^|-)${PLACE}-([a-z0-9]+-)*(host|hostname|domain|authority)$`);
export const METHOD_FIELD_LIKE = /^_*(x_)?(http|request|override|overridden|real)_?(method|verb)(_override)?$|(^|_)(method|verb)_?override$|^_+verb$/;
/** A browser asks with this one what it may send. It describes a method and does not ask for it. */
export const DESCRIBES = new Set(["access-control-request-method"]);
/** Say who the client is. A made-up address must not be somebody's. */
export const CLIENT_HEADERS = new Set(["x-forwarded-for", "x-real-ip", "true-client-ip", "cf-connecting-ip", "cf-connecting-ipv6", "x-client-ip", "client-ip", "x-cluster-client-ip", "fastly-client-ip", "x-originating-ip", "x-remote-ip", "x-remote-addr", "x-azure-clientip", "x-azure-socketip", "x-forwarded", "forwarded-for", "x-forwarded-client-ip", "x-original-forwarded-for", "x-envoy-external-address"]);
/** Say how the client is connected. A server that believes the wrong one answers with a redirect to itself, and a cache can keep that. */
export const SCHEME_HEADERS = new Set(["x-forwarded-proto", "x-forwarded-protocol", "x-forwarded-scheme", "x-url-scheme", "x-scheme", "x-original-proto", "cloudfront-forwarded-proto"]);
export const TLS_FLAGS = new Set(["x-forwarded-ssl", "front-end-https"]);

/** CGI, WSGI and PHP read `X_Forwarded_Host` and `X-Forwarded-Host` as one header. */
export const headerName = (name: string) => name.toLowerCase().replace(/_/g, "-");
/** PHP turns a space, a dot and an open bracket in a field's name into an underscore. */
export const fieldName = (name: string) => name.trimStart().toLowerCase().replace(/[-.\s[]/g, "_");

/** True for a header that says where a request goes or what it does. No credential may travel in one. */
export function decidesRoute(name: string): boolean {
  const header = headerName(name);
  return header === "forwarded" || kindOf(header) !== null || CLIENT_HEADERS.has(header) || SCHEME_HEADERS.has(header) || TLS_FLAGS.has(header) || header === "x-forwarded-port";
}

/** What a header says a second time. `header` as `headerName` writes it. */
export function kindOf(header: string): "method" | "path" | "host" | null {
  if (DESCRIBES.has(header)) return null;
  if (METHOD_HEADERS.has(header) || METHOD_LIKE.test(header)) return "method";
  if (PATH_HEADERS.has(header) || PATH_LIKE.test(header)) return "path";
  return HOST_HEADERS.has(header) || HOST_LIKE.test(header) ? "host" : null;
}
