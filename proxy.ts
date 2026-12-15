import { type NextRequest, NextResponse } from "next/server";

/**
 * The dashboard's Content-Security-Policy, with a fresh nonce for every page. Qaphela found its
 * own dashboard without one (Phase 2), so this is the fix for its own finding.
 *
 * Scripts run only with the nonce: nothing injected into a page can execute. Style attributes
 * stay allowed because the dialog and menu primitives position themselves with them; a style
 * attribute cannot run code. Nothing may frame the dashboard, and forms post only to it.
 */
export function proxy(request: NextRequest) {
  const nonce = Buffer.from(crypto.randomUUID()).toString("base64");
  // React needs eval in development only, to rebuild server error stacks in the browser.
  const dev = process.env.NODE_ENV === "development";
  const policy = [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${dev ? " 'unsafe-eval'" : ""}`,
    `style-src 'self' 'nonce-${nonce}'`,
    "style-src-attr 'unsafe-inline'",
    "img-src 'self' data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");

  const headers = new Headers(request.headers);
  headers.set("x-nonce", nonce);
  headers.set("Content-Security-Policy", policy);
  const response = NextResponse.next({ request: { headers } });
  response.headers.set("Content-Security-Policy", policy);
  return response;
}

export const config = {
  matcher: [
    {
      // Pages only. The API answers JSON and the static files are not documents; both get the headers in next.config.ts.
      source: "/((?!api/|api$|_next/static/|_next/image|favicon\\.ico$).*)",
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
};
