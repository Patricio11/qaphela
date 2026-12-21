import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

// Rule: nothing reads the time except lib/clock.ts. Parsing a given date (new Date(value)) is fine.
const noAmbientTime = [
  {
    selector: "NewExpression[callee.name='Date'][arguments.length=0]",
    message: "Do not read the time here. Take a Clock (lib/clock.ts) and call clock.now().",
  },
  {
    selector: "CallExpression[callee.object.name='Date'][callee.property.name='now']",
    message: "Do not read the time here. Take a Clock (lib/clock.ts) and call clock.now().",
  },
];

// Rule: no raw form element outside components/ui (DESIGN.md 6.1).
const noRawFormElement = [
  {
    selector: "JSXOpeningElement[name.name=/^(button|input|select|textarea)$/]",
    message: "Use the Qaphela component from components/ui instead of a raw form element.",
  },
];

const config = [
  {
    ignores: [".next/**", "node_modules/**", "db/migrations/**", "next-env.d.ts", "playwright-report/**", "test-results/**"],
  },
  ...nextVitals,
  ...nextTs,
  {
    files: ["**/*.{ts,tsx,mjs}"],
    rules: { "no-restricted-syntax": ["error", ...noAmbientTime, ...noRawFormElement] },
  },
  {
    files: ["components/ui/**"],
    rules: { "no-restricted-syntax": ["error", ...noAmbientTime] },
  },
  {
    // The clock itself, and the egress proxy, the OOB listener and the stand-in provider, which run alone in their own containers and cannot import it.
    files: ["lib/clock.ts", "scanner-images/egress-proxy/**", "scanner-images/oob/**", "scanner-images/pay-standin/**"],
    rules: { "no-restricted-syntax": ["error", ...noRawFormElement] },
  },
];

export default config;
