/**
 * The one form of GraphQL document a write recipe may hold (Phase 3D). One GraphQL address does many
 * different things, so the address says nothing about a request and the document has to say it all. It is
 * held to a form in which it can only do one thing: one operation, one field at its root, and every value
 * handed in as a variable. Whatever is not in that form is refused, not interpreted.
 *
 * Pure and free of Node, because the recipe form uses it in the browser. No syntax that needs compiling.
 */

export interface GraphqlOperation {
  kind: "query" | "mutation";
  /** The field at the root: what is really called. */
  root: string;
  /** The variables it declares. */
  variables: string[];
  /** The variables its arguments use. */
  used: string[];
  /** Every name of an argument, and every key inside one. */
  args: string[];
  /** Every field it asks to have back. */
  selected: string[];
}

export class GraphqlError extends Error {}

const TOKEN = /\s+|,|[{}()[\]:!$]|[A-Za-z_][A-Za-z0-9_]*/y;

function tokens(text: string): string[] {
  if (text.length > 4000) throw new GraphqlError("The GraphQL document is longer than 4,000 characters.");
  const out: string[] = [];
  TOKEN.lastIndex = 0;
  while (TOKEN.lastIndex < text.length) {
    const at = TOKEN.lastIndex;
    const match = TOKEN.exec(text)?.[0];
    if (match === undefined) throw new GraphqlError(`The GraphQL document cannot hold ${JSON.stringify(text.slice(at, at + 1))}. Hand every value in as a variable, and leave out comments, fragments, directives and default values.`);
    if (/\S/.test(match) && match !== ",") out.push(match);
  }
  return out;
}

/** Read one document, or throw GraphqlError with the reason as a sentence. */
export function readGraphql(text: string): GraphqlOperation {
  const list = tokens(text);
  let at = 0;
  const no = (what: string): never => {
    throw new GraphqlError(`The GraphQL document is not in the form Qaphela can check: ${what}.`);
  };
  const next = (wanted?: string): string => {
    const got = list[at++];
    if (got === undefined) return no("it ends too early");
    if (wanted !== undefined && got !== wanted) return no(`it has "${got}" where "${wanted}" belongs`);
    return got;
  };
  const isName = (token: string | undefined) => token !== undefined && /^[A-Za-z_]/.test(token);
  const name = () => {
    const got = next();
    return isName(got) ? got : no(`it has "${got}" where a name belongs`);
  };

  const kind = next();
  if (kind !== "query" && kind !== "mutation") return no("it has to start with query or mutation");
  if (isName(list[at])) at++;
  const variables: string[] = [];
  if (list[at] === "(") {
    at++;
    do {
      next("$");
      variables.push(name());
      next(":");
      let depth = 0;
      while (list[at] === "[") {
        at++;
        depth++;
      }
      name();
      if (list[at] === "!") at++;
      for (; depth > 0; depth--) {
        next("]");
        if (list[at] === "!") at++;
      }
    } while (list[at] !== ")");
    at++;
  }
  next("{");
  const root = name();
  if (list[at] === ":") return no("the field at its root has a second name");

  const used: string[] = [];
  const args: string[] = [];
  const pairs = (end: string) => {
    // Never empty: an empty filter can mean every record.
    do {
      args.push(name());
      next(":");
      value();
    } while (list[at] !== end);
    at++;
  };
  const value = (): void => {
    const got = next();
    if (got === "$") return void used.push(name());
    if (got === "{") return pairs("}");
    if (got === "[") {
      value();
      return void next("]");
    }
    no(`an argument holds "${got}". Hand every value in as a variable`);
  };
  if (list[at] === "(") {
    at++;
    pairs(")");
  }

  const selected: string[] = [];
  const selection = () => {
    do {
      selected.push(name());
      if (list[at] === "(") no("a field inside the answer takes arguments");
      if (list[at] === ":") no("a field has a second name");
      if (list[at] === "{") {
        at++;
        selection();
      }
    } while (list[at] !== "}");
    at++;
  };
  if (list[at] === "{") {
    at++;
    selection();
  }
  if (list[at] !== "}") return no("it has more than one field at its root");
  at++;
  if (at !== list.length) return no("it holds more than one operation");
  if (new Set(variables).size !== variables.length) return no("a variable is declared twice");
  const loose = used.find((one) => !variables.includes(one)) ?? variables.find((one) => !used.includes(one));
  if (loose !== undefined) return no(`the variable $${loose} is not both declared and used`);
  return { kind, root, variables, used, args, selected };
}

/** The field at the root, or null when the document cannot be read. */
export function graphqlRoot(text: string): string | null {
  try {
    return readGraphql(text).root;
  } catch {
    return null;
  }
}

const VARIABLE = /^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*){0,4}$/;
const INHERITED = new Set(["__proto__", "constructor", "prototype"]);

/** What is wrong with the names of the variables' values, or null. `input.title` is the title inside the variable $input. */
export function variableProblem(names: string[], declared: string[]): string | null {
  for (const one of names) {
    if (!VARIABLE.test(one) || one.split(".").some((part) => INHERITED.has(part))) return `"${one.slice(0, 80)}" is not the name of a variable. Write title, or input.title for a value inside another.`;
    if (names.some((other) => other.startsWith(`${one}.`))) return `"${one}" cannot be a value and hold values at the same time.`;
    if (!declared.includes(one.split(".")[0] ?? "")) return `The document does not declare $${one.split(".")[0]}.`;
  }
  const missing = declared.find((one) => !names.some((name) => name === one || name.startsWith(`${one}.`)));
  return missing === undefined ? null : `The variable $${missing} has no value.`;
}

/** `{ "input.title": "x" }` as the server reads it: `{ input: { title: "x" } }`. */
export function nested(fields: [string, unknown][]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [dotted, value] of fields) {
    const parts = dotted.split(".");
    const last = parts.pop() ?? "";
    let into = out;
    for (const part of parts) {
      if (!Object.hasOwn(into, part)) into[part] = {};
      into = into[part] as Record<string, unknown>;
    }
    into[last] = value;
  }
  return out;
}
