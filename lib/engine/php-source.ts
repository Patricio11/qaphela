import type { SourceFile } from "./routes";
import { closing, cut, type Masked } from "./source-text";

/**
 * PHP read as text: where its comments and texts are, and which classes, methods and functions it has.
 * Never run, and no compiler.
 */

/** `inside`: the text starts as PHP, without an opening tag. */
export function maskPhp(source: string, inside = false): Masked {
  const code = source.split("");
  const text = [...code];
  const blank = (from: number, to: number, both: boolean) => {
    for (let i = from; i < to && i < code.length; i++) {
      if (code[i] === "\n") continue;
      code[i] = " ";
      if (both) text[i] = " ";
    }
  };
  let i = 0;
  let php = inside;
  while (i < source.length) {
    if (!php) {
      const open = /<\?(?:php\b|=)?/g;
      open.lastIndex = i;
      const match = open.exec(source);
      const to = match ? match.index + match[0].length : source.length;
      blank(i, to, true);
      i = to;
      php = true;
      continue;
    }
    const c = source[i] ?? "";
    if (source.startsWith("?>", i)) {
      // It ends the statement too.
      blank(i, i + 2, true);
      code[i] = ";";
      i += 2;
      php = false;
    } else if (source.startsWith("//", i) || (c === "#" && source[i + 1] !== "[")) {
      const from = i;
      while (i < source.length && source[i] !== "\n" && !source.startsWith("?>", i)) i++;
      blank(from, i, true);
    } else if (source.startsWith("/*", i)) {
      const end = source.indexOf("*/", i + 2);
      const to = end < 0 ? source.length : end + 2;
      blank(i, to, true);
      i = to;
    } else if (c === "'" || c === '"') {
      const from = ++i;
      while (i < source.length && source[i] !== c) i += source[i] === "\\" ? 2 : 1;
      blank(from, i, false);
      i++;
    } else if (source.startsWith("<<<", i)) {
      const open = /^<<<[ \t]*(["']?)(\w+)\1\r?\n/.exec(source.slice(i, i + 200));
      if (!open) {
        i += 3;
        continue;
      }
      const end = new RegExp(`^[ \\t]*${open[2]}\\b`, "m").exec(source.slice(i + open[0].length));
      const to = end ? i + open[0].length + end.index + end[0].length : source.length;
      blank(i, to, false);
      i = to;
    } else i++;
  }
  return { code: code.join(""), text: text.join("") };
}

/** The PHP in a Blade template: what it prints, its `@php` blocks, and what its directives and components are given. */
export function maskBlade(source: string): Masked {
  const plain = source.replace(/\{\{--[\s\S]*?--\}\}/g, (all) => all.replace(/[^\n]/g, " "));
  const code = plain.replace(/[^\n]/g, " ").split("");
  const text = [...code];
  const put = (from: number, to: number) => {
    const piece = maskPhp(plain.slice(from, to), true);
    for (let i = from; i < to; i++) [code[i], text[i]] = [piece.code[i - from] ?? " ", piece.text[i - from] ?? " "];
    if (to < code.length && code[to] !== "\n") code[to] = ";";
  };
  for (const pattern of [/\{\{([\s\S]*?)\}\}/g, /\{!!([\s\S]*?)!!\}/g, /@php\b(?!\s*\()([\s\S]*?)@endphp/g, /<\?(?:php|=)([\s\S]*?)(?:\?>|$)/g, /\s::?[\w.-]+="([^"]*)"/g]) {
    for (const match of plain.matchAll(pattern)) {
      const from = match.index + match[0].indexOf(match[1] ?? "");
      put(from, from + (match[1]?.length ?? 0));
    }
  }
  for (const match of plain.matchAll(/(?<![\w@])@\w+\s*\(/g)) {
    const from = match.index + match[0].length - 1;
    const to = from + closing(maskPhp(plain.slice(from, from + 5000), true).code, 0);
    put(from, to);
  }
  return { code: code.join(""), text: text.join("") };
}

export interface PhpMethod {
  name: string;
  params: Masked;
  /** Without one it is only declared, as in an interface. */
  body: Masked | null;
}

export interface PhpClass {
  /** With its namespace, without a slash before it. */
  name: string;
  kind: "class" | "trait" | "interface" | "enum";
  file: PhpFile;
  parent: string | null;
  interfaces: string[];
  traits: string[];
  body: Masked;
  /** By name in lower case, as PHP compares them. */
  methods: Map<string, PhpMethod>;
}

export interface PhpFile {
  path: string;
  masked: Masked;
  namespace: string;
  /** `use`, by the short name in lower case. */
  imports: Map<string, string>;
  classes: PhpClass[];
  functions: Map<string, PhpMethod>;
}

const bare = (name: string) => name.replace(/^\\/, "");

/** The full name behind a name in this file. */
export function fullName(file: Pick<PhpFile, "imports" | "namespace">, name: string): string {
  if (name.startsWith("\\")) return bare(name);
  const [first = "", ...rest] = name.split("\\");
  const known = first.toLowerCase() === "namespace" ? file.namespace : file.imports.get(first.toLowerCase());
  if (known !== undefined) return [known, ...rest].filter(Boolean).join("\\");
  return file.namespace ? `${file.namespace}\\${name}` : name;
}

/** The named functions in a piece of code, those inside other functions left out. */
function functionsIn(piece: Masked): (PhpMethod & { at: number; end: number })[] {
  const found: (PhpMethod & { at: number; end: number })[] = [];
  const pattern = /(?<![\w$>:\\])function\s+&?\s*(\w+)\s*\(/g;
  for (let match = pattern.exec(piece.code); match; match = pattern.exec(piece.code)) {
    const open = match.index + match[0].length - 1;
    const after = closing(piece.code, open);
    const rest = /^[^{;]*([{;])/.exec(piece.code.slice(after));
    const start = after + (rest ? rest[0].length - 1 : 0);
    const end = rest?.[1] === "{" ? closing(piece.code, start) : start;
    found.push({ name: match[1] ?? "", params: cut(piece, open + 1, after - 1), body: rest?.[1] === "{" ? cut(piece, start, end) : null, at: match.index, end });
    pattern.lastIndex = Math.max(end, pattern.lastIndex);
  }
  return found;
}

const namesIn = (list: string) => list.split(",").map((one) => one.trim()).filter((one) => /^[\w\\]+$/.test(one));

export function readPhp({ path, text }: SourceFile): PhpFile {
  const masked = maskPhp(text);
  const { code } = masked;
  const file: PhpFile = { path, masked, namespace: /(?:^|[\s;])namespace\s+([\w\\]+)\s*[;{]/.exec(code)?.[1] ?? "", imports: new Map(), classes: [], functions: new Map() };
  const heads = [...code.matchAll(/(?<![\w$>:\\])(?<!\bnew\s+)(class|trait|interface|enum)\s+(?!extends\b|implements\b)(\w+)([^{};()]*)\{/g)];
  const firstClass = heads[0]?.index ?? code.length;
  for (const match of code.slice(0, firstClass).matchAll(/(?:^|[;\s])use\s+(?!function\b|const\b)([\w\\][^;()]*);/g)) {
    const clause = match[1] ?? "";
    const group = /^([\w\\]+)\\\{([^}]*)\}/.exec(clause);
    for (const one of group ? (group[2] ?? "").split(",").map((part) => `${group[1]}\\${part.trim()}`) : clause.split(",")) {
      const [name = "", as] = one.trim().split(/\s+as\s+/i);
      if (/^[\w\\]+\w$/.test(name)) file.imports.set((as ?? name.split("\\").at(-1) ?? "").toLowerCase(), bare(name));
    }
  }
  const ranges: [number, number][] = [];
  for (const match of heads) {
    if (ranges.some(([from, to]) => match.index > from && match.index < to)) continue;
    const open = match.index + match[0].length - 1;
    const end = closing(code, open);
    ranges.push([match.index, end]);
    const body = cut(masked, open + 1, end - 1);
    const methods = functionsIn(body);
    // What stands between the methods: `use` of a trait, and properties.
    const outside = methods.reduceRight((left, { at, end: to }) => left.slice(0, at) + " ".repeat(to - at) + left.slice(to), body.code);
    const head = match[3] ?? "";
    const full = (name: string) => fullName(file, name);
    const extended = namesIn(/\bextends\s+([\w\\,\s]+?)(?=\bimplements\b|$)/.exec(head)?.[1] ?? "").map(full);
    const kind = match[1] as PhpClass["kind"];
    file.classes.push({
      name: file.namespace ? `${file.namespace}\\${match[2]}` : (match[2] ?? ""),
      kind,
      file,
      parent: kind === "interface" ? null : (extended[0] ?? null),
      interfaces: [...(kind === "interface" ? extended : []), ...namesIn(/\bimplements\s+([\w\\,\s]+)$/.exec(head)?.[1] ?? "").map(full)],
      traits: [...outside.matchAll(/(?:^|[;{}\s])use\s+([\w\\,\s]+)[;{]/g)].flatMap((one) => namesIn(one[1] ?? "").map(full)),
      body,
      methods: new Map(methods.map((one) => [one.name.toLowerCase(), one])),
    });
  }
  for (const one of functionsIn(masked)) if (!ranges.some(([from, to]) => one.at > from && one.at < to)) file.functions.set(one.name.toLowerCase(), one);
  // A class that stands in a function's reach is skipped by `functionsIn`, and helpers often stand in an `if`.
  return file;
}

/** All classes of the repository, by name. */
export class PhpIndex {
  readonly files = new Map<string, PhpFile>();
  readonly classes = new Map<string, PhpClass>();
  readonly functions = new Map<string, { file: PhpFile; method: PhpMethod }>();
  /** By the name in lower case of what they extend, implement or use. */
  private readonly children = new Map<string, PhpClass[]>();
  private readonly byMethod = new Map<string, PhpClass[]>();

  /** The classes of installed packages, by name in lower case. Read when one is asked for by its name, and never guessed at. */
  private readonly outside: Map<string, SourceFile>;
  private readonly opened = new Map<string, PhpFile>();

  constructor(sources: SourceFile[], outside = new Map<string, SourceFile>()) {
    this.outside = outside;
    const push = (map: Map<string, PhpClass[]>, key: string, one: PhpClass) => map.set(key, [...(map.get(key) ?? []), one]);
    for (const source of sources) {
      const file = readPhp(source);
      this.files.set(file.path, file);
      for (const [name, method] of file.functions) this.functions.set(name, { file, method });
      for (const one of file.classes) {
        this.classes.set(one.name.toLowerCase(), one);
        for (const name of [one.parent, ...one.interfaces]) if (name) push(this.children, name.toLowerCase(), one);
        for (const name of one.methods.keys()) push(this.byMethod, name, one);
      }
    }
  }

  find(name: string | null | undefined): PhpClass | undefined {
    const key = name ? bare(name).toLowerCase() : "";
    const own = this.classes.get(key);
    const source = own ? undefined : this.outside.get(key);
    if (!source) return own;
    const file = this.opened.get(source.path) ?? readPhp(source);
    this.opened.set(source.path, file);
    return file.classes.find((one) => one.name.toLowerCase() === key);
  }

  /** The files of installed packages that were read. */
  get packageFiles(): string[] {
    return [...this.opened.keys()];
  }

  /** A class, what it extends and the traits of both. */
  *family(one: PhpClass | undefined, seen = new Set<PhpClass>()): Generator<PhpClass> {
    if (!one || seen.has(one)) return;
    seen.add(one);
    yield one;
    for (const name of one.traits) yield* this.family(this.find(name), seen);
    yield* this.family(this.find(one.parent), seen);
  }

  /** The names of everything a class comes from, also of packages that are not here. */
  ancestors(one: PhpClass): string[] {
    return [...this.family(one)].flatMap((each) => [each.parent, ...each.interfaces, ...each.traits].filter((name): name is string => name !== null));
  }

  /** The method as this class has it, its own or from what it extends. */
  method(one: PhpClass | undefined, name: string): { owner: PhpClass; method: PhpMethod } | null {
    for (const each of this.family(one)) {
      const method = each.methods.get(name.toLowerCase());
      if (method?.body) return { owner: each, method };
    }
    return null;
  }

  /** Where only an interface or an abstract class is known: every class that fills it in. */
  fillers(one: PhpClass, seen = new Set<PhpClass>()): PhpClass[] {
    if (seen.has(one)) return [];
    seen.add(one);
    return (this.children.get(one.name.toLowerCase()) ?? []).flatMap((child) => [child, ...this.fillers(child, seen)]);
  }

  having(method: string): PhpClass[] {
    return this.byMethod.get(method.toLowerCase()) ?? [];
  }
}

/** The arguments of a call, split at their commas. `inside`: without the brackets. */
export function argsOf(inside: Masked): Masked[] {
  const out: Masked[] = [];
  let depth = 0;
  let from = 0;
  for (let i = 0; i <= inside.code.length; i++) {
    const c = inside.code[i];
    if (c !== undefined && "({[".includes(c)) depth++;
    else if (c !== undefined && ")}]".includes(c)) depth--;
    else if (c === undefined || (c === "," && depth === 0)) {
      const piece = cut(inside, from, i);
      if (piece.code.trim() !== "") out.push(piece);
      from = i + 1;
    }
  }
  return out;
}

/** `name: value` of PHP 8. */
export const namedArg = (args: Masked[], name: string): Masked | undefined => {
  const found = args.find((one) => new RegExp(`^\\s*${name}\\s*:(?!:)`).test(one.code));
  return found && cut(found, found.code.indexOf(":") + 1, found.code.length);
};

/** The items of `[...]` or `array(...)`, with their keys. Null: it is not written out as one. */
export function itemsOf(value: Masked): { key: Masked | null; value: Masked }[] | null {
  const open = /^\s*(?:\[|array\s*\()/i.exec(value.code);
  if (!open) return null;
  const at = open[0].length - 1;
  return argsOf(cut(value, at + 1, closing(value.code, at) - 1)).map((one) => {
    let depth = 0;
    for (let i = 0; i < one.code.length; i++) {
      if ("({[".includes(one.code[i] ?? "")) depth++;
      else if (")}]".includes(one.code[i] ?? "")) depth--;
      else if (depth === 0 && one.code.startsWith("=>", i)) {
        // `fn () => x` is no key.
        if (/^\s*(?:static\s+)?fn\b/.test(one.code)) break;
        return { key: cut(one, 0, i), value: cut(one, i + 2, one.code.length) };
      }
    }
    return { key: null, value: one };
  });
}

/** A text that is written out, or null. */
export function literal(value: Masked | null | undefined): string | null {
  const match = value ? /^\s*(?:'((?:[^'\\]|\\[\s\S])*)'|"((?:[^"\\$]|\\[\s\S])*)")\s*$/.exec(value.text) : null;
  // Not two texts with something between them.
  if (!match || !value || value.code.replace(/\s/g, "").length !== 2) return null;
  return (match[1] ?? match[2] ?? "").replace(/\\([\\'"$])/g, "$1");
}
