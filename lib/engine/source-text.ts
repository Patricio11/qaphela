/**
 * Source read as text: where the comments, the texts and the brackets are. Never run, and no compiler.
 */

/** `code`: comments and the insides of texts are spaces. `text`: only the comments are. Both as long as the original, so a place in one is the same place in the other. */
export interface Masked {
  code: string;
  text: string;
}

export function maskSource(source: string): Masked {
  const code = source.split("");
  const text = [...code];
  const blank = (from: number, to: number, comment: boolean) => {
    for (let i = from; i < to && i < code.length; i++) {
      if (code[i] === "\n") continue;
      code[i] = " ";
      if (comment) text[i] = " ";
    }
  };
  /** For every open `${`, how many braces are open inside it. */
  const holes: number[] = [];
  let i = 0;
  const template = () => {
    const from = i;
    while (i < source.length) {
      if (source[i] === "\\") i += 2;
      else if (source[i] === "`") {
        blank(from, i, false);
        return void i++;
      } else if (source.startsWith("${", i)) {
        blank(from, i + 1, false);
        holes.push(0);
        // The brace stays in `code`, and so does the one that closes it.
        return void (i += 2);
      } else i++;
    }
    blank(from, i, false);
  };
  let before = "";
  while (i < source.length) {
    const c = source[i] ?? "";
    if (source.startsWith("//", i)) {
      const from = i;
      while (i < source.length && source[i] !== "\n") i++;
      blank(from, i, true);
      continue;
    }
    if (source.startsWith("/*", i)) {
      const end = source.indexOf("*/", i + 2);
      const to = end < 0 ? source.length : end + 2;
      blank(i, to, true);
      i = to;
      continue;
    }
    if (c === "/" && /[(,=:[!&|?{};\n]/.test(before || "\n")) {
      // A regular expression, which may hold a quote or a brace.
      const match = /^\/(?:[^/\\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])+\//.exec(source.slice(i, i + 1000));
      if (match) {
        blank(i + 1, i + match[0].length - 1, false);
        i += match[0].length;
        before = "/";
        continue;
      }
    }
    // The apostrophe of "don't" in the words of a page opens no text.
    const apostrophe = c === "'" && /\w/.test(source[i - 1] ?? "") && /\w/.test(source[i + 1] ?? "") && !/\b(?:return|case|typeof|in|of|from|import|default)$/.test(source.slice(Math.max(0, i - 10), i));
    if ((c === '"' || c === "'") && !apostrophe) {
      const from = ++i;
      // A text does not go past its line, so an apostrophe in a page's own words spoils one line at most.
      while (i < source.length && source[i] !== c && source[i] !== "\n") i += source[i] === "\\" ? 2 : 1;
      blank(from, i, false);
      i++;
    } else if (c === "`") {
      i++;
      template();
    } else {
      const hole = holes.length - 1;
      if (hole >= 0 && c === "{") holes[hole] = (holes[hole] ?? 0) + 1;
      if (hole >= 0 && c === "}") {
        if (holes[hole] === 0) {
          holes.pop();
          i++;
          template();
          continue;
        }
        holes[hole] = (holes[hole] ?? 0) - 1;
      }
      i++;
    }
    if (/\S/.test(c)) before = c;
  }
  return { code: code.join(""), text: text.join("") };
}

/** Where the bracket at `at` is closed, or the end. */
export function closing(code: string, at: number): number {
  let depth = 0;
  for (let i = at; i < code.length; i++) {
    if ("({[".includes(code[i] ?? "")) depth++;
    else if (")}]".includes(code[i] ?? "") && --depth === 0) return i + 1;
  }
  return code.length;
}

export function cut(masked: Masked, from: number, to: number): Masked {
  return { code: masked.code.slice(from, to), text: masked.text.slice(from, to) };
}

/** The method of an object or a class, by its name. Null: it is not written there as one. */
export function methodOf(piece: Masked, name: string): Masked | null {
  const pattern = new RegExp(`(?:^|[\\s{,;]|\\.(?=[\\w$]+\\s*=\\s*(?:async\\b|function\\b|\\()))(?:(?:public|private|protected|static|async|get)\\s+)*${name.replace(/\$/g, "\\$")}\\s*(?:=\\s*|:\\s*)?(?:async\\s*)?(?:function\\s*)?(\\()`, "g");
  for (const match of piece.code.matchAll(pattern)) {
    const after = closing(piece.code, match.index + match[0].length - 1);
    const rest = piece.code.slice(after, after + 400);
    const open = /^\s*(?::(?:[^;{}=]|\{[^{}]*\}(?=\s*[>|[])){0,200})?(?:=>\s*)?\{/.exec(rest);
    if (open) return cut(piece, match.index, closing(piece.code, after + open[0].length - 1));
    const short = /^\s*(?::[^;{}=]{0,100})?=>/.exec(rest);
    if (!short) continue;
    // `list: () => read(), remove: ...`: up to the comma or bracket that ends it.
    let end = after + short[0].length;
    for (let depth = 0; end < piece.code.length; end++) {
      const c = piece.code[end] ?? "";
      if ("({[".includes(c)) depth++;
      else if ((")}]".includes(c) && --depth < 0) || (depth === 0 && ",;".includes(c))) break;
    }
    return cut(piece, match.index, end);
  }
  return null;
}
