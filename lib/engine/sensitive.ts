/**
 * Which kinds of sensitive information a text holds (ROADMAP.md, Phase 4A, unauthenticated data
 * exposure). Pure: no database, no network.
 *
 * A value counts by its form and, where the form has one, by its check digit: thirteen digits are an
 * identity number only when the date in them exists and the last digit fits. A kind that has no form
 * of its own (a phone number, a bank account, a date of birth) counts only in a field that is named
 * for it. What comes back is how many different values of each kind there are and the names of the
 * fields they were in. No value, and no part of one, is ever returned.
 */

export const KINDS = ["password-hash", "password", "key", "card", "id-number", "iban", "bank-account", "email", "phone", "birth-date", "internal"] as const;
export type Kind = (typeof KINDS)[number];

export const GROUPS = ["credential", "financial", "personal", "internal"] as const;
export type Group = (typeof GROUPS)[number];

export const GROUP_OF: Record<Kind, Group> = {
  "password-hash": "credential",
  password: "credential",
  key: "credential",
  card: "financial",
  iban: "financial",
  "bank-account": "financial",
  "id-number": "personal",
  email: "personal",
  phone: "personal",
  "birth-date": "personal",
  internal: "internal",
};

/** One, and many. */
export const KIND_WORDS: Record<Kind, [string, string]> = {
  "password-hash": ["password hash", "password hashes"],
  password: ["password in a field named for one", "passwords in fields named for one"],
  key: ["key or token of a service", "keys or tokens of a service"],
  card: ["card number", "card numbers"],
  iban: ["IBAN", "IBANs"],
  "bank-account": ["bank account number", "bank account numbers"],
  "id-number": ["South African identity number", "South African identity numbers"],
  email: ["email address", "email addresses"],
  phone: ["phone number", "phone numbers"],
  "birth-date": ["date of birth beside a name", "dates of birth beside a name"],
  internal: ["internal address or path of a server", "internal addresses or paths of a server"],
};

/** The check of Luhn, over a text of digits. */
export function luhn(digits: string): boolean {
  if (!/^\d+$/.test(digits)) return false;
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let n = Number(digits[digits.length - 1 - i]);
    if (i % 2 === 1) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
  }
  return sum % 10 === 0;
}

/** A South African identity number: a date of birth that exists, the citizenship digit, the digit that was 8 or 9, and the check digit. */
export function isSaId(digits: string): boolean {
  if (!/^\d{13}$/.test(digits)) return false;
  const [month, day] = [Number(digits.slice(2, 4)), Number(digits.slice(4, 6))];
  if (month < 1 || month > 12 || day < 1 || day > [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1]!) return false;
  return /[01]/.test(digits[10]!) && /[89]/.test(digits[11]!) && luhn(digits);
}

/** A payment card number: fifteen or sixteen digits that start as a card of one of the large schemes does, with the check digit. */
export function isCard(digits: string): boolean {
  if (!/^\d{15,16}$/.test(digits)) return false;
  const scheme = digits.length === 15 ? /^3[47]/ : /^(?:4|5[1-5]|2[2-7]|6(?:011|5))/;
  return scheme.test(digits) && luhn(digits);
}

/** An IBAN: two letters, two check digits, and the rest, with the check of ISO 13616. */
export function isIban(text: string): boolean {
  const iban = text.replace(/ /g, "").toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(iban)) return false;
  const moved = iban.slice(4) + iban.slice(0, 4);
  let rest = 0;
  for (const char of moved) {
    const value = /\d/.test(char) ? char : String(char.charCodeAt(0) - 55);
    for (const digit of value) rest = (rest * 10 + Number(digit)) % 97;
  }
  return rest === 1;
}

const HASH = /\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}|\$argon2(?:id|i|d)\$v=\d+\$[^\s"'$<]+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+|\$[156]\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{22,86}|pbkdf2_sha(?:1|256|512)\$\d+\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+/g;
const KEY = /\b(?:sk|rk)_(?:live|prod)_[A-Za-z0-9]{10,}|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{30,}|\bxox[abprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----/g;
// Not inside a longer number, and not a part of a number with a point in it. A full stop after it ends a sentence.
const CARD = /(?<!\d|\d\.)(?:\d[ -]?){14,15}\d(?!\d|\.\d)/g;
const SA_ID = /(?<!\d|\d\.)\d{13}(?!\d|\.\d)/g;
const IBAN = /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b/g;
const EMAIL = /[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]+\.)+([A-Za-z]{2,24})\b/g;
/** What ends the name of a file, not an address for mail: `logo@2x.png`. */
const NOT_A_DOMAIN = /^(?:png|jpe?g|gif|svg|webp|avif|ico|css|js|mjs|map|json|woff2?|ttf)$/i;
const INTERNAL = /\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b|(?:\/var\/www|\/home\/[a-z_][\w-]*|\/srv|\/opt|\/usr\/local)\/[\w./-]{3,}|\b[A-Z]:\\(?:inetpub|Users|xampp|wamp)\\[\w.\\-]+/g;

/** The name of a field without its case and its separators: `Account_Number` and `accountNumber` are one. */
const plainName = (name: string) => name.toLowerCase().replace(/[^a-z0-9]/g, "");
const PHONE_NAME = /^(?:(?:\w*)(?:phone|mobile|msisdn|cellphone|cell|telephone)(?:no|num|number)?|tel|telno)$/;
const ACCOUNT_NAME = /^(?:bank)?(?:acc|acct|account)(?:no|num|number)$|^branchcode$/;
const BIRTH_NAME = /^(?:dob|dateofbirth|birthdate|birthday|birth)$/;
const PASSWORD_NAME = /^(?:user)?(?:password|passwd|pwd)(?:hash)?$|^(?:hashed|encrypted)password$|^passhash$/;
const PERSON_NAME = /name$|^surname$/;
const looksLikeDate = (value: string) => /^\d{4}-\d{2}-\d{2}\b/.test(value) || /^\d{1,2}[/.]\d{1,2}[/.]\d{4}$/.test(value);
const looksLikePhone = (value: string) => /^[+\d][\d ()-]{6,19}$/.test(value) && value.replace(/\D/g, "").length >= 7 && value.replace(/\D/g, "").length <= 15;

/** What a kind looks like wherever it stands, and what makes a match of that form a real one. */
const BY_FORM: [Kind, RegExp, (match: string, groups: string[]) => string | null][] = [
  ["password-hash", HASH, (match) => match],
  ["key", KEY, (match) => match],
  ["card", CARD, (match) => (isCard(match.replace(/[ -]/g, "")) ? match.replace(/[ -]/g, "") : null)],
  ["id-number", SA_ID, (match) => (isSaId(match) ? match : null)],
  ["iban", IBAN, (match) => (isIban(match) ? match.replace(/ /g, "") : null)],
  ["email", EMAIL, (match, [tld = ""]) => (NOT_A_DOMAIN.test(tld) ? null : match.toLowerCase())],
  ["internal", INTERNAL, (match) => match],
];

const WHOLE = BY_FORM.map(([kind, pattern, real]) => [kind, new RegExp(`^(?:${pattern.source})$`), real] as const);

/** The kind a field's name gives its value, or null. `withName`: a field in the same text is named for a person. */
function byName(name: string, value: string, withName: boolean): Kind | null {
  const plain = plainName(name);
  // A hash in such a field is counted as a hash, by its form, and not a second time.
  if (PASSWORD_NAME.test(plain)) return value.length >= 4 && !/^[*•.x-]+$/i.test(value) && !new RegExp(`^(?:${HASH.source})$`).test(value) ? "password" : null;
  if (PHONE_NAME.test(plain)) return looksLikePhone(value) ? "phone" : null;
  if (ACCOUNT_NAME.test(plain)) return /^\d{5,11}$/.test(value.replace(/[ -]/g, "")) ? "bank-account" : null;
  if (BIRTH_NAME.test(plain)) return withName && looksLikeDate(value) ? "birth-date" : null;
  return null;
}

const JSON_PAIR = /"([^"\\]{1,80})"\s*:\s*(?:"((?:[^"\\]|\\.)*)"|(-?\d[\d.eE+-]*))/g;

/** The first line names the columns, and the lines after it have as many: a table as text. */
function tableOf(text: string): { names: string[]; rows: string[][]; by: string } | null {
  const lines = text.split(/\r?\n/).filter((line) => line.trim().length > 0);
  const first = lines[0];
  if (!first || lines.length < 2 || /^\s*[<{[]/.test(first)) return null;
  const by = [",", ";", "\t"].find((mark) => first.includes(mark));
  if (!by) return null;
  const cells = (line: string) => line.split(by).map((cell) => cell.trim().replace(/^"(.*)"$/, "$1"));
  const names = cells(first);
  if (names.length < 2 || !names.every((name) => /^[A-Za-z_][\w .-]{0,40}$/.test(name))) return null;
  const rows = lines.slice(1).map(cells).filter((row) => row.length === names.length);
  return rows.length >= 1 && rows.length >= (lines.length - 1) * 0.8 ? { names, rows, by } : null;
}

/** The fields of a text with their values: of JSON wherever it stands, and of a table as text. */
function fieldsOf(text: string): [string, string][] {
  const table = tableOf(text);
  if (table) return table.rows.flatMap((row) => row.map((value, i): [string, string] => [table.names[i]!, value]));
  return [...text.matchAll(JSON_PAIR)].map((match): [string, string] => [match[1]!, match[2] ?? match[3] ?? ""]);
}

export interface SeenKind {
  kind: Kind;
  /** How many different values. */
  count: number;
  /** The names of the fields they were in, where they were in one. Sorted. */
  fields: string[];
}

/** A name of a field as it may be shown: short, and nothing but what a name is made of. */
const shownField = (name: string) => (/^[\w .-]{1,40}$/.test(name) ? name : null);

/** The kinds of sensitive information in a text, with how many different values of each. No value is returned. */
function collect(text: string, add: (kind: Kind, value: string, written: string, field?: string) => void): void {
  for (const [kind, pattern, real] of BY_FORM) {
    for (const match of text.matchAll(pattern)) {
      const value = real(match[0], match.slice(1));
      if (value !== null) add(kind, value, match[0]);
    }
  }
  const pairs = fieldsOf(text);
  const withName = pairs.some(([name]) => PERSON_NAME.test(plainName(name)));
  for (const [name, value] of pairs) {
    const named = byName(name, value, withName);
    if (named) add(named, value, value, name);
    // The name of the field that holds a value which counts by its form.
    for (const [kind, pattern, real] of WHOLE) {
      const whole = pattern.exec(value);
      const found = whole ? real(whole[0], whole.slice(1)) : null;
      if (found !== null) add(kind, found, value, name);
    }
  }
}

/**
 * The sensitive values of a text themselves, as they are written in it, with their kind. For use in memory
 * only: to take the same values out of another text that quotes them. What this returns is never stored.
 */
export function sensitiveValues(text: string): Map<string, Kind> {
  const found = new Map<string, Kind>();
  collect(text, (kind, _value, written) => void found.set(written, kind));
  return found;
}

export function sensitiveIn(text: string): SeenKind[] {
  const values = new Map<Kind, Set<string>>();
  const fields = new Map<Kind, Set<string>>();
  collect(text, (kind, value, _written, field) => {
    values.set(kind, (values.get(kind) ?? new Set()).add(value));
    const shown = field === undefined ? null : shownField(field);
    if (shown) fields.set(kind, (fields.get(kind) ?? new Set()).add(shown));
  });
  return KINDS.flatMap((kind) => {
    const seen = values.get(kind);
    return seen ? [{ kind, count: seen.size, fields: [...(fields.get(kind) ?? [])].sort() }] : [];
  });
}

const MASK = "****";

/**
 * A text without the sensitive values that have a form of their own, and without those in fields named
 * for one. For an answer that is stored: so that no complete record of a person is kept. An email
 * address keeps its domain, a hash keeps the name of its method. Safe to run twice.
 */
export function maskSensitive(text: string): string {
  const table = tableOf(text);
  // A table as text: the cells of a column that is named for a kind.
  const start = table
    ? text
        .split("\n")
        .map((line, at) => {
          const cells = line.split(table.by);
          if (at === 0 || cells.length !== table.names.length) return line;
          return cells.map((cell, i) => (byName(table.names[i]!, cell.trim().replace(/^"(.*)"$/, "$1"), true) ? MASK : cell)).join(table.by);
        })
        .join("\n")
    : text;
  let out = start.replace(JSON_PAIR, (whole, name: string, quoted: string | undefined, bare: string | undefined) => {
    const value = quoted ?? bare ?? "";
    return byName(name, value, true) ? whole.slice(0, whole.length - (quoted === undefined ? value.length : value.length + 2)) + `"${MASK}"` : whole;
  });
  out = out.replace(HASH, (match) => `${/^\$?[a-z0-9_]+/i.exec(match)?.[0] ?? ""}$${MASK}`);
  out = out.replace(CARD, (match) => (isCard(match.replace(/[ -]/g, "")) ? MASK : match));
  out = out.replace(SA_ID, (match) => (isSaId(match) ? MASK : match));
  out = out.replace(IBAN, (match) => (isIban(match) ? MASK : match));
  out = out.replace(EMAIL, (match, tld: string) => (NOT_A_DOMAIN.test(tld) ? match : `${MASK}${match.slice(match.indexOf("@"))}`));
  return out;
}
