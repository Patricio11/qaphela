/**
 * The words by which the guard knows an address or a link that changes something, and the addresses that
 * the application's own source says do. A word can only be a hint: an address that changes something under
 * a harmless name is known from the source alone.
 *
 * Pure. Same rules as proxy.ts: no dependencies, no syntax that needs compiling.
 */

const list = (words: string) => words.trim().split(/\s+/);

/** Without accents, in lower case: an address often leaves them out, and a link has them. */
const fold = (text: string) => text.normalize("NFD").replace(/\p{M}/gu, "").replace(/ß/g, "ss");

/** Percent escapes decoded. Where one is malformed the others still are, byte by byte, so that it cannot hide a word. */
export function decodedPath(path: string): string {
  try {
    return decodeURIComponent(path);
  } catch {
    return path.replace(/%([0-9a-f]{2})/gi, (_whole, hex: string) => String.fromCharCode(parseInt(hex, 16)));
  }
}

/** The words of a text. Read twice when it mixes scripts, so that a letter from another one cannot hide an English word. */
export function readings(text: string): string[][] {
  const plain = fold(text).replace(/(\p{Ll})(\p{Lu})/gu, "$1-$2").toLowerCase();
  const all = plain.split(/[^\p{L}]+/u).filter(Boolean);
  const latin = plain.split(/[^a-z]+/).filter(Boolean);
  return all.join() === latin.join() ? [all] : [all, latin];
}

const ENDS = new Set(
  list(`logout logoff signout signoff
    abmelden ausloggen afmelden uitloggen uitlog deconnexion deconnecter sair salir disconnetti disconnettersi выйти`),
);
const ENDS_PAIR = /\b(log|sign)-(out|off)\b|\b(cerrar-sesion|cerrarsesion|encerrar-sessao|terminar-sessao|teken-uit|meld-af)\b/;
/** Does it say that the session ends? */
export const saysEnd = (words: string[]): boolean => words.some((word) => ENDS.has(word)) || ENDS_PAIR.test(words.join("-"));

const ENGLISH = list("delete remove destroy purge deactivate disable unsubscribe revoke cancel reset erase wipe terminate suspend unsuspend resend refund approve reject withdraw unlink activate reactivate");
/**
 * The same in German, Dutch, Afrikaans, French, Spanish, Portuguese, Italian and Russian, without accents.
 * Left out because they are everyday words: `wissen` is also "knowledge", `activa` and `attiva` also "active".
 */
const FOREIGN = new Set(
  list(`
    loschen loesche loeschen entfernen stornieren storniere kundigen kuendigen abbrechen deaktivieren aktivieren ablehnen genehmigen widerrufen sperren entsperren erstatten zurucksetzen zuruecksetzen abbestellen
    verwijderen verwijder annuleren annuleer uitwissen deactiveren deactiveer activeren activeer weigeren goedkeuren intrekken terugbetalen opzeggen
    skrap verwyder kanselleer deaktiveer aktiveer goedkeur afkeur herroep opskort terugbetaal uitvee
    supprimer supprime effacer efface annuler annule desactiver desactive refuser approuver rembourser revoquer suspendre resilier reinitialiser renvoyer desabonner
    eliminar elimina borrar borra anular anula cancelar cancela suprimir quitar desactivar activar rechazar aprobar reembolsar revocar restablecer reenviar
    excluir exclui apagar apaga deletar desativar ativar rejeitar aprovar estornar revogar redefinir
    eliminare cancellare cancella rimuovere rimuovi annullare annulla disattivare disattiva attivare rifiutare approvare rimborsare revocare sospendere sospendi disdire ripristinare
    удалить отменить отключить отозвать
  `).map(fold),
);
/** Chinese, Japanese and Arabic for delete and cancel. They are written without spaces, so they are looked for anywhere. */
const ANYWHERE = ["删除", "刪除", "取消", "注销", "削除", "解約", "حذف"];
const CHANGES = new Set([...ENGLISH, ...FOREIGN]);
/** These are verbs only where a path segment starts with them: `/payment/void` and `/send-invoice`, not `/list?sort=reverse`. */
const FIRST = new Set(list("reverse void capture settle send remover suspender enviar envoyer senden versenden verzenden stuur inviare"));

/** Does a piece of an address say that something changes? `first`: it is a segment of the path. */
export function saysChange(text: string, first: boolean): boolean {
  if (ANYWHERE.some((word) => text.includes(word))) return true;
  return readings(text).some((words) => words.some((word) => CHANGES.has(word)) || (first && FIRST.has(words[0] ?? "")));
}

const PASSWORD = new Set(list("password passwort kennwort wachtwoord wagwoord contrasena senha motdepasse passe clave"));
const RESETS = new Set(list("reset zurucksetzen zuruecksetzen restablecer redefinir reinitialiser ripristinare"));
/** The page to set a new password, which is there for visitors: `/reset-password`, `/passwort-zuruecksetzen`. */
const newPassword = (words: string[]) => words.some((word) => PASSWORD.has(word)) && words.some((word) => RESETS.has(word)) && words.every((word) => RESETS.has(word) || !(CHANGES.has(word) || FIRST.has(word)));

/** An address as a visitor is held to it: without the words of the page to reset a password. */
export const withoutPasswordReset = (path: string): string =>
  path
    .replace(/\breset(?=[-_]?password\b)|(?<=\bpassword[-_/]?)reset\b/gi, "")
    .split(/([/?&=;])/)
    .map((part) => (newPassword(readings(decodedPath(part))[0] ?? []) ? "" : part))
    .join("");

/** What a link or a button says, when it says that it ends the session or changes something. Short labels only: an article called "How to cancel" is not a button. */
export function actionLabel(label: string): boolean {
  if (ANYWHERE.some((word) => label.includes(word)) && label.length <= 12) return true;
  const words = readings(label)[0] ?? [];
  const last = words.at(-1) ?? "";
  if (words.length === 0 || words.length > 5) return false;
  // A page to read, found at the foot of most shops.
  if (words.join(" ") === "refund policy") return false;
  // "Diese Bestellung löschen": German and Dutch have the verb at the end.
  return saysEnd(words) || CHANGES.has(words[0] ?? "") || (words.length <= 2 && words.some((word) => CHANGES.has(word))) || FOREIGN.has(last);
}

/** On its own this goes back, or empties a search form. */
const GOES_BACK = new Set(list("cancel reset abbrechen zurucksetzen annuleren annuleer kanselleer annuler reinitialiser cancelar restablecer annulla annullare"));

/** The same for a visitor, who has no session to end, and who may ask for a new password. */
export function visitorLabel(label: string): boolean {
  if (!actionLabel(label)) return false;
  const words = readings(label)[0] ?? [];
  if (words.length === 1 && GOES_BACK.has(words[0] ?? "")) return false;
  return !newPassword(words) && !(saysEnd(words) && !saysChange(label, true));
}

/**
 * Probes of nuclei that the words above would refuse, though they change nothing on any application,
 * whatever it is. Letter by letter as nuclei sends them, so that no other address gets through with them.
 * Not here, on purpose: one that is only harmless on the product it was written for.
 */
const HARMLESS_PROBES = new Set([
  // The front page with eight odd parameters, to see whether one comes back unescaped.
  `/?${list("month page_id password terms token type unsubscribe_token year").map((name) => `${name}=%27%3E%22%3Csvg%2Fonload=confirm%28%27${name}%27%29%3E`).join("&")}`,
  // Each reads one file. `delete=0` says to leave it where it is.
  "/glpi/plugins/barcode/front/send.php?file=../../../../../../../../etc/passwd",
  "/admin/File/DownloadFile?filePath=wwwroot/..././/..././/..././/..././/..././/..././/..././/..././etc/passwd&delete=0",
  // The statistics of a job that is called PurgeJob.
  "/metrics/ActiveStorage::PurgeJob?period=%22%3E%3Cimg/src/onerror=alert(document.domain)%3E",
]);
/**
 * Where a signed-in request that is more than a read never goes (ROADMAP 6C, level 2): an address that
 * by its name pays, moves money, sends a message to a person, or changes what an account is and may do.
 * Wider than it has to be, on purpose: here one request too few costs a test, one too many costs money
 * or reaches a person. What deletes, cancels, refunds or signs out is refused before this, for every request.
 */
/**
 * The hard floor for signed-in attack requests: an address whose name says it moves real money, reaches a
 * real person, or changes another system. No consent of the owner opens these, because the owner cannot
 * consent for the people and systems they would reach. Qaphela reports the exposure and does not send the
 * request (Rule 7, detect and report). Wider than it has to be, on purpose.
 */
const REACHES_WORLD = new Set(
  list(`pay pays payment payments payout payouts payer checkout purchase buy transfer transfers transferred charge charges topup deposit deposits withdraw withdrawal withdrawals donate donation subscribe subscription settle settlement disburse disbursement invoice invoices capture void reverse refund refunds chargeback chargebacks remittance remit
    invite invitation invitations email emails mail mailer sms whatsapp notify notification notifications message messages messaging broadcast resend announce
    webhook webhooks`),
);
/**
 * What only changes the owner's own account and its power: a password, a role, a permission, a key. These
 * stay shut for an attack request unless the person turned on the per-target deep switch, which says they
 * accept the scan changing their own accounts to test them.
 */
const OWN_POWER = new Set(
  list(`password passwd passwort kennwort wachtwoord wagwoord contrasena senha motdepasse passe clave pin
    role roles permission permissions privilege privileges grant grants impersonate
    otp mfa twofa totp apikey apikeys apitoken apitokens`),
);
/**
 * The destructive verbs a person may let the scan fire with the per-target deep switch: they change or
 * remove the owner's own records on their own target. Named explicitly, as a list to open, so that an
 * unknown or foreign destructive word stays shut rather than being fired by mistake. Money and messaging
 * verbs (refund, cancel-a-payment, settle, send) are not here: those are in REACHES_WORLD and never fired.
 */
const OWN_DESTRUCTIVE = new Set(
  list(`delete remove destroy purge erase wipe deactivate disable suspend unsuspend terminate revoke unlink activate reactivate reset detach archive unarchive close reopen
    loschen loesche loeschen entfernen verwijderen verwijder supprimer supprime effacer efface eliminar elimina borrar borra suprimir quitar excluir exclui apagar apaga deletar rimuovere rimuovi skrap verwyder uitvee
    deaktivieren deactiveren deaktiveer desactiver desactive desactivar desativar disattivare sperren opschort sospendere sospendi suspendre widerrufen intrekken revoquer revocar revogar revocare herroep zurucksetzen zuruecksetzen restablecer redefinir reinitialiser ripristinare`),
);
export const ACTIVE_REASON = "its address says that it changes what an account is or may do, so an attack request goes there only with the deep switch of this target";

export const REAL_WORLD_REASON = "its address says that it moves money, reaches a person or changes another system, so an attack request is never sent to it and the exposure is reported instead";

export const ACTIVE_NEVER_REASON = "it is on the list of this target of addresses that no attack request goes to";

/** What a person decided for one target, as the starts of paths. `never` adds to the list of names. `may` takes from it and from what the source says is sent on (`sendReason`), and from nothing else. */
export interface ActiveRules {
  never?: string[];
  may?: string[];
}

const under = (pathname: string, prefixes: string[] = []) =>
  prefixes.some((prefix) => {
    const p = prefix.replace(/\/$/, "");
    return p !== "" && (pathname === p || pathname.startsWith(`${p}/`));
  });

/** Did a person open this path for signed-in attack requests? Then neither its name nor what its source sends keeps it shut. */
export const activeMay = (path: string, rules: ActiveRules = {}): boolean => under(decodedPath(path).split("?")[0] ?? "", rules.may);

const hits = (part: string, set: Set<string>) => readings(part).some((words) => words.some((word, i) => set.has(word) || set.has(word + (words[i + 1] ?? ""))));

/** Does the name say the request reaches the real world (money, a person, another system)? The hard floor. */
export function realWorldActive(path: string): string | null {
  const [pathname = ""] = decodedPath(path).split("?");
  return pathname.split("/").some((part) => hits(part, REACHES_WORLD)) ? REAL_WORLD_REASON : null;
}

/**
 * A destructive change that the deep switch may fire: an own-system verb (delete, deactivate, revoke), and
 * not one that ends the session or reaches the real world (those are a floor, handled before this). Only
 * the path is read.
 */
export function openableChange(path: string): boolean {
  const [pathname = ""] = decodedPath(path).split("?");
  if (realWorldActive(path)) return false;
  const parts = pathname.split("/");
  if (parts.some((part) => readings(part).some(saysEnd))) return false;
  return parts.some((part) => hits(part, OWN_DESTRUCTIVE));
}

/**
 * Null: a signed-in attack request may go there. `deep`: the person turned on the per-target deep switch, so
 * a route that only changes what their own account is or may do is opened too. Only the path is read: what a
 * parameter is called is what is tested.
 */
export function activeRefusal(path: string, rules: ActiveRules = {}, deep = false): string | null {
  const [pathname = ""] = decodedPath(path).split("?");
  if (under(pathname, rules.never)) return ACTIVE_NEVER_REASON;
  // The real world is a floor: no list and no switch opens it.
  const world = realWorldActive(path);
  if (world) return world;
  if (under(pathname, rules.may)) return null;
  // `api-key` is one word written as two.
  const named = pathname.split("/").some((part) => hits(part, OWN_POWER) || /(?:^|[^a-z0-9])2fa(?:$|[^a-z0-9])|two[-_]?factor/i.test(part));
  if (named) return deep ? null : ACTIVE_REASON;
  // What an attack request leaves in the session as a language or a preference can make every later page of that session fail.
  return setsPreference(path) ? ACTIVE_PREFERENCE_REASON : null;
}

export const ACTIVE_PREFERENCE_REASON = "by its name it sets a language or a preference of the session, and what an attack request leaves there can break every later page";

/** The text file that comes with a WordPress plugin, such as `disable-comments`. It tells the version. */
const PLUGIN_README = /^\/wp-content\/plugins\/[a-z0-9-]+\/readme\.txt$/;
export const harmlessProbe = (path: string): boolean => HARMLESS_PROBES.has(path) || PLUGIN_README.test(path);

/** A route as the source has it. `rest`: its last part takes any number of segments, with `any` also none. */
export interface RoutePattern {
  route: string;
  rest?: "some" | "any";
}

/** A route that the source says changes something when it is only opened. `except`: routes that the application chooses before this one. */
export interface SourceChange extends RoutePattern {
  why: string;
  /** The application also takes the route from this parameter, as Yii does: `/index.php?r=order/view`. */
  query?: string;
  /** The page that opens when this parameter names no other one. */
  unless?: string;
  except?: RoutePattern[];
}

/** The segments of an address as a server would come to see them. */
function segmentsOf(path: string): string[] {
  const out: string[] = [];
  for (const segment of (path.split(/[?#]/)[0] ?? "").split("/").map(decodedPath).join("/").split(/[\\/]/)) {
    if (segment === "..") out.pop();
    else if (segment !== "" && segment !== ".") out.push(segment);
  }
  return out;
}

function matches({ route, rest }: RoutePattern, have: string[], same: (a: string, b: string) => boolean): boolean {
  const want = route.split("/").filter(Boolean);
  const fixed = rest ? want.slice(0, -1) : want;
  if (rest ? have.length < fixed.length + (rest === "some" ? 1 : 0) : have.length !== want.length) return false;
  return fixed.every((segment, i) => segment.startsWith("{") || same(segment, have[i] ?? ""));
}

/** What a parameter of the query says, each time that it is there. The name as PHP comes to see it: spaces before it and what follows a null byte are not part of it. */
function valuesOf(path: string, name: string): string[][] {
  const at = path.indexOf("?");
  if (at < 0) return [];
  return (path.slice(at + 1).split("#")[0] ?? "").split(/[&;]/).flatMap((pair) => {
    const [given = "", ...value] = pair.split("=");
    const said = decodedPath(given.replace(/\+/g, " ")).split("\0")[0] ?? "";
    return said.trimStart() === name ? [segmentsOf(value.join("=").replace(/\+/g, " ").trim())] : [];
  });
}

/** Why the source says that opening this address changes something, or null. */
export function sourceReason(changes: SourceChange[], path: string): string | null {
  const found = sourceFound(changes, path);
  return found ? `its source changes something (${found.why})` : null;
}

/** Level 2: why the source says that what is sent to this address reaches outside the application, as a message or a request to another system. */
export function sendReason(sends: SourceChange[], path: string): string | null {
  const found = sourceFound(sends, path);
  return found ? `its source says that what is sent there leaves the application (${found.why})` : null;
}

function sourceFound(changes: SourceChange[], path: string): SourceChange | null {
  if (changes.length === 0) return null;
  const have = segmentsOf(path);
  // In any case for a refusal, and exactly for an exception: when in doubt, it is not opened.
  const anyCase = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
  const named = ({ query }: SourceChange) => (query === undefined ? [] : valuesOf(path, query));
  const elsewhere = ({ unless }: SourceChange) => {
    const values = unless === undefined ? [] : valuesOf(path, unless);
    return values.length > 0 && values.every((value) => value.length > 0);
  };
  const found = changes.find(
    (one) => named(one).some((value) => value.length > 0 && matches(one, value, anyCase)) || (matches(one, have, anyCase) && !elsewhere(one) && !one.except?.some((other) => matches(other, have, (a, b) => a === b))),
  );
  return found ?? null;
}

const SETS = "set|switch|change|select|choose|toggle|update";
const PREFERENCE = "lang|language|locale|culture|currency|theme|timezone|preferences?|prefs";
/** `setlanguage`, `switch-locale`, `changeUserLanguage`, and the other way round: `language/switch`, `theme-toggle`. */
const SETS_PREFERENCE = new RegExp(`^(?:${SETS})(?:user|my|site|ui|app|default|current)?(?:${PREFERENCE})$|^(?:${PREFERENCE})(?:${SETS}|switcher|changer|selector|chooser)$`);
const PREFERENCE_ALONE = new RegExp(`^(?:${PREFERENCE})$`);
/** `en`, `pt-BR`, `fr_FR`. */
const LANGUAGE_CODE = /^[a-z]{2,3}(?:[-_][a-z]{2,4})?$/i;

export const PREFERENCE_REASON = "by its name it sets a language or a preference of the session, so only the session check opens it, once";

export const SUSPECT_REASON = "the session ended after it was opened, so only the session check opens it again, once";

/** The words of each segment written as one, without what follows a dot: `setLanguage.php` is `setlanguage`. */
function segmentWords(path: string): string[] {
  const routes = [segmentsOf(path), ...valuesOf(path, "r")];
  return routes.flatMap((segments) => {
    const words = segments.map((segment) => (readings(segment.replace(/\.[a-z0-9]{1,5}$/i, ""))[0] ?? []).join(""));
    // Two segments can say it together: `/language/switch`.
    return [...words, ...words.slice(1).map((word, i) => (words[i] ?? "") + word)];
  });
}

/**
 * Does the address say that opening it sets a language, a theme or another preference? Such an address
 * changes the session when it is only opened, and some applications make the session new on it and lose
 * who was signed in. Read from the path, and from the route in `r` as Yii has it. Never from another
 * parameter: `?lang=en` on a page is a page.
 */
export const setsPreference = (path: string): boolean => segmentWords(path).some((word) => SETS_PREFERENCE.test(word));

/** Wider, and for the session check alone: also `/lang/en` and `/locale/pt-BR`, where the last part is a code of a language. */
export function namesPreference(path: string): boolean {
  if (setsPreference(path)) return true;
  const segments = segmentsOf(path);
  const before = segments.at(-2) ?? "";
  return PREFERENCE_ALONE.test((readings(before)[0] ?? []).join("")) && LANGUAGE_CODE.test(segments.at(-1) ?? "");
}
