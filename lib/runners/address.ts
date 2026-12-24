/**
 * httpx and katana cannot read an address whose host has no dot and no port, such as http://shop-test/ for a
 * container. They send nothing for it, end with exit code 0 and report no error. So they are given the port, and it is
 * taken away again from what they report.
 */
export function withPort(address: string): string {
  const url = new URL(address);
  if (url.port !== "" || /[.[]/.test(url.hostname)) return address;
  return address.replace(/^(https?:\/\/[^/?#]+)/i, `$1:${url.protocol === "https:" ? 443 : 80}`);
}

export const withoutPort = (address: string): string => address.replace(/^(http:\/\/[^/?#.:]+):80(?=[/?#]|$)/i, "$1").replace(/^(https:\/\/[^/?#.:]+):443(?=[/?#]|$)/i, "$1");

/**
 * A script holds its addresses as text, where `&` is written `\u0026` and `/` is written `\/`, and katana reports them as
 * it found them, and follows them so. Left so, `?a=1\u0026b=2` is one parameter with a long value, and the address is a second copy of a page.
 */
const unescaped = (text: string): string =>
  text.replace(/\\(?:u00|x)([2-7][0-9a-f])|\\\//gi, (escape, hex?: string) => (!hex ? "/" : /^(?:20|7f)$/i.test(hex) ? escape : String.fromCharCode(parseInt(hex, 16))));

/** A page that builds its links from its own address repeats a misread one, with the escape encoded: `%5Cu0026`. No address of the target. */
const ECHOED_ESCAPE = /%5C(?:u00|x)[2-7][0-9a-f]/i;

/** The address a crawler read out of a page, as the page meant it. Null where it is the echo of a misread one. */
export const asWritten = (address: string): string | null => (ECHOED_ESCAPE.test(address) ? null : unescaped(address));
