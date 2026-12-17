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
