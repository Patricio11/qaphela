"use client";

import { setNonce } from "get-nonce";

/**
 * Hands the page's nonce to the dialog primitive. While a dialog is open it adds one small
 * style element to lock scrolling, and the Content-Security-Policy only lets that element in
 * when it carries the nonce. get-nonce is the package that primitive reads it from.
 */
export function StyleNonce({ nonce }: { nonce: string | undefined }) {
  if (nonce && typeof window !== "undefined") setNonce(nonce);
  return null;
}
