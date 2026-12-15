/**
 * The certificates the egress proxy needs to look inside TLS: one certificate authority made when
 * the proxy starts, and one server certificate per registered host, signed by it.
 *
 * The authority's private key is created in this process, is never written anywhere, and dies with
 * the container at the end of the scan. Only the public certificate leaves, for the scan's own
 * tools to trust. Nothing outside the scan ever trusts it.
 *
 * Node can sign and parse a certificate but cannot build one, so the few DER structures needed are
 * written out here. Same rules as proxy.ts: no dependencies, no syntax that needs compiling.
 */
import { createHash, generateKeyPairSync, type KeyObject, randomBytes, sign } from "node:crypto";
import { isIP } from "node:net";
import tls from "node:tls";

function tlv(tag: number, ...parts: Buffer[]): Buffer {
  const body = Buffer.concat(parts);
  if (body.length < 0x80) return Buffer.concat([Buffer.from([tag, body.length]), body]);
  const bytes: number[] = [];
  for (let n = body.length; n > 0; n = Math.floor(n / 256)) bytes.unshift(n % 256);
  return Buffer.concat([Buffer.from([tag, 0x80 | bytes.length, ...bytes]), body]);
}

const sequence = (...parts: Buffer[]) => tlv(0x30, ...parts);
const octets = (value: Buffer) => tlv(0x04, value);
const bits = (value: Buffer, unused = 0) => tlv(0x03, Buffer.from([unused]), value);

function oid(dotted: string): Buffer {
  const [first = 0, second = 0, ...rest] = dotted.split(".").map(Number);
  const out = [first * 40 + second];
  for (const part of rest) {
    const groups = [part & 0x7f];
    for (let n = Math.floor(part / 128); n > 0; n = Math.floor(n / 128)) groups.unshift((n & 0x7f) | 0x80);
    out.push(...groups);
  }
  return tlv(0x06, Buffer.from(out));
}

const commonName = (name: string) => sequence(tlv(0x31, sequence(oid("2.5.4.3"), tlv(0x0c, Buffer.from(name, "utf8")))));
const utcTime = (date: Date) => tlv(0x17, Buffer.from(`${date.toISOString().replace(/[-:T]/g, "").slice(2, 14)}Z`, "latin1"));
const ECDSA_SHA256 = sequence(oid("1.2.840.10045.4.3.2"));
const TRUE = tlv(0x01, Buffer.from([0xff]));

function extension(id: string, critical: boolean, value: Buffer): Buffer {
  return sequence(oid(id), ...(critical ? [TRUE] : []), octets(value));
}

const keyId = (spki: Buffer) => createHash("sha1").update(spki).digest();

function ipBytes(ip: string): Buffer {
  if (isIP(ip) === 4) return Buffer.from(ip.split(".").map(Number));
  const [head = "", tail] = ip.split("::");
  const left = head.split(":").filter(Boolean);
  const right = (tail ?? "").split(":").filter(Boolean);
  const groups = tail === undefined ? left : [...left, ...Array<string>(8 - left.length - right.length).fill("0"), ...right];
  return Buffer.concat(groups.map((g) => Buffer.from(g.padStart(4, "0"), "hex")));
}

const DAY = 24 * 60 * 60 * 1000;

function certificate(options: { subject: string; issuer: string; publicKey: Buffer; issuerKey: Buffer; signWith: KeyObject; now: Date; extensions: Buffer[] }): string {
  const serial = randomBytes(16);
  serial[0] = ((serial[0] ?? 0) & 0x7f) | 0x40; // positive, and never shortened
  const body = sequence(
    tlv(0xa0, tlv(0x02, Buffer.from([2]))),
    tlv(0x02, serial),
    ECDSA_SHA256,
    commonName(options.issuer),
    // A day either side: a container's clock can be off, and no scan lasts that long.
    sequence(utcTime(new Date(options.now.getTime() - DAY)), utcTime(new Date(options.now.getTime() + 2 * DAY))),
    commonName(options.subject),
    options.publicKey,
    tlv(
      0xa3,
      sequence(
        ...options.extensions,
        extension("2.5.29.14", false, octets(keyId(options.publicKey))),
        extension("2.5.29.35", false, sequence(tlv(0x80, keyId(options.issuerKey)))),
      ),
    ),
  );
  const der = sequence(body, ECDSA_SHA256, bits(sign("sha256", body, options.signWith)));
  return `-----BEGIN CERTIFICATE-----\n${(der.toString("base64").match(/.{1,64}/g) ?? []).join("\n")}\n-----END CERTIFICATE-----\n`;
}

export interface ScanAuthority {
  /** The public certificate, PEM. The only part that leaves the proxy. */
  caPem: string;
  /** What the proxy presents as `host`. Made once per host. */
  contextFor(host: string): tls.SecureContext;
}

const CA_NAME = "Qaphela scan authority";

export function createScanAuthority(now: Date): ScanAuthority {
  const ca = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const leaf = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const caSpki = ca.publicKey.export({ type: "spki", format: "der" });
  const leafSpki = leaf.publicKey.export({ type: "spki", format: "der" });
  const caPem = certificate({
    subject: CA_NAME,
    issuer: CA_NAME,
    publicKey: caSpki,
    issuerKey: caSpki,
    signWith: ca.privateKey,
    now,
    extensions: [extension("2.5.29.19", true, sequence(TRUE)), extension("2.5.29.15", true, bits(Buffer.from([0x06]), 1))],
  });
  const leafKey = leaf.privateKey.export({ type: "pkcs8", format: "pem" });
  const contexts = new Map<string, tls.SecureContext>();
  return {
    caPem,
    contextFor(host) {
      const known = contexts.get(host);
      if (known) return known;
      const name = isIP(host) ? tlv(0x87, ipBytes(host)) : tlv(0x82, Buffer.from(host, "latin1"));
      const cert = certificate({
        subject: host.slice(0, 64),
        issuer: CA_NAME,
        publicKey: leafSpki,
        issuerKey: caSpki,
        signWith: ca.privateKey,
        now,
        extensions: [
          extension("2.5.29.19", true, sequence()),
          extension("2.5.29.15", true, bits(Buffer.from([0x80]), 7)),
          extension("2.5.29.37", false, sequence(oid("1.3.6.1.5.5.7.3.1"))),
          extension("2.5.29.17", false, sequence(name)),
        ],
      });
      const context = tls.createSecureContext({ key: leafKey, cert: cert + caPem });
      contexts.set(host, context);
      return context;
    },
  };
}
